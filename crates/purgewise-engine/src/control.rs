//! Progress reporting and cancellation for long-running operations.

use std::sync::atomic::{AtomicBool, Ordering};

/// A progress event. The CLI prints them; the desktop app forwards them to the UI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Progress {
    /// A rule is being scanned.
    Scanning { rule_id: String },
    /// Items are being moved to quarantine.
    Moving { done: usize, total: usize },
    /// Items are being restored from quarantine.
    Restoring { done: usize, total: usize },
}

type Callback = Box<dyn Fn(&Progress) + Send + Sync>;

/// Passed to every long-running operation: receives progress and can cancel it.
///
/// Cancellation is checked between items, never in the middle of moving one,
/// so a cancelled operation always leaves a consistent journal.
#[derive(Default)]
pub struct Control {
    cancelled: AtomicBool,
    on_progress: Option<Callback>,
}

impl Control {
    /// A control that reports progress to `f`.
    pub fn with_progress(f: impl Fn(&Progress) + Send + Sync + 'static) -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            on_progress: Some(Box::new(f)),
        }
    }

    /// Requests cancellation. Safe to call from another thread.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// True once [`cancel`](Self::cancel) was called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub(crate) fn report(&self, p: Progress) {
        if let Some(f) = &self.on_progress {
            f(&p);
        }
    }
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}
