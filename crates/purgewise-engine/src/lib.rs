//! Scanner, clean plan, executor, quarantine and journal.
//!
//! The flow is always **scan → preview → confirm → execute**, and every
//! execution can be undone:
//!
//! 1. [`Engine::scan`] reads the filesystem and returns a [`CleanPlan`]. It changes nothing.
//! 2. The user reviews the plan.
//! 3. [`Engine::execute`] moves the planned items into quarantine and records
//!    each move in a journal: one transaction per run.
//! 4. [`Engine::undo`] moves them back. [`Engine::purge`] deletes expired
//!    quarantine for good; it is the only permanent deletion in the engine.
//!
//! The engine never asks the OS for locations directly: every path goes
//! through a [`PathResolver`](purgewise_platform::PathResolver), so tests run
//! against a sandbox exactly like the real system.

pub mod control;
pub mod engine;
pub mod exec;
pub mod journal;
mod moves;
pub mod plan;
pub mod quarantine;
pub mod safety;
pub mod scan;
pub mod time;
pub mod undo;

pub use control::{Control, Progress};
pub use engine::{DEFAULT_RETENTION, Engine, EngineError};
pub use exec::{ExecReport, ItemProblem, execute};
pub use journal::{Applied, OpRecord, OpState, TxnState};
pub use plan::{
    CleanPlan, EntryKind, Fingerprint, PlanItem, RuleStatus, RuleSummary, SkipReason, Skipped,
};
pub use quarantine::{PurgePolicy, PurgeReport, Store, StoreError, TxnStatus, TxnSummary};
pub use safety::Protected;
pub use scan::{ScanError, ScanOptions, Selection, scan};
pub use undo::{OnConflict, UndoReport, undo};

/// Version of the engine crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
