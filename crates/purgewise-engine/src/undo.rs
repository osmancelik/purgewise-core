//! Undo: moves the items of a transaction back to where they were.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::control::{Control, Progress};
use crate::exec::ItemProblem;
use crate::journal::{Event, OpRecord};
use crate::moves::{link_between, move_entry};
use crate::quarantine::{Store, StoreError};

/// What to do when something already exists at an item's original path
/// (for example a cache the application has rebuilt).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnConflict {
    /// Leave the item in quarantine and report it. Nothing is overwritten.
    #[default]
    Skip,
    /// Restore next to it as `name (restored).ext`.
    Rename,
}

/// The result of [`undo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoReport {
    pub txn: String,
    pub restored: usize,
    pub bytes: u64,
    /// Still in quarantine (conflict); can be retried later.
    pub skipped: Vec<ItemProblem>,
    pub failed: Vec<ItemProblem>,
    pub cancelled: bool,
}

/// Restores every item of transaction `id` that is still in quarantine,
/// newest first. Safe to run again after an interruption.
pub fn undo(
    store: &Store,
    id: &str,
    on_conflict: OnConflict,
    ctl: &Control,
) -> Result<UndoReport, StoreError> {
    let lock = store.lock()?;
    store.recover(&lock)?;
    let state = store.load(id)?;
    let mut journal = store.journal(id)?;
    let mut report = UndoReport {
        txn: id.to_string(),
        restored: 0,
        bytes: 0,
        skipped: Vec::new(),
        failed: Vec::new(),
        cancelled: false,
    };

    let ops: Vec<_> = state.active_ops().collect();
    let total = ops.len();
    for (n, op) in ops.into_iter().rev().enumerate() {
        if ctl.is_cancelled() {
            report.cancelled = true;
            break;
        }
        ctl.report(Progress::Restoring { done: n, total });
        let problem = |reason: &str| ItemProblem {
            display: op.display.clone(),
            reason: reason.to_string(),
        };
        let OpRecord::QuarantinePath {
            original,
            root,
            stored,
            ..
        } = &op.op;
        let stored = store.stored_path(id, stored);
        let at_original = fs::symlink_metadata(original).is_ok();

        if fs::symlink_metadata(&stored).is_err() {
            if at_original {
                // An earlier undo moved it back but stopped before journaling.
                journal.append(&Event::RevertDone { seq: op.seq })?;
                report.restored += 1;
                report.bytes += op.op.bytes();
            } else {
                let reason = "missing from quarantine";
                journal.append(&Event::RevertFailed {
                    seq: op.seq,
                    error: reason.into(),
                })?;
                report.failed.push(problem(reason));
            }
            continue;
        }

        let target = if at_original {
            match on_conflict {
                OnConflict::Skip => {
                    report
                        .skipped
                        .push(problem("something already exists at the original path"));
                    continue;
                }
                OnConflict::Rename => match free_name(original) {
                    Some(p) => p,
                    None => {
                        report.failed.push(problem("no free name to restore to"));
                        continue;
                    }
                },
            }
        } else {
            original.clone()
        };

        if let Some(reason) = link_between(root, &target) {
            report.failed.push(problem(reason));
            continue;
        }
        let result = target
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| move_entry(&stored, &target));
        match result {
            Ok(()) => {
                journal.append(&Event::RevertDone { seq: op.seq })?;
                report.restored += 1;
                report.bytes += op.op.bytes();
            }
            Err(e) => {
                journal.append(&Event::RevertFailed {
                    seq: op.seq,
                    error: e.to_string(),
                })?;
                report.failed.push(problem(&e.kind().to_string()));
            }
        }
    }
    ctl.report(Progress::Restoring { done: total, total });
    Ok(report)
}

/// `dir/name (restored).ext`, `dir/name (restored 2).ext`, ... that does not exist yet.
fn free_name(path: &Path) -> Option<PathBuf> {
    let stem = path.file_stem()?.to_os_string();
    let ext = path.extension().map(|e| e.to_os_string());
    for n in 1..1000 {
        let mut name: OsString = stem.clone();
        name.push(if n == 1 {
            " (restored)".to_string()
        } else {
            format!(" (restored {n})")
        });
        if let Some(ext) = &ext {
            name.push(".");
            name.push(ext);
        }
        let candidate = path.with_file_name(name);
        if fs::symlink_metadata(&candidate).is_err() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_names() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cache.db");
        assert_eq!(
            free_name(&p).unwrap(),
            dir.path().join("cache (restored).db")
        );
        fs::write(dir.path().join("cache (restored).db"), b"").unwrap();
        assert_eq!(
            free_name(&p).unwrap(),
            dir.path().join("cache (restored 2).db")
        );
        let no_ext = dir.path().join("index");
        assert_eq!(
            free_name(&no_ext).unwrap(),
            dir.path().join("index (restored)")
        );
    }
}
