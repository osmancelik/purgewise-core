//! The quarantine store: one directory per transaction.
//!
//! ```text
//! <data_dir>/quarantine/
//!   .lock                       held while any process changes the store
//!   20261211-143000-1a2b/
//!     journal.jsonl
//!     files/000001              moved items; original paths are in the journal
//! ```

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use purgewise_rules::Os;
use serde::{Deserialize, Serialize};

use crate::journal::{Applied, Event, JournalWriter, OpRecord, TxnState, remove_any};
use crate::time::civil_from_days;

const JOURNAL: &str = "journal.jsonl";
const FILES: &str = "files";

/// Errors from the quarantine store and the operations that use it.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("another Purgewise operation is running; try again when it has finished")]
    Locked,
    #[error("no such cleanup: {0}")]
    UnknownTxn(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The state of a transaction, for history listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxnStatus {
    /// Items are in quarantine and can be restored.
    InQuarantine,
    /// Some items were restored, others are still in quarantine.
    PartlyRestored,
    /// Everything was restored (or nothing was moved).
    Restored,
}

/// One cleanup in the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnSummary {
    pub id: String,
    pub os: Os,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    /// Items moved to quarantine by this cleanup.
    pub items: usize,
    pub bytes: u64,
    /// Items still in quarantine.
    pub held_items: usize,
    pub held_bytes: u64,
    pub status: TxnStatus,
}

impl TxnSummary {
    fn from_state(s: &TxnState) -> Self {
        let done: Vec<_> = s
            .ops
            .iter()
            .filter(|o| o.applied == Applied::Done)
            .collect();
        let held: Vec<_> = s.active_ops().collect();
        let status = if held.is_empty() {
            TxnStatus::Restored
        } else if held.len() < done.len() {
            TxnStatus::PartlyRestored
        } else {
            TxnStatus::InQuarantine
        };
        Self {
            id: s.id.clone(),
            os: s.os,
            created_at: s.created_at,
            expires_at: s.expires_at,
            items: done.len(),
            bytes: done.iter().map(|o| o.op.bytes()).sum(),
            held_items: held.len(),
            held_bytes: held.iter().map(|o| o.op.bytes()).sum(),
            status,
        }
    }
}

/// Which transactions [`Store::purge`] deletes for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurgePolicy {
    /// Those past their expiry date.
    Expired,
    /// All of them.
    All,
    /// One transaction.
    Txn(String),
}

/// What [`Store::purge`] deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeReport {
    pub txns: Vec<String>,
    pub items: usize,
    pub bytes: u64,
}

/// The quarantine directory.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

/// Exclusive access to the store, released when dropped.
pub(crate) struct StoreLock {
    _file: File,
}

impl Store {
    /// Opens the store at `dir`. The directory is created on first write,
    /// so read-only commands leave no trace.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        Ok(Self { dir: dir.into() })
    }

    /// The store directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Takes the store lock, or fails if another process holds it.
    pub(crate) fn lock(&self) -> Result<StoreLock, StoreError> {
        fs::create_dir_all(&self.dir)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(".lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(StoreLock { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(StoreError::Locked),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    pub(crate) fn txn_dir(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    pub(crate) fn stored_path(&self, id: &str, stored: &str) -> PathBuf {
        self.txn_dir(id).join(FILES).join(stored)
    }

    /// Starts a new transaction. Needs the lock.
    pub(crate) fn begin(
        &self,
        _lock: &StoreLock,
        os: Os,
        retention: Duration,
    ) -> io::Result<(String, SystemTime, JournalWriter)> {
        let created_at = SystemTime::now();
        let expires_at = created_at + retention;
        let mut id = txn_id(created_at);
        let mut n = 1;
        while self.txn_dir(&id).exists() {
            n += 1;
            id = format!("{}-{n}", txn_id(created_at));
        }
        fs::create_dir_all(self.txn_dir(&id).join(FILES))?;
        let mut journal = JournalWriter::open(&self.txn_dir(&id).join(JOURNAL))?;
        journal.append(&Event::Begin {
            txn: id.clone(),
            os,
            engine: crate::VERSION.to_string(),
            created_at,
            expires_at,
        })?;
        Ok((id, expires_at, journal))
    }

    pub(crate) fn journal(&self, id: &str) -> io::Result<JournalWriter> {
        JournalWriter::open(&self.txn_dir(id).join(JOURNAL))
    }

    /// Reads one transaction.
    pub fn load(&self, id: &str) -> Result<TxnState, StoreError> {
        let path = self.txn_dir(id).join(JOURNAL);
        if id.contains(['/', '\\']) || id.starts_with('.') || !path.is_file() {
            return Err(StoreError::UnknownTxn(id.to_string()));
        }
        Ok(TxnState::read(&path)?)
    }

    fn states(&self) -> io::Result<Vec<TxnState>> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let journal = entry.path().join(JOURNAL);
            if journal.is_file() {
                out.push(TxnState::read(&journal)?);
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        Ok(out)
    }

    /// All transactions, newest first.
    pub fn history(&self) -> io::Result<Vec<TxnSummary>> {
        Ok(self.states()?.iter().map(TxnSummary::from_state).collect())
    }

    /// Finishes transactions that were interrupted (crash, power loss).
    ///
    /// For every operation with an intent but no outcome, the files on disk
    /// decide: if the item is in quarantine and gone from its original place,
    /// the move happened; otherwise it did not, and any partial copy is removed.
    pub(crate) fn recover(&self, _lock: &StoreLock) -> io::Result<usize> {
        let mut fixed = 0;
        for state in self.states()? {
            if state.committed {
                continue;
            }
            let mut journal = self.journal(&state.id)?;
            for op in state.ops.iter().filter(|o| o.applied == Applied::Pending) {
                let OpRecord::QuarantinePath {
                    original, stored, ..
                } = &op.op;
                let stored = self.stored_path(&state.id, stored);
                let in_quarantine = fs::symlink_metadata(&stored).is_ok();
                let at_original = fs::symlink_metadata(original).is_ok();
                if in_quarantine && !at_original {
                    journal.append(&Event::Done { seq: op.seq })?;
                } else {
                    if in_quarantine {
                        remove_any(&stored)?;
                    }
                    journal.append(&Event::Failed {
                        seq: op.seq,
                        error: "interrupted".into(),
                    })?;
                }
                fixed += 1;
            }
            journal.append(&Event::Commit)?;
        }
        Ok(fixed)
    }

    /// Deletes transactions for good. This is the only permanent deletion
    /// the engine ever does.
    pub(crate) fn purge(
        &self,
        _lock: &StoreLock,
        policy: &PurgePolicy,
        now: SystemTime,
    ) -> Result<PurgeReport, StoreError> {
        if let PurgePolicy::Txn(id) = policy {
            self.load(id)?;
        }
        let mut report = PurgeReport::default();
        for state in self.states()? {
            let selected = match policy {
                PurgePolicy::Expired => state.expires_at <= now,
                PurgePolicy::All => true,
                PurgePolicy::Txn(id) => state.id == *id,
            };
            if !selected {
                continue;
            }
            let summary = TxnSummary::from_state(&state);
            fs::remove_dir_all(self.txn_dir(&state.id))?;
            report.items += summary.held_items;
            report.bytes += summary.held_bytes;
            report.txns.push(state.id);
        }
        Ok(report)
    }
}

/// `YYYYMMDD-HHMMSS-xxxx` in UTC, sortable, with a short random suffix.
fn txn_id(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (y, m, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    let suffix = (d.subsec_nanos() ^ std::process::id().rotate_left(16)) & 0xffff;
    format!(
        "{y:04}{m:02}{day:02}-{:02}{:02}{:02}-{suffix:04x}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txn_ids_sort_by_time() {
        let a = txn_id(UNIX_EPOCH + Duration::from_secs(1_765_000_000));
        let b = txn_id(UNIX_EPOCH + Duration::from_secs(1_765_000_001));
        assert!(a[..15] < b[..15], "{a} {b}");
        assert_eq!(&a[..15], "20251206-054640");
    }

    #[test]
    fn the_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let held = store.lock().unwrap();
        assert!(matches!(store.lock(), Err(StoreError::Locked)));
        drop(held);
        store.lock().unwrap();
    }
}
