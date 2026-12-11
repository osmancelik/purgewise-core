//! The journal: an append-only log of reversible operations.
//!
//! Each transaction (one `clean` run) has its own `journal.jsonl`. Every
//! operation is written as an `intent` *before* it happens and as `done` or
//! `failed` after, each line flushed to disk. After a crash the journal and
//! the files on disk are enough to tell exactly what happened.
//!
//! An operation records how to apply it and how to revert it. Moving a path
//! into quarantine is the first kind; later tools (settings tweaks, startup
//! items) add variants to [`OpRecord`] and reuse the journal, history and undo.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use purgewise_rules::Os;
use serde::{Deserialize, Serialize};

use crate::plan::Fingerprint;

/// A reversible operation as stored in the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum OpRecord {
    /// `original` was moved to `files/<stored>` in the transaction directory.
    /// Revert moves it back.
    QuarantinePath {
        original: PathBuf,
        /// The rule target root `original` was found under. Restores refuse
        /// to go through links between `root` and `original`.
        root: PathBuf,
        stored: String,
        fingerprint: Fingerprint,
    },
}

impl OpRecord {
    /// Bytes this operation holds in quarantine.
    pub fn bytes(&self) -> u64 {
        match self {
            OpRecord::QuarantinePath { fingerprint, .. } => fingerprint.size,
        }
    }
}

/// One line of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Begin {
        txn: String,
        os: Os,
        engine: String,
        created_at: SystemTime,
        expires_at: SystemTime,
    },
    Intent {
        seq: u32,
        rule_id: String,
        display: String,
        #[serde(flatten)]
        op: OpRecord,
    },
    Done {
        seq: u32,
    },
    Failed {
        seq: u32,
        error: String,
    },
    /// The apply phase is over; no `intent` follows.
    Commit,
    RevertDone {
        seq: u32,
    },
    RevertFailed {
        seq: u32,
        error: String,
    },
}

/// Appends events to a journal file, flushing each one to disk.
pub(crate) struct JournalWriter {
    file: File,
}

impl JournalWriter {
    /// Opens a journal for appending. A torn last line (crash while writing)
    /// is cut off first, so new events never merge with it.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        if let Ok(data) = fs::read(path) {
            let keep = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            if keep < data.len() {
                let f = OpenOptions::new().write(true).open(path)?;
                f.set_len(keep as u64)?;
                f.sync_data()?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file })
    }

    pub(crate) fn append(&mut self, event: &Event) -> io::Result<()> {
        let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()
    }
}

/// How far an operation got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applied {
    /// Intent written, outcome unknown (only before crash recovery).
    Pending,
    Done,
    Failed,
}

/// An operation and everything the journal says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpState {
    pub seq: u32,
    pub rule_id: String,
    pub display: String,
    pub op: OpRecord,
    pub applied: Applied,
    pub reverted: bool,
}

/// A transaction reconstructed from its journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnState {
    pub id: String,
    pub os: Os,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    pub committed: bool,
    pub ops: Vec<OpState>,
}

impl TxnState {
    /// Reads a journal. A torn last line (crash while writing) is ignored.
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let reader = BufReader::new(File::open(path)?);
        let mut lines: Vec<String> = reader.lines().collect::<Result<_, _>>()?;
        if lines
            .last()
            .is_some_and(|l| serde_json::from_str::<Event>(l).is_err())
        {
            lines.pop();
        }
        let mut begin = None;
        let mut committed = false;
        let mut ops: BTreeMap<u32, OpState> = BTreeMap::new();
        for (n, line) in lines.iter().enumerate() {
            let event: Event = serde_json::from_str(line).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}:{}: {e}", path.display(), n + 1),
                )
            })?;
            match event {
                Event::Begin {
                    txn,
                    os,
                    created_at,
                    expires_at,
                    ..
                } => begin = Some((txn, os, created_at, expires_at)),
                Event::Intent {
                    seq,
                    rule_id,
                    display,
                    op,
                } => {
                    ops.insert(
                        seq,
                        OpState {
                            seq,
                            rule_id,
                            display,
                            op,
                            applied: Applied::Pending,
                            reverted: false,
                        },
                    );
                }
                Event::Done { seq } => set(&mut ops, seq, |o| o.applied = Applied::Done),
                Event::Failed { seq, .. } => set(&mut ops, seq, |o| o.applied = Applied::Failed),
                Event::Commit => committed = true,
                Event::RevertDone { seq } => set(&mut ops, seq, |o| o.reverted = true),
                Event::RevertFailed { .. } => {}
            }
        }
        let (id, os, created_at, expires_at) = begin.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: no begin event", path.display()),
            )
        })?;
        Ok(Self {
            id,
            os,
            created_at,
            expires_at,
            committed,
            ops: ops.into_values().collect(),
        })
    }

    /// Operations whose effect is currently applied (moved and not restored).
    pub fn active_ops(&self) -> impl Iterator<Item = &OpState> {
        self.ops
            .iter()
            .filter(|o| o.applied == Applied::Done && !o.reverted)
    }
}

fn set(ops: &mut BTreeMap<u32, OpState>, seq: u32, f: impl FnOnce(&mut OpState)) {
    if let Some(op) = ops.get_mut(&seq) {
        f(op);
    }
}

/// Removes a file or a whole directory tree. Links are removed, not followed.
pub(crate) fn remove_any(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !purgewise_platform::is_link(&meta) {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}
