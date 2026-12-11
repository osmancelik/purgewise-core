//! [`Engine`]: the API shared by the CLI and the desktop app.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use purgewise_platform::{
    PathResolver, ProcessProbe, SystemProcesses, SystemResolver, current_os, data_dir,
};
use purgewise_rules::RuleSet;

use crate::control::Control;
use crate::exec::{ExecReport, execute};
use crate::plan::CleanPlan;
use crate::quarantine::{PurgePolicy, PurgeReport, Store, StoreError, TxnSummary};
use crate::safety::Protected;
use crate::scan::{ScanError, ScanOptions, scan};
use crate::undo::{OnConflict, UndoReport, undo};

/// How long cleaned items stay in quarantine by default.
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);

/// Errors from [`Engine`].
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("this operating system is not supported")]
    UnsupportedOs,
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Rules, the system they run against, and the quarantine store.
pub struct Engine<R = SystemResolver, P = SystemProcesses> {
    rules: RuleSet,
    resolver: R,
    probe: P,
    store: Store,
    protected: Protected,
    retention: Duration,
}

impl Engine {
    /// The engine for this machine, with quarantine in the standard data directory.
    pub fn system(rules: RuleSet) -> Result<Self, EngineError> {
        current_os().ok_or(EngineError::UnsupportedOs)?;
        let dir = data_dir(&SystemResolver).ok_or(EngineError::UnsupportedOs)?;
        Self::new(rules, SystemResolver, SystemProcesses, dir)
    }
}

impl<R: PathResolver, P: ProcessProbe> Engine<R, P> {
    /// An engine that keeps its quarantine in `data_dir/quarantine`.
    /// `data_dir` is added to the protected paths.
    pub fn new(
        rules: RuleSet,
        resolver: R,
        probe: P,
        data_dir: PathBuf,
    ) -> Result<Self, EngineError> {
        let store = Store::open(data_dir.join("quarantine"))?;
        let protected = Protected::new(&resolver, &[data_dir]);
        Ok(Self {
            rules,
            resolver,
            probe,
            store,
            protected,
            retention: DEFAULT_RETENTION,
        })
    }

    /// Sets how long cleaned items stay in quarantine (default 7 days).
    pub fn with_retention(mut self, retention: Duration) -> Self {
        self.retention = retention;
        self
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Scans and returns a plan. Read-only.
    pub fn scan(&self, opts: &ScanOptions, ctl: &Control) -> Result<CleanPlan, EngineError> {
        Ok(scan(
            &self.rules,
            &self.resolver,
            &self.probe,
            &self.protected,
            opts,
            ctl,
        )?)
    }

    /// Moves the plan's items into quarantine as one undoable transaction.
    pub fn execute(&self, plan: &CleanPlan, ctl: &Control) -> Result<ExecReport, EngineError> {
        Ok(execute(
            plan,
            &self.rules,
            &self.probe,
            &self.protected,
            &self.store,
            self.retention,
            ctl,
        )?)
    }

    /// All cleanups still on record, newest first.
    pub fn history(&self) -> Result<Vec<TxnSummary>, EngineError> {
        Ok(self.store.history()?)
    }

    /// Restores a cleanup.
    pub fn undo(
        &self,
        txn: &str,
        on_conflict: OnConflict,
        ctl: &Control,
    ) -> Result<UndoReport, EngineError> {
        Ok(undo(&self.store, txn, on_conflict, ctl)?)
    }

    /// Deletes quarantined items for good.
    pub fn purge(&self, policy: &PurgePolicy) -> Result<PurgeReport, EngineError> {
        let lock = self.store.lock()?;
        self.store.recover(&lock)?;
        Ok(self.store.purge(&lock, policy, SystemTime::now())?)
    }
}
