//! The executor: moves the items of a confirmed plan into quarantine.

use std::time::Duration;

use purgewise_platform::ProcessProbe;
use purgewise_rules::RuleSet;
use serde::{Deserialize, Serialize};

use crate::control::{Control, Progress};
use crate::journal::{Event, OpRecord};
use crate::moves::{changed, move_entry};
use crate::plan::{CleanPlan, RuleStatus};
use crate::quarantine::{PurgePolicy, Store, StoreError};
use crate::safety::Protected;

/// An item that was not moved or restored, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemProblem {
    pub display: String,
    pub reason: String,
}

/// The result of [`execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReport {
    /// The transaction id; pass it to undo.
    pub txn: String,
    pub expires_at: std::time::SystemTime,
    pub moved: usize,
    pub bytes: u64,
    /// Left alone on purpose (changed since the scan, app running, ...).
    pub skipped: Vec<ItemProblem>,
    /// The move was attempted and failed (e.g. a file in use).
    pub failed: Vec<ItemProblem>,
    pub cancelled: bool,
}

/// Moves every item of `plan` whose rule is ready into quarantine.
///
/// Expired quarantine is purged first. Each item is checked again right before
/// it is moved; anything that changed since the scan is skipped. A failure on
/// one item never stops the others. Nothing is ever deleted here.
#[allow(clippy::too_many_arguments)]
pub fn execute(
    plan: &CleanPlan,
    rules: &RuleSet,
    probe: &dyn ProcessProbe,
    protected: &Protected,
    store: &Store,
    retention: Duration,
    ctl: &Control,
) -> Result<ExecReport, StoreError> {
    let lock = store.lock()?;
    store.recover(&lock)?;
    store.purge(&lock, &PurgePolicy::Expired, std::time::SystemTime::now())?;

    let (txn, expires_at, mut journal) = store.begin(&lock, plan.os, retention)?;
    let mut report = ExecReport {
        txn: txn.clone(),
        expires_at,
        moved: 0,
        bytes: 0,
        skipped: Vec::new(),
        failed: Vec::new(),
        cancelled: false,
    };

    // Rules that may run, re-checking `requires_closed` now.
    let mut ready = Vec::new();
    for summary in &plan.rules {
        if summary.status != RuleStatus::Ready {
            continue;
        }
        let Some((app, rule)) = rules.get(&summary.id) else {
            continue;
        };
        if rule.requires_closed {
            let names = app.processes.get(plan.os).cloned().unwrap_or_default();
            if !probe.running(&names).is_empty() {
                continue;
            }
        }
        ready.push(summary.id.as_str());
    }

    let total = plan.items.len();
    let mut seq = 0u32;
    for (n, item) in plan.items.iter().enumerate() {
        if ctl.is_cancelled() {
            report.cancelled = true;
            break;
        }
        ctl.report(Progress::Moving { done: n, total });
        let problem = |reason: &str| ItemProblem {
            display: item.display.clone(),
            reason: reason.to_string(),
        };
        let rule_status = plan.rule(&item.rule_id).map(|r| &r.status);
        if !ready.contains(&item.rule_id.as_str()) {
            let reason = match rule_status {
                Some(RuleStatus::Ready) | Some(RuleStatus::AppRunning { .. }) => {
                    "the application is running"
                }
                _ => "rule not ready",
            };
            report.skipped.push(problem(reason));
            continue;
        }
        if protected.contains(&item.path) {
            report.skipped.push(problem("protected path"));
            continue;
        }
        if let Some(reason) = changed(&item.path, &item.root, &item.fingerprint) {
            report.skipped.push(problem(reason));
            continue;
        }

        seq += 1;
        let stored = format!("{seq:06}");
        journal.append(&Event::Intent {
            seq,
            rule_id: item.rule_id.clone(),
            display: item.display.clone(),
            op: OpRecord::QuarantinePath {
                original: item.path.clone(),
                root: item.root.clone(),
                stored: stored.clone(),
                fingerprint: item.fingerprint,
            },
        })?;
        match move_entry(&item.path, &store.stored_path(&txn, &stored)) {
            Ok(()) => {
                journal.append(&Event::Done { seq })?;
                report.moved += 1;
                report.bytes += item.fingerprint.size;
            }
            Err(e) => {
                journal.append(&Event::Failed {
                    seq,
                    error: e.to_string(),
                })?;
                report.failed.push(problem(&e.kind().to_string()));
            }
        }
    }
    ctl.report(Progress::Moving { done: total, total });
    journal.append(&Event::Commit)?;
    Ok(report)
}
