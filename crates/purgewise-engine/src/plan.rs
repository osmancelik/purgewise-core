//! The clean plan: what a scan found, before anything is changed.

use std::path::PathBuf;
use std::time::SystemTime;

use purgewise_rules::{Category, Os, Risk};
use serde::{Deserialize, Serialize};

/// File or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
}

/// What the engine remembers about an entry when it is scanned.
///
/// The executor compares it again right before moving the entry and leaves
/// the entry alone if anything changed in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub kind: EntryKind,
    /// File length, or the total length of the files in a directory.
    pub size: u64,
    pub modified: Option<SystemTime>,
}

/// One entry the plan proposes to move to quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub rule_id: String,
    /// Absolute path on this machine.
    pub path: PathBuf,
    /// The resolved rule target root `path` was found under. The executor
    /// re-checks that no link appeared between `root` and `path`.
    pub root: PathBuf,
    /// The same path in rule notation, e.g. `{LOCALAPPDATA}/Google/Chrome/User Data/Default/Cache/x`.
    /// Identical on every machine; used for display and snapshot tests.
    pub display: String,
    pub fingerprint: Fingerprint,
}

/// Why a rule as a whole is not (fully) available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RuleStatus {
    /// Items can be cleaned.
    Ready,
    /// The application is not installed (its `detect` path does not exist).
    NotInstalled,
    /// The application must be closed first. Items are listed but not cleaned.
    AppRunning { apps: Vec<String> },
    /// The rule needs administrator/root rights. Not scanned.
    NeedsElevation,
    /// The rule uses a built-in handler, which this version does not run yet.
    HandlerNotSupported { handler: String },
}

/// A rule in the plan, with totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    pub id: String,
    pub app: String,
    pub name: String,
    pub category: Category,
    pub risk: Risk,
    pub why: String,
    pub status: RuleStatus,
    pub items: usize,
    pub bytes: u64,
}

/// Why an entry that a rule matched was left out of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SkipReason {
    /// A symbolic link, junction or other reparse point. Never followed or moved.
    Link,
    /// Inside, or containing, a protected path.
    Protected,
    /// The name is not valid Unicode.
    NonUnicodeName,
    /// The entry could not be read.
    Unreadable { error: String },
}

/// An entry left out of the plan, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub rule_id: String,
    pub display: String,
    #[serde(flatten)]
    pub reason: SkipReason,
}

/// The result of a scan. Nothing has been changed yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanPlan {
    pub os: Os,
    pub created_at: SystemTime,
    /// Selected rules that apply to this OS, in rule file order.
    pub rules: Vec<RuleSummary>,
    /// Sorted by `display`.
    pub items: Vec<PlanItem>,
    /// Sorted by `display`.
    pub skipped: Vec<Skipped>,
}

impl CleanPlan {
    /// Total size of the items of rules that are ready to clean.
    pub fn cleanable_bytes(&self) -> u64 {
        self.rules
            .iter()
            .filter(|r| r.status == RuleStatus::Ready)
            .map(|r| r.bytes)
            .sum()
    }

    /// Number of items of rules that are ready to clean.
    pub fn cleanable_items(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| r.status == RuleStatus::Ready)
            .map(|r| r.items)
            .sum()
    }

    /// The summary of a rule in this plan.
    pub fn rule(&self, id: &str) -> Option<&RuleSummary> {
        self.rules.iter().find(|r| r.id == id)
    }
}
