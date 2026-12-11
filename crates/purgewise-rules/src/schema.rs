//! Data types for rule files. They map one-to-one to the TOML format.

use serde::{Deserialize, Serialize};

/// A rule file: one application and its cleanup rules.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    /// Version of the rule file format.
    pub schema: u32,
    /// The application these rules belong to.
    pub app: App,
    /// Cleanup rules. TOML key: `[[rule]]`.
    #[serde(rename = "rule", default)]
    pub rules: Vec<Rule>,
}

/// Application metadata shared by all rules in a file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    /// Short identifier, e.g. `chrome`. Prefix of every rule id in the file.
    pub id: String,
    /// Display name, e.g. `Google Chrome`.
    pub name: String,
    /// Per-OS path whose existence means the application is installed.
    /// If missing for an OS, the rules are always shown on that OS.
    #[serde(default)]
    pub detect: OsMap<String>,
    /// Per-OS process names used for "close the application first" checks.
    #[serde(default)]
    pub processes: OsMap<Vec<String>>,
}

/// A value that can differ per operating system.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsMap<T> {
    pub windows: Option<T>,
    pub macos: Option<T>,
    pub linux: Option<T>,
}

impl<T> Default for OsMap<T> {
    fn default() -> Self {
        Self {
            windows: None,
            macos: None,
            linux: None,
        }
    }
}

impl<T> OsMap<T> {
    /// Returns the value for the given OS, if any.
    pub fn get(&self, os: Os) -> Option<&T> {
        match os {
            Os::Windows => self.windows.as_ref(),
            Os::Macos => self.macos.as_ref(),
            Os::Linux => self.linux.as_ref(),
        }
    }

    /// Iterates over the OSes that have a value.
    pub fn iter(&self) -> impl Iterator<Item = (Os, &T)> {
        Os::ALL
            .into_iter()
            .filter_map(|os| self.get(os).map(|v| (os, v)))
    }
}

/// A single cleanup rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique id in the form `<app id>.<name>`, e.g. `chrome.cache`.
    pub id: String,
    /// Display name, e.g. `Cache`.
    pub name: String,
    pub category: Category,
    pub risk: Risk,
    /// Why this data can be removed. Shown to the user. Required.
    pub why: String,
    /// The application must not be running while this rule is executed.
    #[serde(default)]
    pub requires_closed: bool,
    /// Needs administrator / root rights.
    #[serde(default)]
    pub elevation: bool,
    /// Needs Full Disk Access on macOS.
    #[serde(default)]
    pub full_disk_access: bool,
    /// Built-in handler to run instead of (not in addition to) file targets.
    pub handler: Option<String>,
    /// OS that a handler rule applies to. Required when `handler` is set.
    pub os: Option<Os>,
    /// File targets. TOML key: `[[rule.target]]`.
    #[serde(rename = "target", default)]
    pub targets: Vec<Target>,
}

impl Rule {
    /// Only `safe` rules are enabled by default.
    pub fn default_enabled(&self) -> bool {
        self.risk == Risk::Safe
    }
}

/// A set of paths, on one OS, that a rule cleans.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub os: Os,
    /// Base directory. Must start with a path variable, e.g. `{LOCALAPPDATA}/Google/Chrome`.
    pub root: String,
    /// Optional profile directory names or globs under `root`, e.g. `["Default", "Profile *"]`.
    /// When set, `paths` are matched inside each matching profile directory.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Relative glob patterns under the root (or each profile).
    pub paths: Vec<String>,
    /// Relative glob patterns that must never be matched.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Only match files older than this, e.g. `7d` or `12h`.
    pub min_age: Option<String>,
    #[serde(default)]
    pub mode: Mode,
}

/// Operating systems supported by rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Windows,
    Macos,
    Linux,
}

impl Os {
    pub const ALL: [Os; 3] = [Os::Windows, Os::Macos, Os::Linux];

    /// Lowercase name as used in rule files: `windows`, `macos`, `linux`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Os::Windows => "windows",
            Os::Macos => "macos",
            Os::Linux => "linux",
        }
    }
}

impl std::fmt::Display for Os {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Risk {
    /// Lowercase name as used in rule files: `safe`, `review`, `risky`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Risk::Safe => "safe",
            Risk::Review => "review",
            Risk::Risky => "risky",
        }
    }
}

impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How risky a rule is. Only `Safe` rules are enabled by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Regenerated automatically; no user-visible loss.
    Safe,
    /// Small user-visible effect (e.g. signed out of sites). Opt-in.
    Review,
    /// Possible data loss or noticeable side effects. Opt-in with warning.
    Risky,
}

/// Grouping shown in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    System,
    Browser,
    App,
    Dev,
    Privacy,
}

/// What gets removed for a matched path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Remove matched files; directories themselves are kept.
    #[default]
    Contents,
    /// Remove the matched path itself (file or whole directory).
    Path,
}
