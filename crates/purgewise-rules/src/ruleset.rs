//! A validated collection of rule files.

use std::path::{Path, PathBuf};

use crate::schema::{App, Rule, RuleFile};
use crate::validate::{Issue, validate_set};
use crate::{LoadError, load_file, parse_str};

mod bundled {
    include!(concat!(env!("OUT_DIR"), "/bundled.rs"));
}

/// Errors returned while building a [`RuleSet`].
#[derive(Debug, thiserror::Error)]
pub enum RuleSetError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error("rule validation failed:\n{}", format_issues(.0))]
    Invalid(Vec<Issue>),
}

fn format_issues(issues: &[Issue]) -> String {
    issues
        .iter()
        .map(|i| format!("  {i}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rule files that passed validation together (ids are unique across files).
#[derive(Debug, Clone)]
pub struct RuleSet {
    files: Vec<RuleFile>,
}

impl RuleSet {
    /// Validates `files` as a set.
    pub fn from_files(files: Vec<RuleFile>) -> Result<Self, RuleSetError> {
        let issues = validate_set(&files);
        if issues.is_empty() {
            Ok(Self { files })
        } else {
            Err(RuleSetError::Invalid(issues))
        }
    }

    /// Loads every `*.toml` file below `dir` (recursively), except rule
    /// test files (`*.test.toml`), and validates them as a set.
    pub fn load_dir(dir: &Path) -> Result<Self, RuleSetError> {
        let mut paths = Vec::new();
        collect(dir, &mut paths)?;
        paths.sort();
        let files = paths
            .iter()
            .map(|p| load_file(p))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_files(files)
    }

    /// The rules compiled into this build from the repository's `rules/` directory.
    ///
    /// # Panics
    ///
    /// Never in a released build: the bundled rules are validated by the test suite.
    pub fn bundled() -> Self {
        let files = bundled::BUNDLED
            .iter()
            .map(|(path, src)| parse_str(src).unwrap_or_else(|e| panic!("bundled {path}: {e}")))
            .collect();
        Self::from_files(files).unwrap_or_else(|e| panic!("bundled rules: {e}"))
    }

    /// Paths (relative to `rules/`) of the bundled rule files.
    pub fn bundled_paths() -> impl Iterator<Item = &'static str> {
        bundled::BUNDLED.iter().map(|(path, _)| *path)
    }

    /// The rule files in this set.
    pub fn files(&self) -> &[RuleFile] {
        &self.files
    }

    /// Every rule with its application, in file order.
    pub fn rules(&self) -> impl Iterator<Item = (&App, &Rule)> {
        self.files
            .iter()
            .flat_map(|f| f.rules.iter().map(move |r| (&f.app, r)))
    }

    /// Looks up a rule by id.
    pub fn get(&self, id: &str) -> Option<(&App, &Rule)> {
        self.rules().find(|(_, r)| r.id == id)
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), LoadError> {
    let io = |source| LoadError::Io {
        path: dir.display().to_string(),
        source,
    };
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let path = entry.map_err(io)?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "toml")
            && !path.to_string_lossy().ends_with(".test.toml")
        {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_rules_load() {
        let set = RuleSet::bundled();
        assert!(set.get("chrome.cache").is_some());
        assert!(RuleSet::bundled_paths().any(|p| p == "browsers/chrome.toml"));
    }

    #[test]
    fn bundled_matches_rules_dir() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let from_dir = RuleSet::load_dir(&dir).unwrap();
        let ids = |s: &RuleSet| s.rules().map(|(_, r)| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&from_dir), ids(&RuleSet::bundled()));
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let file = RuleSet::bundled().files()[0].clone();
        let err = RuleSet::from_files(vec![file.clone(), file]).unwrap_err();
        assert!(matches!(err, RuleSetError::Invalid(_)));
    }
}
