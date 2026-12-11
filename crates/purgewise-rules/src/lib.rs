//! Cleanup rule schema, parsing and validation for Purgewise.
//!
//! Rules are declarative TOML files. Each file describes one application
//! (`[app]`) and one or more cleanup rules (`[[rule]]`). See `docs/RULES.md`
//! for the full format.
//!
//! This crate only parses and statically validates rules. Resolving path
//! variables against the real system and scanning the filesystem are done by
//! `purgewise-platform` and `purgewise-engine`.

pub mod ruleset;
pub mod schema;
pub mod tests_file;
pub mod validate;
pub mod vars;

use std::path::Path;

pub use ruleset::{RuleSet, RuleSetError};
pub use schema::{App, Category, Mode, Os, OsMap, Risk, Rule, RuleFile, Target};
pub use tests_file::{RuleTests, TestCase, TestFile, parse_tests};
pub use validate::{Issue, validate, validate_set};

/// The highest rule file schema version this crate understands.
pub const SCHEMA_VERSION: u32 = 1;

/// Names of the built-in handlers a rule may reference.
///
/// Handlers are Rust functions implemented by the engine for cleanups that
/// cannot be expressed as "delete these files" (OS trash APIs, package
/// manager caches, SQLite databases, ...). Rule files can never run arbitrary
/// shell commands.
pub const KNOWN_HANDLERS: &[&str] = &[
    "windows.recycle_bin",
    "macos.trash",
    "linux.trash",
    "linux.apt_clean",
    "linux.dnf_clean",
    "linux.pacman_cache",
    "linux.journal_vacuum",
];

/// Errors returned while loading a rule file.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the schema.
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
}

/// Parses a rule file from a TOML string without validating it.
pub fn parse_str(input: &str) -> Result<RuleFile, toml::de::Error> {
    toml::from_str(input)
}

/// Reads and parses a rule file from disk without validating it.
pub fn load_file(path: &Path) -> Result<RuleFile, LoadError> {
    let display = path.display().to_string();
    let input = std::fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: display.clone(),
        source,
    })?;
    parse_str(&input).map_err(|source| LoadError::Parse {
        path: display,
        source,
    })
}
