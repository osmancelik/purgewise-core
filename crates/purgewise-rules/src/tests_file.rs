//! The rule test format (`*.test.toml`), see `docs/RULES.md#rule-tests`.
//!
//! This crate only parses the format. The runner lives in the engine's test
//! suite, where each case runs in a sandbox.

use serde::Deserialize;

use crate::schema::Os;

/// A rule test file: a list of cases.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTests {
    #[serde(rename = "case")]
    pub cases: Vec<TestCase>,
}

/// One scenario: a fake filesystem and what the rules must remove from it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCase {
    pub name: String,
    pub os: Os,
    /// Rule ids to run.
    pub rules: Vec<String>,
    /// Files to create, in `{VAR}/...` notation.
    pub files: Vec<TestFile>,
    /// Exactly these entries must be planned for removal.
    #[serde(default)]
    pub remove: Vec<String>,
}

/// A file to create: just a path, or a path with size and age.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum TestFile {
    Path(String),
    Detailed {
        path: String,
        #[serde(default)]
        size: u64,
        #[serde(default)]
        age_days: u64,
    },
}

impl TestFile {
    pub fn path(&self) -> &str {
        match self {
            TestFile::Path(p) | TestFile::Detailed { path: p, .. } => p,
        }
    }
}

/// Parses a rule test file.
pub fn parse_tests(input: &str) -> Result<RuleTests, toml::de::Error> {
    toml::from_str(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_documented_example() {
        let t = parse_tests(
            r#"
[[case]]
name = "cache"
os = "windows"
rules = ["chrome.cache"]
files = [
  "{LOCALAPPDATA}/a",
  { path = "{LOCALAPPDATA}/b", size = 4096 },
  { path = "{LOCALAPPDATA}/c", age_days = 3 },
]
remove = ["{LOCALAPPDATA}/a"]
"#,
        )
        .unwrap();
        let c = &t.cases[0];
        assert_eq!(c.files.len(), 3);
        assert!(matches!(c.files[1], TestFile::Detailed { size: 4096, .. }));
        assert_eq!(c.files[2].path(), "{LOCALAPPDATA}/c");
        assert!(
            parse_tests(
                "[[case]]\nname = \"x\"\nos = \"linux\"\nrules = []\nfiles = []\nextra = 1"
            )
            .is_err()
        );
    }
}
