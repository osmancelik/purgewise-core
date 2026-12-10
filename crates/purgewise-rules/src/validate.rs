//! Static validation ("lint") of rule files.
//!
//! These checks run without touching the filesystem. Checks that need the
//! real resolved paths (e.g. the protected path list) are done by the engine
//! before any scan.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use globset::Glob;

use crate::schema::{Os, Risk, Rule, RuleFile, Target};
use crate::{KNOWN_HANDLERS, SCHEMA_VERSION, vars};

/// A validation problem. Any issue makes the rule file invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// Where the problem is, e.g. `chrome.cache target[0].paths[1]`.
    pub location: String,
    pub message: String,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.location, self.message)
    }
}

struct Issues(Vec<Issue>);

impl Issues {
    fn push(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.0.push(Issue {
            location: location.into(),
            message: message.into(),
        });
    }
}

/// Validates one rule file. Returns an empty list if it is valid.
pub fn validate(file: &RuleFile) -> Vec<Issue> {
    let mut issues = Issues(Vec::new());

    if file.schema == 0 || file.schema > SCHEMA_VERSION {
        issues.push(
            "schema",
            format!(
                "unsupported schema version {} (supported: 1..={SCHEMA_VERSION})",
                file.schema
            ),
        );
    }

    let app = &file.app;
    if !is_ident(&app.id) {
        issues.push("app.id", format!("invalid id {:?}: use [a-z0-9_-]", app.id));
    }
    if app.name.trim().is_empty() {
        issues.push("app.name", "must not be empty");
    }
    for (os, path) in app.detect.iter() {
        check_var_path(&mut issues, &format!("app.detect.{os:?}"), os, path);
    }
    for (os, names) in app.processes.iter() {
        if names.iter().any(|n| n.trim().is_empty()) {
            issues.push(format!("app.processes.{os:?}"), "empty process name");
        }
    }

    if file.rules.is_empty() {
        issues.push("rule", "file has no rules");
    }

    let mut seen = HashSet::new();
    for rule in &file.rules {
        if !seen.insert(rule.id.as_str()) {
            issues.push(&rule.id, "duplicate rule id");
        }
        check_rule(&mut issues, &app.id, rule);
    }

    issues.0
}

/// Validates several files together: each file, plus uniqueness of app and
/// rule ids across all of them.
pub fn validate_set<'a>(files: impl IntoIterator<Item = &'a RuleFile>) -> Vec<Issue> {
    let mut issues = Issues(Vec::new());
    let mut apps = HashSet::new();
    let mut rules = HashSet::new();
    for file in files {
        issues.0.extend(validate(file));
        if !apps.insert(file.app.id.as_str()) {
            issues.push(
                format!("app {}", file.app.id),
                "app id used by more than one file",
            );
        }
        for rule in &file.rules {
            if !rules.insert(rule.id.as_str()) {
                issues.push(&rule.id, "rule id used in more than one file");
            }
        }
    }
    issues.0
}

fn check_rule(issues: &mut Issues, app_id: &str, rule: &Rule) {
    let id = rule.id.as_str();

    match id.strip_prefix(app_id).and_then(|s| s.strip_prefix('.')) {
        Some(rest) if !rest.is_empty() && rest.split('.').all(is_ident) => {}
        _ => issues.push(
            id,
            format!("rule id must look like \"{app_id}.<name>\" using [a-z0-9_-]"),
        ),
    }
    if rule.name.trim().is_empty() {
        issues.push(id, "name must not be empty");
    }
    if rule.why.trim().is_empty() {
        issues.push(id, "why must not be empty");
    }

    match (&rule.handler, rule.targets.is_empty()) {
        (Some(handler), true) => {
            if !KNOWN_HANDLERS.contains(&handler.as_str()) {
                issues.push(id, format!("unknown handler {handler:?}"));
            }
            if rule.os.is_none() {
                issues.push(id, "handler rules must set `os`");
            }
        }
        (Some(_), false) => issues.push(id, "a rule has either a handler or targets, not both"),
        (None, true) => issues.push(id, "rule has no targets"),
        (None, false) => {
            if rule.os.is_some() {
                issues.push(id, "`os` is only used with handlers; set it per target");
            }
        }
    }

    for (i, target) in rule.targets.iter().enumerate() {
        check_target(issues, &format!("{id} target[{i}]"), rule.risk, target);
    }
}

fn check_target(issues: &mut Issues, loc: &str, risk: Risk, t: &Target) {
    check_var_path(issues, &format!("{loc}.root"), t.os, &t.root);

    for (i, profile) in t.profiles.iter().enumerate() {
        let ploc = format!("{loc}.profiles[{i}]");
        if profile.is_empty() || profile.contains('/') || profile.contains('\\') {
            issues.push(&ploc, "must be a single directory name or glob");
        } else if profile == ".." || profile == "." {
            issues.push(&ploc, "must not be . or ..");
        } else {
            check_glob(issues, &ploc, profile);
        }
    }

    if t.paths.is_empty() {
        issues.push(format!("{loc}.paths"), "must not be empty");
    }
    for (i, path) in t.paths.iter().enumerate() {
        let ploc = format!("{loc}.paths[{i}]");
        if check_relative(issues, &ploc, path) {
            check_glob(issues, &ploc, path);
            if risk == Risk::Risky && path.starts_with("**") {
                issues.push(&ploc, "risky rules must not start a pattern with **");
            }
        }
    }
    for (i, path) in t.exclude.iter().enumerate() {
        let ploc = format!("{loc}.exclude[{i}]");
        if check_relative(issues, &ploc, path) {
            check_glob(issues, &ploc, path);
        }
    }

    if let Some(age) = &t.min_age {
        if parse_age(age).is_none() {
            issues.push(
                format!("{loc}.min_age"),
                format!("invalid age {age:?}: use e.g. \"7d\" or \"12h\""),
            );
        }
    }
}

/// Checks a `{VAR}/relative/path` value.
fn check_var_path(issues: &mut Issues, loc: &str, os: Os, path: &str) {
    let Some((name, rest)) = vars::split(path) else {
        issues.push(loc, "must start with a path variable, e.g. {HOME}/...");
        return;
    };
    match vars::find(name) {
        None => issues.push(loc, format!("unknown path variable {{{name}}}")),
        Some(var) if !var.os.contains(&os) => {
            issues.push(loc, format!("{{{name}}} is not available on {os:?}"));
        }
        Some(_) => {}
    }
    if !rest.is_empty() {
        check_relative(issues, loc, rest);
        if rest.contains(['*', '?', '[', '{']) {
            issues.push(loc, "must not contain glob characters");
        }
    }
}

/// Checks that a path is relative, uses `/` and never leaves its base.
/// Returns `true` if no problem was found.
fn check_relative(issues: &mut Issues, loc: &str, path: &str) -> bool {
    let problem = if path.is_empty() {
        Some("must not be empty")
    } else if path.contains('\\') {
        Some("use / as the path separator")
    } else if path.starts_with('/') || path.starts_with('~') || has_drive_letter(path) {
        Some("must be relative")
    } else if path.split('/').any(|c| c == ".." || c == ".") {
        Some("must not contain . or .. components")
    } else if path.split('/').any(str::is_empty) {
        Some("must not contain empty components (//)")
    } else {
        None
    };
    match problem {
        Some(msg) => {
            issues.push(loc, msg);
            false
        }
        None => true,
    }
}

fn check_glob(issues: &mut Issues, loc: &str, pattern: &str) {
    if let Err(e) = Glob::new(pattern) {
        issues.push(loc, format!("invalid glob: {e}"));
    }
}

fn has_drive_letter(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parses an age like `7d`, `12h` or `30m`.
pub fn parse_age(s: &str) -> Option<Duration> {
    let unit = s.chars().last()?;
    let n: u64 = s[..s.len() - unit.len_utf8()].parse().ok()?;
    let secs = match unit {
        'd' => n.checked_mul(86_400)?,
        'h' => n.checked_mul(3_600)?,
        'm' => n.checked_mul(60)?,
        _ => return None,
    };
    (n > 0).then(|| Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_str;

    const VALID: &str = r#"
schema = 1

[app]
id = "chrome"
name = "Google Chrome"
detect.windows = "{LOCALAPPDATA}/Google/Chrome/User Data"
processes = { windows = ["chrome.exe"] }

[[rule]]
id = "chrome.cache"
name = "Cache"
category = "browser"
risk = "safe"
why = "Cached web content."
requires_closed = true

  [[rule.target]]
  os = "windows"
  root = "{LOCALAPPDATA}/Google/Chrome/User Data"
  profiles = ["Default", "Profile *"]
  paths = ["Cache/Cache_Data/**", "GPUCache/**"]
"#;

    fn issues_for(src: &str) -> Vec<String> {
        let file = parse_str(src).expect("parses");
        validate(&file).into_iter().map(|i| i.to_string()).collect()
    }

    fn with_target(paths: &str, extra: &str) -> String {
        VALID.replace(
            r#"paths = ["Cache/Cache_Data/**", "GPUCache/**"]"#,
            &format!("paths = {paths}\n{extra}"),
        )
    }

    fn assert_issue(src: &str, needle: &str) {
        let issues = issues_for(src);
        assert!(
            issues.iter().any(|i| i.contains(needle)),
            "expected an issue containing {needle:?}, got {issues:?}"
        );
    }

    #[test]
    fn valid_file_has_no_issues() {
        assert_eq!(issues_for(VALID), Vec::<String>::new());
        let file = parse_str(VALID).unwrap();
        assert!(file.rules[0].default_enabled());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let src = VALID.replace("requires_closed = true", "requires_closed = true\nfoo = 1");
        assert!(parse_str(&src).is_err());
    }

    #[test]
    fn rejects_escaping_and_absolute_paths() {
        assert_issue(&with_target(r#"["../x"]"#, ""), "must not contain . or ..");
        assert_issue(&with_target(r#"["/etc/x"]"#, ""), "must be relative");
        assert_issue(&with_target(r#"["C:/x"]"#, ""), "must be relative");
        assert_issue(
            &with_target(r#"["a\\b"]"#, ""),
            "use / as the path separator",
        );
        assert_issue(&with_target(r#"[]"#, ""), "must not be empty");
    }

    #[test]
    fn rejects_bad_roots() {
        let src = VALID.replace(
            r#"root = "{LOCALAPPDATA}/Google/Chrome/User Data""#,
            r#"root = "C:/Users""#,
        );
        assert_issue(&src, "must start with a path variable");
        let src = VALID.replace(
            r#"root = "{LOCALAPPDATA}/Google/Chrome/User Data""#,
            r#"root = "{XDG_CACHE}/x""#,
        );
        assert_issue(&src, "not available on Windows");
        let src = VALID.replace(
            r#"root = "{LOCALAPPDATA}/Google/Chrome/User Data""#,
            r#"root = "{NOPE}/x""#,
        );
        assert_issue(&src, "unknown path variable");
    }

    #[test]
    fn rejects_bad_ids_and_empty_why() {
        assert_issue(
            &VALID.replace(r#"id = "chrome.cache""#, r#"id = "firefox.cache""#),
            "rule id must look like",
        );
        assert_issue(
            &VALID.replace(r#"why = "Cached web content.""#, r#"why = " ""#),
            "why must not be empty",
        );
    }

    #[test]
    fn risky_rules_cannot_start_with_double_star() {
        let src = with_target(r#"["**/x"]"#, "").replace(r#"risk = "safe""#, r#"risk = "risky""#);
        assert_issue(&src, "must not start a pattern with **");
    }

    #[test]
    fn handler_rules() {
        let src = r#"
schema = 1
[app]
id = "apt"
name = "APT"

[[rule]]
id = "apt.cache"
name = "Package cache"
category = "system"
risk = "safe"
why = "Downloaded packages that are already installed."
elevation = true
handler = "linux.apt_clean"
os = "linux"
"#;
        assert_eq!(issues_for(src), Vec::<String>::new());
        assert_issue(&src.replace("linux.apt_clean", "rm -rf"), "unknown handler");
        assert_issue(&src.replace("os = \"linux\"\n", ""), "must set `os`");
    }

    #[test]
    fn min_age_parsing() {
        assert_eq!(parse_age("7d"), Some(Duration::from_secs(7 * 86_400)));
        assert_eq!(parse_age("12h"), Some(Duration::from_secs(12 * 3_600)));
        assert_eq!(parse_age("0d"), None);
        assert_eq!(parse_age("7"), None);
        assert_eq!(parse_age("d"), None);
        assert_issue(
            &with_target(r#"["x/**"]"#, r#"min_age = "soon""#),
            "invalid age",
        );
    }

    #[test]
    fn duplicate_ids_across_files() {
        let a = parse_str(VALID).unwrap();
        let b = parse_str(VALID).unwrap();
        let issues = validate_set([&a, &b]);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("more than one file"))
        );
    }
}
