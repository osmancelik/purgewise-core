//! End-to-end tests of the `purgewise` binary against a sandbox.
//!
//! Debug builds of the CLI read `PURGEWISE_TEST_*` variables and resolve every
//! path inside the sandbox (see `src/sandbox.rs`), so these tests never touch
//! the real system.

use std::path::Path;
use std::process::{Command, Output};

use purgewise_rules::Os;
use purgewise_testkit::Sandbox;
use tempfile::TempDir;

const RULES: &str = r#"
schema = 1
[app]
id = "demo"
name = "Demo App"
[[rule]]
id = "demo.cache"
name = "Cache"
category = "app"
risk = "safe"
why = "Rebuilt by the app when needed."
  [[rule.target]]
  os = "linux"
  root = "{XDG_CACHE}/demo"
  paths = ["**"]
[[rule]]
id = "demo.history"
name = "History"
category = "privacy"
risk = "review"
why = "Forgets recently opened files."
  [[rule.target]]
  os = "linux"
  root = "{XDG_DATA}/demo"
  paths = ["recent.db"]
"#;

struct Env {
    sb: Sandbox,
    rules: TempDir,
    data: TempDir,
}

impl Env {
    fn new() -> Self {
        let sb = Sandbox::new(Os::Linux);
        sb.file("{XDG_CACHE}/demo/a.bin").size(2048);
        sb.file("{XDG_CACHE}/demo/b/c.bin").size(100);
        sb.file("{XDG_DATA}/demo/recent.db").size(10);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("demo.toml"), RULES).unwrap();
        Self {
            sb,
            rules,
            data: tempfile::tempdir().unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_purgewise"))
            .arg("--rules-dir")
            .arg(self.rules.path())
            .args(args)
            .env("PURGEWISE_TEST_ROOT", self.sb.root())
            .env("PURGEWISE_TEST_OS", "linux")
            .env("PURGEWISE_TEST_DATA", self.data.path())
            .output()
            .unwrap()
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn data_dir(e: &Env) -> &Path {
    e.data.path()
}

#[test]
fn scan_reports_and_changes_nothing() {
    let e = Env::new();
    e.sb.checkpoint();
    let out = e.run(&["scan", "--verbose"]);
    assert!(out.status.success());
    e.sb.assert_unchanged();
    insta::assert_snapshot!(stdout(&out));
}

#[test]
fn clean_dry_run_changes_nothing() {
    let e = Env::new();
    e.sb.checkpoint();
    let out = e.run(&["clean", "--dry-run", "--include-review"]);
    assert!(out.status.success());
    e.sb.assert_unchanged();
    insta::assert_snapshot!(stdout(&out));
}

#[test]
fn clean_without_a_terminal_needs_yes() {
    let e = Env::new();
    e.sb.checkpoint();
    let out = e.run(&["clean"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes"));
    e.sb.assert_unchanged();
}

#[test]
fn clean_history_undo_purge() {
    let e = Env::new();
    e.sb.checkpoint();

    let out = e.run(&["clean", "--yes"]);
    assert!(out.status.success(), "{}", stdout(&out));
    let text = stdout(&out);
    assert!(
        text.contains("Moved 2 items (2.1 KiB) to quarantine."),
        "{text}"
    );
    e.sb.assert_only_removed(&["{XDG_CACHE}/demo/a.bin", "{XDG_CACHE}/demo/b/c.bin"]);

    let history = e.run(&["history", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    assert_eq!(json[0]["held_items"], 2);
    assert_eq!(json[0]["status"], "in_quarantine");

    let out = e.run(&["undo", "--last"]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).starts_with("Restored 2 items (2.1 KiB)"));
    e.sb.assert_unchanged();

    let out = e.run(&["quarantine", "purge", "--all", "--yes"]);
    assert!(out.status.success());
    assert_eq!(stdout(&e.run(&["history"])), "No cleanups on record.\n");
    assert!(data_dir(&e).join("quarantine").is_dir());
    e.sb.assert_unchanged();
}

#[test]
fn rules_list_and_show() {
    let e = Env::new();
    insta::assert_snapshot!(stdout(&e.run(&["rules", "list"])));
    insta::assert_snapshot!(stdout(&e.run(&["rules", "show", "demo.history"])));
    let lint = Command::new(env!("CARGO_BIN_EXE_purgewise"))
        .args(["rules", "lint"])
        .arg(e.rules.path())
        .output()
        .unwrap();
    assert_eq!(stdout(&lint), "ok: 2 rules in 1 files\n");
}
