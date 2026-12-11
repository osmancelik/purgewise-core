//! Runs every `rules/**/*.test.toml` file (format: docs/RULES.md#rule-tests).
//!
//! Each case builds a sandbox for its OS, then proves three things:
//! 1. the scan plans exactly the `remove` entries;
//! 2. cleaning removes exactly those (and nothing else, canaries included);
//! 3. undo puts everything back as it was.
//!
//! It also requires every bundled rule to be covered by at least one case on
//! every OS it has targets for.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use purgewise_engine::{Control, Engine, OnConflict, ScanOptions, Selection};
use purgewise_platform::NoProcesses;
use purgewise_rules::{RuleSet, TestCase, TestFile, parse_tests};
use purgewise_testkit::{EntryKind, Sandbox};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn test_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            test_files(&path, out);
        } else if path.to_string_lossy().ends_with(".test.toml") {
            out.push(path);
        }
    }
}

fn run_case(rules: &RuleSet, file: &str, case: &TestCase) -> Result<(), String> {
    let sb = Sandbox::new(case.os);
    for f in &case.files {
        let b = sb.file(f.path());
        if let TestFile::Detailed { size, age_days, .. } = f {
            let b = b.size(*size);
            if *age_days > 0 {
                b.age_days(*age_days);
            }
        }
    }
    let data = tempfile::tempdir().unwrap();
    let engine = Engine::new(rules.clone(), &sb, NoProcesses, data.path().to_path_buf())
        .map_err(|e| e.to_string())?;
    let ctl = Control::default();
    sb.checkpoint();
    let baseline = sb.snapshot();

    let opts = ScanOptions {
        selection: Selection {
            rules: case.rules.clone(),
            ..Default::default()
        },
        elevated: false,
    };
    let plan = engine.scan(&opts, &ctl).map_err(|e| e.to_string())?;
    for r in &plan.rules {
        if r.status != purgewise_engine::RuleStatus::Ready {
            return Err(format!("rule {} is {:?}", r.id, r.status));
        }
    }
    let planned: BTreeSet<String> = plan
        .items
        .iter()
        .map(|i| sb.normalize(&i.path).unwrap())
        .collect();
    let expected: BTreeSet<String> = case.remove.iter().cloned().collect();
    if planned != expected {
        return Err(format!(
            "planned removals differ\n    missing: {:?}\n    unexpected: {:?}",
            expected.difference(&planned).collect::<Vec<_>>(),
            planned.difference(&expected).collect::<Vec<_>>()
        ));
    }

    let report = engine.execute(&plan, &ctl).map_err(|e| e.to_string())?;
    if !report.skipped.is_empty() || !report.failed.is_empty() {
        return Err(format!(
            "clean problems: {:?} {:?}",
            report.skipped, report.failed
        ));
    }
    // A removed directory takes everything below it along.
    let mut removed: Vec<String> = Vec::new();
    for path in &case.remove {
        removed.push(path.clone());
        if baseline.get(path).is_some_and(|e| e.kind == EntryKind::Dir) {
            let prefix = format!("{path}/");
            removed.extend(
                baseline
                    .paths()
                    .filter(|p| p.starts_with(&prefix))
                    .map(String::from),
            );
        }
    }
    let removed: Vec<&str> = removed.iter().map(String::as_str).collect();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sb.assert_only_removed(&removed)
    }))
    .map_err(|_| format!("{file}: clean changed more than planned (see panic above)"))?;

    engine
        .undo(&report.txn, OnConflict::Skip, &ctl)
        .map_err(|e| e.to_string())?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sb.assert_unchanged()))
        .map_err(|_| format!("{file}: undo did not restore everything (see panic above)"))?;
    Ok(())
}

#[test]
fn bundled_rule_tests_pass() {
    let rules = RuleSet::load_dir(&rules_dir()).unwrap();
    let mut files = Vec::new();
    test_files(&rules_dir(), &mut files);
    files.sort();

    let mut covered = BTreeSet::new();
    let mut failures = Vec::new();
    let mut count = 0;
    for path in &files {
        let name = path
            .strip_prefix(rules_dir())
            .unwrap()
            .display()
            .to_string();
        let tests = parse_tests(&std::fs::read_to_string(path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        for case in &tests.cases {
            count += 1;
            for id in &case.rules {
                covered.insert((id.clone(), case.os));
            }
            if let Err(e) = run_case(&rules, &name, case) {
                failures.push(format!("{name} [{}]: {e}", case.name));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "rule tests failed:\n  {}",
        failures.join("\n  ")
    );

    let mut uncovered = Vec::new();
    for (_, rule) in rules.rules() {
        let oses: BTreeSet<_> = rule.targets.iter().map(|t| t.os).collect();
        for os in oses {
            if !covered.contains(&(rule.id.clone(), os)) {
                uncovered.push(format!("{} on {os}", rule.id));
            }
        }
    }
    assert!(
        uncovered.is_empty(),
        "rules without a test case: {}",
        uncovered.join(", ")
    );
    assert!(count > 0);
}
