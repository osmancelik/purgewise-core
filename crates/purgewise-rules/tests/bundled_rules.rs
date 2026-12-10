//! Every rule file shipped in `rules/` must parse and validate.
//! Rule test files (`*.test.toml`) are skipped here; they are run by the engine tests.

use std::path::{Path, PathBuf};

fn rule_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read rules dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rule_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "toml")
            && !path.to_string_lossy().ends_with(".test.toml")
        {
            out.push(path);
        }
    }
}

#[test]
fn bundled_rules_are_valid() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut paths = Vec::new();
    rule_files(&root, &mut paths);
    paths.sort();

    let files: Vec<_> = paths
        .iter()
        .map(|p| purgewise_rules::load_file(p).unwrap_or_else(|e| panic!("{e}")))
        .collect();

    let issues = purgewise_rules::validate_set(&files);
    assert!(
        issues.is_empty(),
        "rule validation failed:\n{}",
        issues
            .iter()
            .map(|i| format!("  {i}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
