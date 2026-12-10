//! Property tests: no target path can ever leave its root.

use proptest::prelude::*;
use purgewise_rules::{parse_str, validate};

fn rule_with_path(path: &str) -> String {
    format!(
        r#"
schema = 1
[app]
id = "app"
name = "App"

[[rule]]
id = "app.cache"
name = "Cache"
category = "app"
risk = "safe"
why = "Test."

  [[rule.target]]
  os = "linux"
  root = "{{XDG_CACHE}}/app"
  paths = [{path:?}]
"#
    )
}

fn issues(path: &str) -> Vec<String> {
    let file = parse_str(&rule_with_path(path)).expect("parses");
    validate(&file).into_iter().map(|i| i.to_string()).collect()
}

fn segment() -> impl Strategy<Value = String> {
    "[A-Za-z0-9 _.-]{1,10}".prop_filter("not a dot component", |s| s != "." && s != "..")
}

proptest! {
    #[test]
    fn plain_relative_paths_are_accepted(segs in prop::collection::vec(segment(), 1..6)) {
        let path = segs.join("/");
        prop_assert!(issues(&path).is_empty(), "{path:?}: {:?}", issues(&path));
    }

    #[test]
    fn any_parent_component_is_rejected(
        segs in prop::collection::vec(segment(), 0..5),
        at in 0usize..6,
        dot in prop::sample::select(vec!["..", "."]),
    ) {
        let mut segs = segs;
        let at = at.min(segs.len());
        segs.insert(at, dot.to_string());
        let path = segs.join("/");
        prop_assert!(!issues(&path).is_empty(), "{path:?} was accepted");
    }

    #[test]
    fn absolute_and_backslash_paths_are_rejected(
        segs in prop::collection::vec(segment(), 1..5),
        prefix in prop::sample::select(vec!["/", "C:/", "~/", "\\\\server\\", "D:"]),
    ) {
        let path = format!("{prefix}{}", segs.join("/"));
        prop_assert!(!issues(&path).is_empty(), "{path:?} was accepted");
    }
}
