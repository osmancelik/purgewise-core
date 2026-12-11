//! Scanner tests. Every test runs in a sandbox and also proves that scanning
//! changes nothing on disk.

use purgewise_engine::{
    CleanPlan, Control, Protected, RuleStatus, ScanOptions, Selection, SkipReason, scan,
};
use purgewise_platform::{NoProcesses, ProcessProbe};
use purgewise_rules::{Os, RuleSet, parse_str};
use purgewise_testkit::Sandbox;

fn rules(src: &str) -> RuleSet {
    RuleSet::from_files(vec![parse_str(src).expect("parse")]).expect("valid")
}

fn run_with(sb: &Sandbox, set: &RuleSet, sel: Selection, probe: &dyn ProcessProbe) -> CleanPlan {
    sb.checkpoint();
    let protected = Protected::new(sb, &[]);
    let opts = ScanOptions {
        selection: sel,
        elevated: false,
    };
    let plan = scan(set, sb, probe, &protected, &opts, &Control::default()).expect("scan");
    sb.assert_unchanged();
    plan
}

fn run(sb: &Sandbox, set: &RuleSet) -> CleanPlan {
    run_with(sb, set, Selection::default(), &NoProcesses)
}

fn displays(plan: &CleanPlan) -> Vec<&str> {
    plan.items.iter().map(|i| i.display.as_str()).collect()
}

fn skipped(plan: &CleanPlan) -> Vec<(&str, &SkipReason)> {
    plan.skipped
        .iter()
        .map(|s| (s.display.as_str(), &s.reason))
        .collect()
}

const CHROME: &str = r#"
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

[[rule]]
id = "chrome.cookies"
name = "Cookies"
category = "privacy"
risk = "review"
why = "Signs you out of websites."
requires_closed = true
  [[rule.target]]
  os = "windows"
  root = "{LOCALAPPDATA}/Google/Chrome/User Data"
  profiles = ["Default", "Profile *"]
  paths = ["Network/Cookies", "Network/Cookies-journal"]
"#;

const UD: &str = "{LOCALAPPDATA}/Google/Chrome/User Data";

fn chrome_sandbox() -> Sandbox {
    let sb = Sandbox::new(Os::Windows);
    sb.file(&format!("{UD}/Default/Cache/Cache_Data/f_000001"))
        .size(1000);
    sb.file(&format!("{UD}/Default/Cache/Cache_Data/index"))
        .size(24);
    sb.file(&format!("{UD}/Profile 2/GPUCache/data_0"))
        .size(4096);
    sb.file(&format!("{UD}/Default/Bookmarks")).size(10);
    sb.file(&format!("{UD}/Default/Network/Cookies")).size(300);
    sb.file(&format!("{UD}/System Profile/Cache/Cache_Data/x"))
        .size(7);
    sb
}

#[test]
fn plans_matching_files_in_every_profile() {
    let sb = chrome_sandbox();
    let plan = run(&sb, &rules(CHROME));
    assert_eq!(
        displays(&plan),
        [
            format!("{UD}/Default/Cache/Cache_Data/f_000001"),
            format!("{UD}/Default/Cache/Cache_Data/index"),
            format!("{UD}/Profile 2/GPUCache/data_0"),
        ]
    );
    let cache = plan.rule("chrome.cache").unwrap();
    assert_eq!((cache.items, cache.bytes), (3, 5120));
    assert_eq!(cache.status, RuleStatus::Ready);
    // `review` rules are off by default.
    assert!(plan.rule("chrome.cookies").is_none());
    assert_eq!(plan.cleanable_bytes(), 5120);
}

#[test]
fn review_rules_need_opt_in_or_an_explicit_id() {
    let sb = chrome_sandbox();
    let set = rules(CHROME);
    let opt_in = Selection {
        include_review: true,
        ..Default::default()
    };
    let plan = run_with(&sb, &set, opt_in, &NoProcesses);
    assert_eq!(plan.rule("chrome.cookies").unwrap().items, 1);

    let by_id = Selection {
        rules: vec!["chrome.cookies".into()],
        ..Default::default()
    };
    let plan = run_with(&sb, &set, by_id, &NoProcesses);
    assert_eq!(displays(&plan), [format!("{UD}/Default/Network/Cookies")]);

    let by_app = Selection {
        rules: vec!["chrome".into()],
        ..Default::default()
    };
    let plan = run_with(&sb, &set, by_app, &NoProcesses);
    assert!(plan.rule("chrome.cache").is_some() && plan.rule("chrome.cookies").is_none());
}

#[test]
fn unknown_ids_are_an_error() {
    let sb = chrome_sandbox();
    let opts = ScanOptions {
        selection: Selection {
            rules: vec!["nope.cache".into()],
            ..Default::default()
        },
        elevated: false,
    };
    let protected = Protected::new(&sb, &[]);
    let err = scan(
        &rules(CHROME),
        &sb,
        &NoProcesses,
        &protected,
        &opts,
        &Control::default(),
    );
    assert!(err.is_err());
}

#[test]
fn not_installed_apps_are_reported_not_scanned() {
    let sb = Sandbox::new(Os::Windows);
    let plan = run(&sb, &rules(CHROME));
    assert_eq!(
        plan.rule("chrome.cache").unwrap().status,
        RuleStatus::NotInstalled
    );
    assert!(plan.items.is_empty());
}

#[test]
fn running_apps_block_the_rule_but_items_are_listed() {
    struct ChromeRunning;
    impl ProcessProbe for ChromeRunning {
        fn running(&self, names: &[String]) -> Vec<String> {
            names
                .iter()
                .filter(|n| *n == "chrome.exe")
                .cloned()
                .collect()
        }
    }
    let sb = chrome_sandbox();
    let plan = run_with(&sb, &rules(CHROME), Selection::default(), &ChromeRunning);
    let cache = plan.rule("chrome.cache").unwrap();
    assert_eq!(
        cache.status,
        RuleStatus::AppRunning {
            apps: vec!["chrome.exe".into()]
        }
    );
    assert_eq!(cache.items, 3);
    assert_eq!(plan.cleanable_bytes(), 0);
}

const HOME_WIDE: &str = r#"
schema = 1
[app]
id = "wide"
name = "Wide"
[[rule]]
id = "wide.all"
name = "Everything in home"
category = "system"
risk = "review"
why = "Test rule that matches everything."
  [[rule.target]]
  os = "linux"
  root = "{HOME}"
  paths = ["**"]
"#;

#[test]
fn protected_paths_are_never_planned() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{HOME}/junk.tmp").size(5);
    let plan = run_with(
        &sb,
        &rules(HOME_WIDE),
        Selection {
            rules: vec!["wide.all".into()],
            ..Default::default()
        },
        &NoProcesses,
    );
    // Only the junk file. Documents, .ssh and the git repository hold the
    // sandbox canaries; the XDG directories are path variable roots.
    let d = displays(&plan);
    assert!(d.contains(&"{HOME}/junk.tmp"), "{d:?}");
    for item in &d {
        assert!(!item.contains("canary") && !item.contains(".git"), "{item}");
    }
    // Protected directories are not even entered.
    assert_eq!(
        skipped(&plan),
        [
            ("{HOME}/.ssh", &SkipReason::Protected),
            ("{HOME}/Documents", &SkipReason::Protected),
            ("{HOME}/Projects/repo/.git", &SkipReason::Protected),
        ]
    );
}

const LINUX_CACHE: &str = r#"
schema = 1
[app]
id = "app"
name = "App"
[[rule]]
id = "app.cache"
name = "Cache"
category = "app"
risk = "safe"
why = "Test cache."
  [[rule.target]]
  os = "linux"
  root = "{XDG_CACHE}/app"
  paths = ["**"]
  exclude = ["keep/**"]
  min_age = "1d"
[[rule]]
id = "app.dirs"
name = "Whole dirs"
category = "app"
risk = "safe"
why = "Test dirs."
  [[rule.target]]
  os = "linux"
  root = "{XDG_CACHE}/other"
  paths = ["blob-*"]
  mode = "path"
"#;

#[test]
fn min_age_exclude_and_path_mode() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{XDG_CACHE}/app/old.bin").size(10).age_days(3);
    sb.file("{XDG_CACHE}/app/new.bin").size(10);
    sb.file("{XDG_CACHE}/app/keep/old.bin").size(10).age_days(3);
    sb.file("{XDG_CACHE}/other/blob-1/a").size(100);
    sb.file("{XDG_CACHE}/other/blob-1/sub/b").size(23);
    sb.file("{XDG_CACHE}/other/notes.txt").size(1);
    let plan = run(&sb, &rules(LINUX_CACHE));
    assert_eq!(
        displays(&plan),
        ["{XDG_CACHE}/app/old.bin", "{XDG_CACHE}/other/blob-1"]
    );
    assert_eq!(plan.rule("app.dirs").unwrap().bytes, 123);
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{XDG_CACHE}/app/real.bin").size(1).age_days(3);
    sb.symlink("{XDG_CACHE}/app/escape", "<outside>").unwrap();
    sb.symlink("{XDG_CACHE}/app/file-link", "<outside>/canary.txt")
        .unwrap();
    let plan = run(&sb, &rules(LINUX_CACHE));
    assert_eq!(displays(&plan), ["{XDG_CACHE}/app/real.bin"]);
    let s = skipped(&plan);
    assert!(s.contains(&("{XDG_CACHE}/app/escape", &SkipReason::Link)));
    assert!(s.contains(&("{XDG_CACHE}/app/file-link", &SkipReason::Link)));
}

#[cfg(unix)]
#[test]
fn linked_roots_are_skipped() {
    let sb = Sandbox::new(Os::Linux);
    sb.dir("<outside>/elsewhere");
    sb.file("<outside>/elsewhere/x").age_days(3);
    sb.symlink("{XDG_CACHE}/app", "<outside>/elsewhere")
        .unwrap();
    let plan = run(&sb, &rules(LINUX_CACHE));
    assert!(plan.items.is_empty());
    assert_eq!(skipped(&plan), [("{XDG_CACHE}/app", &SkipReason::Link)]);
}

#[cfg(windows)]
#[test]
fn junctions_are_never_followed() {
    let sb = chrome_sandbox();
    sb.dir("<outside>/nested");
    sb.junction(&format!("{UD}/Default/GPUCache"), "<outside>/nested")
        .unwrap();
    sb.junction(&format!("{UD}/Profile 9"), "<outside>")
        .unwrap();
    let plan = run(&sb, &rules(CHROME));
    assert_eq!(plan.rule("chrome.cache").unwrap().items, 3);
    let s = skipped(&plan);
    assert!(
        s.contains(&(&*format!("{UD}/Default/GPUCache"), &SkipReason::Link)),
        "{s:?}"
    );
    assert!(
        s.contains(&(&*format!("{UD}/Profile 9"), &SkipReason::Link)),
        "{s:?}"
    );
}

#[test]
fn plan_snapshot() {
    let sb = chrome_sandbox();
    let plan = run(&sb, &rules(CHROME));
    let mut out = String::new();
    for r in &plan.rules {
        out += &format!(
            "rule {} [{}] {:?}: {} items, {} bytes\n",
            r.id, r.risk, r.status, r.items, r.bytes
        );
    }
    for i in &plan.items {
        out += &format!("  {} ({} bytes)\n", i.display, i.fingerprint.size);
    }
    insta::assert_snapshot!(out);
}
