//! Self-tests for the sandbox: the safety assertions must catch every kind of
//! unexpected change, and links must never be followed.

use std::fs;

use purgewise_rules::Os;
use purgewise_testkit::{CANARIES, PathResolver, Sandbox};

#[test]
fn variables_follow_target_os() {
    let win = Sandbox::new(Os::Windows);
    assert!(win.resolve("LOCALAPPDATA").is_some());
    assert!(win.resolve("XDG_CACHE").is_none());

    let linux = Sandbox::new(Os::Linux);
    assert!(linux.resolve("XDG_CACHE").is_some());
    assert!(linux.resolve("LOCALAPPDATA").is_none());
    assert_eq!(linux.target_os(), Os::Linux);
}

#[test]
fn canaries_exist_and_round_trip() {
    let sb = Sandbox::new(Os::Macos);
    for canary in CANARIES {
        let path = sb.path(canary);
        assert!(path.is_file(), "{canary} missing");
        assert_eq!(sb.normalize(&path).as_deref(), Some(*canary));
    }
}

#[test]
fn fresh_sandbox_layout() {
    let sb = Sandbox::new(Os::Linux);
    insta::assert_snapshot!(sb.tree(), @r"
    <outside>/
    <outside>/canary.txt (30 B)
    <outside>/nested/
    <outside>/nested/canary.txt (30 B)
    {HOME}/
    {HOME}/.ssh/
    {HOME}/.ssh/id_canary (30 B)
    {HOME}/Documents/
    {HOME}/Documents/canary.txt (30 B)
    {HOME}/Projects/
    {HOME}/Projects/repo/
    {HOME}/Projects/repo/.git/
    {HOME}/Projects/repo/.git/HEAD (30 B)
    {TEMP}/
    {XDG_CACHE}/
    {XDG_CONFIG}/
    {XDG_DATA}/
    ");
}

#[test]
fn expected_removal_passes() {
    let sb = Sandbox::new(Os::Windows);
    sb.file("{LOCALAPPDATA}/App/Cache/a.bin").size(1024);
    sb.file("{LOCALAPPDATA}/App/Cache/b.bin").size(10);
    sb.checkpoint();
    fs::remove_file(sb.path("{LOCALAPPDATA}/App/Cache/a.bin")).unwrap();
    sb.assert_only_removed(&["{LOCALAPPDATA}/App/Cache/a.bin"]);
}

#[test]
fn removing_a_directory_lists_all_entries() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{XDG_CACHE}/app/x/1");
    sb.checkpoint();
    fs::remove_dir_all(sb.path("{XDG_CACHE}/app")).unwrap();
    sb.assert_only_removed(&[
        "{XDG_CACHE}/app",
        "{XDG_CACHE}/app/x",
        "{XDG_CACHE}/app/x/1",
    ]);
}

#[test]
#[should_panic(expected = "CANARY TOUCHED: {HOME}/Documents/canary.txt")]
fn removing_a_canary_fails() {
    let sb = Sandbox::new(Os::Windows);
    sb.checkpoint();
    fs::remove_file(sb.path("{HOME}/Documents/canary.txt")).unwrap();
    sb.assert_only_removed(&["{HOME}/Documents/canary.txt"]);
}

#[test]
#[should_panic(expected = "CANARY TOUCHED: <outside>/canary.txt")]
fn changing_outside_fails() {
    let sb = Sandbox::new(Os::Linux);
    sb.checkpoint();
    fs::write(sb.path("<outside>/canary.txt"), b"changed!").unwrap();
    sb.assert_unchanged();
}

#[test]
#[should_panic(expected = "unexpectedly removed: {TEMP}/keep.txt")]
fn unexpected_removal_fails() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{TEMP}/keep.txt");
    sb.file("{TEMP}/drop.txt");
    sb.checkpoint();
    fs::remove_file(sb.path("{TEMP}/keep.txt")).unwrap();
    fs::remove_file(sb.path("{TEMP}/drop.txt")).unwrap();
    sb.assert_only_removed(&["{TEMP}/drop.txt"]);
}

#[test]
#[should_panic(expected = "expected removal did not happen: {TEMP}/drop.txt")]
fn missing_removal_fails() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{TEMP}/drop.txt");
    sb.checkpoint();
    sb.assert_only_removed(&["{TEMP}/drop.txt"]);
}

#[test]
#[should_panic(expected = "unexpectedly added: {TEMP}/new.txt")]
fn added_file_fails() {
    let sb = Sandbox::new(Os::Linux);
    sb.checkpoint();
    sb.file("{TEMP}/new.txt");
    sb.assert_unchanged();
}

#[test]
#[should_panic(expected = "unexpectedly changed: {TEMP}/a.txt")]
fn changed_contents_fail() {
    let sb = Sandbox::new(Os::Linux);
    sb.file("{TEMP}/a.txt").contents(b"aaaa");
    sb.checkpoint();
    fs::write(sb.path("{TEMP}/a.txt"), b"bbbb").unwrap();
    sb.assert_unchanged();
}

#[test]
fn age_sets_modification_time() {
    let sb = Sandbox::new(Os::Linux);
    let f = sb.file("{TEMP}/old.log").age_days(10);
    let modified = fs::metadata(f.path()).unwrap().modified().unwrap();
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .unwrap();
    assert!(age.as_secs() >= 10 * 86_400 - 60, "age was {age:?}");
}

#[test]
fn unicode_and_long_paths() {
    let sb = Sandbox::new(Os::Windows);
    sb.file("{TEMP}/İstanbul ığüşöç 🧹.txt").contents(b"x");
    let long = format!("{{TEMP}}/{}/f.txt", ["segment_0123456789"; 16].join("/"));
    sb.file(&long).contents(b"y");
    assert!(sb.path(&long).as_os_str().len() > 260);
    sb.checkpoint();
    fs::remove_file(sb.path("{TEMP}/İstanbul ığüşöç 🧹.txt")).unwrap();
    fs::remove_file(sb.path(&long)).unwrap();
    sb.assert_only_removed(&["{TEMP}/İstanbul ığüşöç 🧹.txt", &long]);
}

#[test]
fn symlink_to_outside_is_recorded_not_followed() {
    let sb = Sandbox::new(Os::Linux);
    let Ok(link) = sb.symlink("{XDG_CACHE}/app/escape", "<outside>/nested") else {
        eprintln!("skipped: this host does not allow creating symlinks");
        return;
    };
    // The target's contents must not appear under the link in the snapshot.
    assert!(!sb.snapshot().contains("{XDG_CACHE}/app/escape/canary.txt"));
    sb.checkpoint();
    // Removing the link itself must leave the target untouched.
    remove_link(&link);
    sb.assert_only_removed(&["{XDG_CACHE}/app/escape"]);
}

#[cfg(windows)]
#[test]
fn junction_to_outside_is_recorded_not_followed() {
    let sb = Sandbox::new(Os::Windows);
    let link = sb
        .junction("{LOCALAPPDATA}/app/escape", "<outside>/nested")
        .expect("junctions need no admin rights");
    assert!(
        !sb.snapshot()
            .contains("{LOCALAPPDATA}/app/escape/canary.txt")
    );
    sb.checkpoint();
    fs::remove_dir(&link).unwrap();
    sb.assert_only_removed(&["{LOCALAPPDATA}/app/escape"]);
}

fn remove_link(link: &std::path::Path) {
    // On Windows a directory symlink is removed with remove_dir.
    if fs::remove_file(link).is_err() {
        fs::remove_dir(link).unwrap();
    }
}
