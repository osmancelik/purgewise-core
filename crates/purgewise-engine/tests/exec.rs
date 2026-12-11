//! Executor, undo, purge and crash recovery, all inside a sandbox.
//!
//! The quarantine lives in its own temp directory, outside the sandbox, so
//! `assert_only_removed` sees exactly what a cleanup did to the "system".

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use purgewise_engine::journal::Event;
use purgewise_engine::{
    Control, Engine, OnConflict, OpRecord, PurgePolicy, ScanOptions, Selection, TxnStatus,
};
use purgewise_platform::ProcessProbe;
use purgewise_rules::{Os, RuleSet, parse_str};
use purgewise_testkit::Sandbox;
use tempfile::TempDir;

const RULES: &str = r#"
schema = 1
[app]
id = "app"
name = "App"
processes = { linux = ["app-bin"] }
[[rule]]
id = "app.cache"
name = "Cache"
category = "app"
risk = "safe"
why = "Test cache."
requires_closed = true
  [[rule.target]]
  os = "linux"
  root = "{XDG_CACHE}/app"
  paths = ["**"]
[[rule]]
id = "app.blobs"
name = "Blobs"
category = "app"
risk = "safe"
why = "Whole directories."
  [[rule.target]]
  os = "linux"
  root = "{XDG_CACHE}/blobs"
  paths = ["blob-*"]
  mode = "path"
"#;

#[derive(Default)]
struct Toggle(AtomicBool);

impl ProcessProbe for Toggle {
    fn running(&self, names: &[String]) -> Vec<String> {
        if self.0.load(Ordering::Relaxed) {
            names.to_vec()
        } else {
            Vec::new()
        }
    }
}

struct Fixture {
    sb: Sandbox,
    _data: TempDir,
    probe: Toggle,
}

impl Fixture {
    fn new() -> Self {
        let sb = Sandbox::new(Os::Linux);
        sb.file("{XDG_CACHE}/app/a.bin").size(100);
        sb.file("{XDG_CACHE}/app/sub/b.bin").size(20);
        sb.file("{XDG_CACHE}/blobs/blob-1/x").size(3);
        sb.file("{XDG_CACHE}/blobs/blob-1/deep/y").size(4);
        sb.file("{XDG_CACHE}/blobs/readme").size(1);
        Self {
            sb,
            _data: tempfile::tempdir().unwrap(),
            probe: Toggle::default(),
        }
    }

    fn engine(&self) -> Engine<&Sandbox, &Toggle> {
        let rules = RuleSet::from_files(vec![parse_str(RULES).unwrap()]).unwrap();
        Engine::new(
            rules,
            &self.sb,
            &self.probe,
            self._data.path().to_path_buf(),
        )
        .unwrap()
    }
}

const CLEANED: &[&str] = &[
    "{XDG_CACHE}/app/a.bin",
    "{XDG_CACHE}/app/sub/b.bin",
    "{XDG_CACHE}/blobs/blob-1",
    "{XDG_CACHE}/blobs/blob-1/deep",
    "{XDG_CACHE}/blobs/blob-1/deep/y",
    "{XDG_CACHE}/blobs/blob-1/x",
];

fn ctl() -> Control {
    Control::default()
}

#[test]
fn clean_then_undo_restores_everything_exactly() {
    let fx = Fixture::new();
    let engine = fx.engine();
    fx.sb.checkpoint();

    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    let report = engine.execute(&plan, &ctl()).unwrap();
    assert_eq!((report.moved, report.bytes), (3, 127));
    assert!(report.skipped.is_empty() && report.failed.is_empty());
    fx.sb.assert_only_removed(CLEANED);

    let history = engine.history().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, report.txn);
    assert_eq!(history[0].status, TxnStatus::InQuarantine);
    assert_eq!((history[0].held_items, history[0].held_bytes), (3, 127));

    let undo = engine.undo(&report.txn, OnConflict::Skip, &ctl()).unwrap();
    assert_eq!((undo.restored, undo.bytes), (3, 127));
    fx.sb.assert_unchanged();
    assert_eq!(engine.history().unwrap()[0].status, TxnStatus::Restored);

    // Undoing twice is harmless.
    let again = engine.undo(&report.txn, OnConflict::Skip, &ctl()).unwrap();
    assert_eq!(again.restored, 0);
    fx.sb.assert_unchanged();
}

#[test]
fn items_changed_since_the_scan_are_left_alone() {
    let fx = Fixture::new();
    let engine = fx.engine();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    fx.sb.file("{XDG_CACHE}/app/a.bin").size(999);
    fs::remove_file(fx.sb.path("{XDG_CACHE}/app/sub/b.bin")).unwrap();
    fx.sb.checkpoint();

    let report = engine.execute(&plan, &ctl()).unwrap();
    let reasons: Vec<_> = report
        .skipped
        .iter()
        .map(|p| (p.display.as_str(), p.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        [
            ("{XDG_CACHE}/app/a.bin", "changed since the scan"),
            ("{XDG_CACHE}/app/sub/b.bin", "no longer exists"),
        ]
    );
    fx.sb.assert_only_removed(&CLEANED[2..]);
}

#[test]
fn an_app_started_after_the_scan_blocks_its_rule() {
    let fx = Fixture::new();
    let engine = fx.engine();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    fx.probe.0.store(true, Ordering::Relaxed);
    fx.sb.checkpoint();

    let report = engine.execute(&plan, &ctl()).unwrap();
    assert_eq!(report.skipped.len(), 2);
    assert!(
        report
            .skipped
            .iter()
            .all(|p| p.reason == "the application is running")
    );
    fx.sb.assert_only_removed(&CLEANED[2..]);
}

#[test]
fn restore_conflicts_skip_by_default_or_rename() {
    let fx = Fixture::new();
    let engine = fx.engine();
    let plan = engine
        .scan(
            &ScanOptions {
                selection: Selection {
                    rules: vec!["app.cache".into()],
                    ..Default::default()
                },
                elevated: false,
            },
            &ctl(),
        )
        .unwrap();
    let report = engine.execute(&plan, &ctl()).unwrap();
    // The app rebuilds one file.
    fx.sb.file("{XDG_CACHE}/app/a.bin").contents(b"new");

    let first = engine.undo(&report.txn, OnConflict::Skip, &ctl()).unwrap();
    assert_eq!(first.restored, 1);
    assert_eq!(first.skipped.len(), 1);
    assert_eq!(
        engine.history().unwrap()[0].status,
        TxnStatus::PartlyRestored
    );
    assert_eq!(
        fs::read(fx.sb.path("{XDG_CACHE}/app/a.bin")).unwrap(),
        b"new"
    );

    let second = engine
        .undo(&report.txn, OnConflict::Rename, &ctl())
        .unwrap();
    assert_eq!(second.restored, 1);
    assert_eq!(
        fs::read(fx.sb.path("{XDG_CACHE}/app/a.bin")).unwrap(),
        b"new"
    );
    let restored = fx.sb.path("{XDG_CACHE}/app/a (restored).bin");
    assert_eq!(fs::metadata(restored).unwrap().len(), 100);
    assert_eq!(engine.history().unwrap()[0].status, TxnStatus::Restored);
}

#[test]
fn purge_deletes_expired_quarantine_for_good() {
    let fx = Fixture::new();
    let engine = fx.engine().with_retention(Duration::ZERO);
    fx.sb.checkpoint();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    let report = engine.execute(&plan, &ctl()).unwrap();

    let purged = engine.purge(&PurgePolicy::Expired).unwrap();
    assert_eq!(purged.txns, std::slice::from_ref(&report.txn));
    assert_eq!((purged.items, purged.bytes), (3, 127));
    assert!(engine.history().unwrap().is_empty());
    assert!(engine.undo(&report.txn, OnConflict::Skip, &ctl()).is_err());
    fx.sb.assert_only_removed(CLEANED);
}

#[test]
fn purge_keeps_unexpired_quarantine() {
    let fx = Fixture::new();
    let engine = fx.engine();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    engine.execute(&plan, &ctl()).unwrap();
    assert!(engine.purge(&PurgePolicy::Expired).unwrap().txns.is_empty());
    assert_eq!(engine.purge(&PurgePolicy::All).unwrap().items, 3);
}

#[test]
fn a_cancelled_run_moves_nothing() {
    let fx = Fixture::new();
    let engine = fx.engine();
    fx.sb.checkpoint();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    let c = ctl();
    c.cancel();
    let report = engine.execute(&plan, &c).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.moved, 0);
    fx.sb.assert_unchanged();
}

/// Writes a transaction by hand, as if the process died right after
/// journaling the intent of its second move.
#[test]
fn interrupted_runs_are_recovered() {
    let fx = Fixture::new();
    let engine = fx.engine();
    let plan = engine.scan(&ScanOptions::default(), &ctl()).unwrap();
    fx.sb.checkpoint();

    let id = "20260101-000000-dead";
    let txn = engine.store().dir().join(id);
    fs::create_dir_all(txn.join("files")).unwrap();
    let now = std::time::SystemTime::now();
    let mut lines = vec![Event::Begin {
        txn: id.into(),
        os: Os::Linux,
        engine: "test".into(),
        created_at: now,
        expires_at: now + Duration::from_secs(3600),
    }];
    for (seq, item) in plan.items.iter().take(2).enumerate() {
        let seq = seq as u32 + 1;
        lines.push(Event::Intent {
            seq,
            rule_id: item.rule_id.clone(),
            display: item.display.clone(),
            op: OpRecord::QuarantinePath {
                original: item.path.clone(),
                root: item.root.clone(),
                stored: format!("{seq:06}"),
                fingerprint: item.fingerprint,
            },
        });
    }
    // The first move completed (file moved, `done` never written); the second never started.
    fs::rename(&plan.items[0].path, txn.join("files/000001")).unwrap();
    let journal: String = lines
        .iter()
        .map(|e| serde_json::to_string(e).unwrap() + "\n")
        .collect::<String>()
        + "{\"event\":\"do"; // torn last line
    fs::write(txn.join("journal.jsonl"), journal).unwrap();

    // Any mutating operation recovers first.
    engine.purge(&PurgePolicy::Expired).unwrap();
    let state = engine.store().load(id).unwrap();
    assert!(state.committed);
    assert_eq!(engine.history().unwrap()[0].held_items, 1);

    let undo = engine.undo(id, OnConflict::Skip, &ctl()).unwrap();
    assert_eq!(undo.restored, 1);
    fx.sb.assert_unchanged();
}
