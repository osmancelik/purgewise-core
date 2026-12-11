use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::Hasher;
use std::path::Path;
use std::time::SystemTime;

use crate::Sandbox;

/// What kind of filesystem entry a snapshot recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    /// A symbolic link or junction, with its raw target. Never followed.
    Link(String),
}

/// One recorded filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// Hash of the file contents (0 for directories and links).
    pub hash: u64,
}

/// The full state of a sandbox at one point in time, keyed by normalized path.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    entries: BTreeMap<String, Entry>,
}

/// Differences between two snapshots, as sorted normalized paths.
#[derive(Debug, Default)]
pub struct Diff {
    pub removed: Vec<String>,
    pub added: Vec<String>,
    pub changed: Vec<String>,
}

impl Snapshot {
    pub(crate) fn take(sb: &Sandbox) -> Self {
        let mut snap = Snapshot::default();
        walk(sb, &sb.root().join("vars"), &mut snap.entries);
        // The outside directory itself is recorded too, so removing it is caught.
        let outside = sb.root().join("outside");
        if let Ok(meta) = fs::symlink_metadata(&outside) {
            let modified = meta.modified().ok();
            snap.entries.insert(
                "<outside>".to_string(),
                Entry {
                    kind: EntryKind::Dir,
                    size: 0,
                    modified,
                    hash: 0,
                },
            );
        }
        walk(sb, &outside, &mut snap.entries);
        snap
    }

    /// Whether the snapshot contains the normalized path.
    pub fn contains(&self, path: &str) -> bool {
        self.entries.contains_key(path)
    }

    /// All recorded normalized paths, sorted.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// The recorded entry for a normalized path.
    pub fn get(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    pub(crate) fn diff(&self, after: &Snapshot) -> Diff {
        let mut d = Diff::default();
        for (path, entry) in &self.entries {
            match after.entries.get(path) {
                None => d.removed.push(path.clone()),
                Some(e) if e.kind != entry.kind || e.size != entry.size || e.hash != entry.hash => {
                    d.changed.push(path.clone())
                }
                // Directory mtimes change when children are removed; only
                // compare mtimes of files and links.
                Some(e) if entry.kind != EntryKind::Dir && e.modified != entry.modified => {
                    d.changed.push(path.clone())
                }
                Some(_) => {}
            }
        }
        for path in after.entries.keys() {
            if !self.entries.contains_key(path) {
                d.added.push(path.clone());
            }
        }
        d
    }

    /// A sorted, OS-independent listing: one line per entry.
    pub fn tree(&self) -> String {
        self.entries
            .iter()
            .map(|(path, e)| match &e.kind {
                EntryKind::Dir => format!("{path}/"),
                EntryKind::File => format!("{path} ({} B)", e.size),
                EntryKind::Link(_) => format!("{path} -> (link)"),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn walk(sb: &Sandbox, dir: &Path, out: &mut BTreeMap<String, Entry>) {
    let Ok(read) = fs::read_dir(dir) else { return };
    for item in read.flatten() {
        let path = item.path();
        // symlink_metadata never follows links or junctions.
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let Some(key) = sb.normalize(&path) else {
            continue;
        };
        let modified = meta.modified().ok();
        let entry = if is_link(&path, &meta) {
            let target = fs::read_link(&path)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            Entry {
                kind: EntryKind::Link(target),
                size: 0,
                modified,
                hash: 0,
            }
        } else if meta.is_dir() {
            walk(sb, &path, out);
            Entry {
                kind: EntryKind::Dir,
                size: 0,
                modified,
                hash: 0,
            }
        } else {
            Entry {
                kind: EntryKind::File,
                size: meta.len(),
                modified,
                hash: hash_file(&path),
            }
        };
        out.insert(key, entry);
    }
}

fn is_link(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if junction::exists(path).unwrap_or(false) {
            return true;
        }
    }
    let _ = path;
    false
}

fn hash_file(path: &Path) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(&fs::read(path).unwrap_or_default());
    h.finish()
}
