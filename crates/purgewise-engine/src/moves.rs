//! Moving entries in and out of quarantine.

use std::fs;
use std::io;
use std::path::Path;

use purgewise_platform::is_link;

use crate::journal::remove_any;
use crate::plan::{EntryKind, Fingerprint};

/// Moves `from` to `to` (which must not exist). A rename when both are on the
/// same volume; otherwise a verified copy followed by removal of the source.
pub(crate) fn move_entry(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
            if let Err(e) = copy_tree(from, to) {
                let _ = remove_any(to);
                return Err(e);
            }
            remove_any(from)
        }
        Err(e) => Err(e),
    }
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if is_link(&meta) {
        return Err(io::Error::other("refusing to copy a link"));
    }
    if meta.is_dir() {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else {
        fs::copy(from, to)?;
        let copied = fs::File::open(to)?;
        copied.sync_all()?;
        if copied.metadata()?.len() != meta.len() {
            return Err(io::Error::other("copy verification failed"));
        }
    }
    Ok(())
}

/// Why an entry is no longer safe to move, or `None` if it is unchanged.
pub(crate) fn changed(path: &Path, root: &Path, expected: &Fingerprint) -> Option<&'static str> {
    if !path.starts_with(root) || path == root {
        return Some("outside its rule root");
    }
    if let Some(reason) = link_between(root, path) {
        return Some(reason);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Some("no longer exists"),
    };
    if is_link(&meta) {
        return Some("became a link");
    }
    let kind = if meta.is_dir() {
        EntryKind::Dir
    } else {
        EntryKind::File
    };
    let same = kind == expected.kind
        && meta.modified().ok() == expected.modified
        && (kind == EntryKind::Dir || meta.len() == expected.size);
    (!same).then_some("changed since the scan")
}

/// Checks `root` and every existing directory between it and `path`
/// (exclusive) for links. `path` itself is checked by the caller.
pub(crate) fn link_between(root: &Path, path: &Path) -> Option<&'static str> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<_> = rel.components().collect();
    let mut dir = root.to_path_buf();
    let check = |dir: &Path| match fs::symlink_metadata(dir) {
        Ok(m) if is_link(&m) => Some(Some("a parent directory became a link")),
        Ok(_) => None,
        Err(_) => Some(None), // Does not exist: nothing below it exists either.
    };
    if let Some(found) = check(&dir) {
        return found;
    }
    for c in &parts[..parts.len().saturating_sub(1)] {
        dir.push(c);
        if let Some(found) = check(&dir) {
            return found;
        }
    }
    None
}
