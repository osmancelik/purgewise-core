//! Small filesystem helpers shared by the engine and the CLI.

use std::fs::Metadata;
use std::path::PathBuf;

use purgewise_rules::Os;

use crate::{PathResolver, resolve_path};

/// True if `meta` (from `symlink_metadata`) is a symbolic link, a Windows
/// junction or any other Windows reparse point.
///
/// The engine never follows or moves such entries. On Windows every reparse
/// point counts, not only links: cloud placeholders (OneDrive), deduplicated
/// files and mount points must not be touched either.
pub fn is_link(meta: &Metadata) -> bool {
    meta.file_type().is_symlink() || is_reparse_point(meta)
}

#[cfg(windows)]
fn is_reparse_point(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &Metadata) -> bool {
    false
}

/// The directory where Purgewise keeps its own data (quarantine, journal).
///
/// - Windows: `{LOCALAPPDATA}/Purgewise`
/// - macOS: `{APP_SUPPORT}/Purgewise`
/// - Linux: `{XDG_DATA}/purgewise`
///
/// The CLI and the desktop app use the same directory, so a cleanup done in
/// one can be undone in the other.
pub fn data_dir(resolver: &dyn PathResolver) -> Option<PathBuf> {
    let spec = match resolver.target_os() {
        Os::Windows => "{LOCALAPPDATA}/Purgewise",
        Os::Macos => "{APP_SUPPORT}/Purgewise",
        Os::Linux => "{XDG_DATA}/purgewise",
    };
    resolve_path(resolver, spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn regular_entries_are_not_links() {
        let dir = std::env::temp_dir();
        assert!(!is_link(&fs::symlink_metadata(&dir).unwrap()));
        let exe = std::env::current_exe().unwrap();
        assert!(!is_link(&fs::symlink_metadata(exe).unwrap()));
    }
}
