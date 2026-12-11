//! The protected path list: places the engine never touches, whatever a rule says.

use std::path::{Component, Path, PathBuf};

use purgewise_platform::{PathResolver, resolve_path};
use purgewise_rules::{Os, vars};

/// Folders under `{HOME}` that hold user data or secrets, on every OS.
const HOME_TREES: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Pictures",
    "Videos",
    "Movies",
    "OneDrive",
    "iCloud Drive",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
];

/// Extra protected trees per OS.
const OS_TREES: &[(Os, &str)] = &[
    (Os::Macos, "{LIBRARY}/Keychains"),
    (Os::Macos, "{LIBRARY}/Mobile Documents"),
    (Os::Linux, "{XDG_DATA}/keyrings"),
];

/// Paths that a plan item may never be, be inside, or contain.
///
/// Two kinds of entries:
/// - **roots** (every path variable, e.g. `{HOME}`, `{LOCALAPPDATA}`): an item
///   may live below them, but may not be the root itself or one of its parents;
/// - **trees** (documents, `.ssh`, keychains, Purgewise's own data, ...):
///   nothing inside them, and nothing that contains them.
///
/// In addition, any path with a `.git` component is protected.
#[derive(Debug, Clone, Default)]
pub struct Protected {
    roots: Vec<PathBuf>,
    trees: Vec<PathBuf>,
}

impl Protected {
    /// The standard list for `resolver`, plus `extra` trees (e.g. the quarantine directory).
    pub fn new(resolver: &dyn PathResolver, extra: &[PathBuf]) -> Self {
        let os = resolver.target_os();
        let roots = vars::VARS
            .iter()
            .filter(|v| v.os.contains(&os))
            .filter_map(|v| resolver.resolve(v.name))
            .collect();
        let mut trees: Vec<PathBuf> = HOME_TREES
            .iter()
            .filter_map(|t| resolve_path(resolver, &format!("{{HOME}}/{t}")))
            .collect();
        trees.extend(
            OS_TREES
                .iter()
                .filter(|(o, _)| *o == os)
                .filter_map(|(_, spec)| resolve_path(resolver, spec)),
        );
        trees.extend(extra.iter().cloned());
        Self { roots, trees }
    }

    /// True if the engine must not touch `path`.
    pub fn contains(&self, path: &Path) -> bool {
        path.components()
            .any(|c| matches!(c, Component::Normal(n) if n == ".git"))
            || self.roots.iter().any(|r| r.starts_with(path))
            || self
                .trees
                .iter()
                .any(|t| path.starts_with(t) || t.starts_with(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl PathResolver for Fixed {
        fn target_os(&self) -> Os {
            Os::Macos
        }
        fn resolve(&self, var: &str) -> Option<PathBuf> {
            let home = PathBuf::from("/Users/u");
            Some(match var {
                "HOME" => home,
                "LIBRARY" => home.join("Library"),
                "CACHES" => home.join("Library/Caches"),
                "APP_SUPPORT" => home.join("Library/Application Support"),
                "LOGS" => home.join("Library/Logs"),
                "TEMP" => PathBuf::from("/tmp/x"),
                _ => return None,
            })
        }
    }

    #[test]
    fn protects_roots_trees_and_git() {
        let p = Protected::new(
            &Fixed,
            &[PathBuf::from(
                "/Users/u/Library/Application Support/Purgewise",
            )],
        );
        // Roots and their parents.
        assert!(p.contains(Path::new("/Users/u")));
        assert!(p.contains(Path::new("/Users")));
        assert!(p.contains(Path::new("/Users/u/Library/Caches")));
        // Below a root is fine.
        assert!(!p.contains(Path::new("/Users/u/Library/Caches/com.app/x")));
        // Trees, inside and around.
        assert!(p.contains(Path::new("/Users/u/Documents/a.txt")));
        assert!(p.contains(Path::new("/Users/u/.ssh")));
        assert!(p.contains(Path::new("/Users/u/Library/Keychains/login.keychain-db")));
        assert!(p.contains(Path::new(
            "/Users/u/Library/Application Support/Purgewise/q"
        )));
        // Any .git component.
        assert!(p.contains(Path::new("/Users/u/Library/Caches/x/.git/HEAD")));
        assert!(!p.contains(Path::new("/Users/u/Library/Caches/x/.github")));
    }
}
