//! Resolution of rule path variables such as `{LOCALAPPDATA}`.
//!
//! The engine never asks the operating system for locations directly. It
//! always goes through a [`PathResolver`], so tests can map every variable
//! into a sandbox and rules for any OS can be exercised on any host.

use std::path::PathBuf;

use purgewise_rules::{Os, vars};

/// Maps path variables to real directories for one target OS.
pub trait PathResolver {
    /// The OS whose rules are being resolved. May differ from the host OS in tests.
    fn target_os(&self) -> Os;

    /// Returns the directory for a variable name without braces, e.g. `"HOME"`.
    /// Returns `None` if the variable is unknown or not available.
    fn resolve(&self, var: &str) -> Option<PathBuf>;
}

impl<T: PathResolver + ?Sized> PathResolver for &T {
    fn target_os(&self) -> Os {
        (**self).target_os()
    }

    fn resolve(&self, var: &str) -> Option<PathBuf> {
        (**self).resolve(var)
    }
}

/// Resolves a `{VAR}/relative/path` string to an absolute path.
///
/// Returns `None` if the string does not start with a variable, the variable
/// is not defined for the resolver's target OS, or the resolver cannot
/// resolve it. Rules are validated beforehand, so the relative part contains
/// no `..` components.
pub fn resolve_path(resolver: &dyn PathResolver, path: &str) -> Option<PathBuf> {
    let (name, rest) = vars::split(path)?;
    let var = vars::find(name)?;
    if !var.os.contains(&resolver.target_os()) {
        return None;
    }
    let mut out = resolver.resolve(name)?;
    for component in rest.split('/').filter(|c| !c.is_empty()) {
        out.push(component);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl PathResolver for Fixed {
        fn target_os(&self) -> Os {
            Os::Windows
        }
        fn resolve(&self, var: &str) -> Option<PathBuf> {
            Some(PathBuf::from("base").join(var))
        }
    }

    #[test]
    fn resolves_variable_paths() {
        assert_eq!(
            resolve_path(&Fixed, "{LOCALAPPDATA}/Google/Chrome"),
            Some(
                PathBuf::from("base")
                    .join("LOCALAPPDATA")
                    .join("Google")
                    .join("Chrome")
            )
        );
        assert_eq!(
            resolve_path(&Fixed, "{HOME}"),
            Some(PathBuf::from("base").join("HOME"))
        );
    }

    #[test]
    fn rejects_unavailable_or_malformed() {
        assert_eq!(resolve_path(&Fixed, "{XDG_CACHE}/x"), None);
        assert_eq!(resolve_path(&Fixed, "{NOPE}/x"), None);
        assert_eq!(resolve_path(&Fixed, "C:/x"), None);
    }
}
