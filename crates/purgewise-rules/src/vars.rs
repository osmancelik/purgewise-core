//! Path variables usable at the start of `root` and `detect` paths.
//!
//! Variables are resolved by `purgewise-platform` using OS APIs (Known
//! Folders on Windows, `NSFileManager` on macOS, the XDG spec on Linux), not
//! by reading environment variables.

use crate::schema::Os;

/// A path variable and the OSes it is defined on.
#[derive(Debug, Clone, Copy)]
pub struct Var {
    pub name: &'static str,
    pub os: &'static [Os],
}

const ALL: &[Os] = &[Os::Windows, Os::Macos, Os::Linux];
const WIN: &[Os] = &[Os::Windows];
const MAC: &[Os] = &[Os::Macos];
const LINUX: &[Os] = &[Os::Linux];

/// All supported path variables.
pub const VARS: &[Var] = &[
    Var {
        name: "HOME",
        os: ALL,
    },
    Var {
        name: "TEMP",
        os: ALL,
    },
    Var {
        name: "LOCALAPPDATA",
        os: WIN,
    },
    Var {
        name: "APPDATA",
        os: WIN,
    },
    Var {
        name: "PROGRAMDATA",
        os: WIN,
    },
    Var {
        name: "WINDIR",
        os: WIN,
    },
    Var {
        name: "LIBRARY",
        os: MAC,
    },
    Var {
        name: "CACHES",
        os: MAC,
    },
    Var {
        name: "APP_SUPPORT",
        os: MAC,
    },
    Var {
        name: "LOGS",
        os: MAC,
    },
    Var {
        name: "XDG_CACHE",
        os: LINUX,
    },
    Var {
        name: "XDG_CONFIG",
        os: LINUX,
    },
    Var {
        name: "XDG_DATA",
        os: LINUX,
    },
];

/// Looks up a variable by name.
pub fn find(name: &str) -> Option<&'static Var> {
    VARS.iter().find(|v| v.name == name)
}

/// Splits `{VAR}/rest` into `("VAR", "rest")`.
///
/// Returns `None` if the path does not start with a `{...}` variable.
/// `rest` has no leading slash and may be empty.
pub fn split(path: &str) -> Option<(&str, &str)> {
    let inner = path.strip_prefix('{')?;
    let end = inner.find('}')?;
    let name = &inner[..end];
    let rest = &inner[end + 1..];
    if !rest.is_empty() && !rest.starts_with('/') {
        return None;
    }
    Some((name, rest.trim_start_matches('/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_variable_paths() {
        assert_eq!(split("{HOME}"), Some(("HOME", "")));
        assert_eq!(split("{HOME}/a/b"), Some(("HOME", "a/b")));
        assert_eq!(split("{HOME}a"), None);
        assert_eq!(split("/etc"), None);
        assert_eq!(split("{HOME"), None);
    }

    #[test]
    fn variable_availability() {
        assert!(find("LOCALAPPDATA").unwrap().os.contains(&Os::Windows));
        assert!(!find("LOCALAPPDATA").unwrap().os.contains(&Os::Linux));
        assert!(find("NOPE").is_none());
    }
}
