//! The real [`PathResolver`] for the machine the program runs on.

use std::path::PathBuf;

use purgewise_rules::Os;

use crate::{PathResolver, current_os};

/// Resolves path variables with OS APIs for the current machine.
///
/// - Windows: Known Folders (`SHGetKnownFolderPath`).
/// - macOS: the standard `~/Library` locations.
/// - Linux: the XDG Base Directory specification (`$XDG_CACHE_HOME`, ...,
///   falling back to `~/.cache`, `~/.config` and `~/.local/share`).
///
/// Only variables of the host OS resolve; everything else returns `None`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl PathResolver for SystemResolver {
    fn target_os(&self) -> Os {
        // Rules for unsupported hosts never resolve: `resolve` returns `None`.
        current_os().unwrap_or(Os::Linux)
    }

    fn resolve(&self, var: &str) -> Option<PathBuf> {
        current_os()?;
        match var {
            "HOME" => home_dir(),
            "TEMP" => Some(std::env::temp_dir()),
            _ => resolve_os(var),
        }
    }
}

#[cfg(windows)]
fn home_dir() -> Option<PathBuf> {
    known_folders::get_known_folder_path(known_folders::KnownFolder::Profile)
}

#[cfg(not(windows))]
fn home_dir() -> Option<PathBuf> {
    std::env::home_dir().filter(|p| p.is_absolute())
}

#[cfg(windows)]
fn resolve_os(var: &str) -> Option<PathBuf> {
    use known_folders::{KnownFolder, get_known_folder_path};
    let folder = match var {
        "LOCALAPPDATA" => KnownFolder::LocalAppData,
        "APPDATA" => KnownFolder::RoamingAppData,
        "PROGRAMDATA" => KnownFolder::ProgramData,
        "WINDIR" => KnownFolder::Windows,
        _ => return None,
    };
    get_known_folder_path(folder)
}

#[cfg(target_os = "macos")]
fn resolve_os(var: &str) -> Option<PathBuf> {
    let library = home_dir()?.join("Library");
    match var {
        "LIBRARY" => Some(library),
        "CACHES" => Some(library.join("Caches")),
        "APP_SUPPORT" => Some(library.join("Application Support")),
        "LOGS" => Some(library.join("Logs")),
        _ => None,
    }
}

/// XDG Base Directory specification: the environment variable if it holds an
/// absolute path, otherwise the default below `$HOME`.
#[cfg(target_os = "linux")]
fn resolve_os(var: &str) -> Option<PathBuf> {
    let (env, default) = match var {
        "XDG_CACHE" => ("XDG_CACHE_HOME", ".cache"),
        "XDG_CONFIG" => ("XDG_CONFIG_HOME", ".config"),
        "XDG_DATA" => ("XDG_DATA_HOME", ".local/share"),
        _ => return None,
    };
    std::env::var_os(env)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| Some(home_dir()?.join(default)))
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn resolve_os(_var: &str) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use purgewise_rules::vars;

    #[test]
    fn resolves_every_variable_of_the_host_os() {
        let Some(os) = current_os() else { return };
        for var in vars::VARS.iter().filter(|v| v.os.contains(&os)) {
            let path = SystemResolver
                .resolve(var.name)
                .unwrap_or_else(|| panic!("{} did not resolve", var.name));
            assert!(path.is_absolute(), "{} -> {}", var.name, path.display());
        }
    }

    #[test]
    fn other_os_variables_do_not_resolve() {
        let Some(os) = current_os() else { return };
        for var in vars::VARS.iter().filter(|v| !v.os.contains(&os)) {
            assert_eq!(SystemResolver.resolve(var.name), None, "{}", var.name);
        }
    }
}
