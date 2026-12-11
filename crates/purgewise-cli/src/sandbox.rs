//! Test hook: run the CLI against a fake filesystem.
//!
//! Only compiled into debug builds. When `PURGEWISE_TEST_ROOT`,
//! `PURGEWISE_TEST_OS` and `PURGEWISE_TEST_DATA` are set, every path variable
//! resolves to `$PURGEWISE_TEST_ROOT/vars/<NAME>` (the layout of the testkit
//! sandbox), no application counts as running, and quarantine lives in
//! `$PURGEWISE_TEST_DATA`. Release builds always use the real system.

use std::path::PathBuf;

use purgewise_platform::{NoProcesses, PathResolver};
use purgewise_rules::{Os, vars};

pub struct DirResolver {
    root: PathBuf,
    os: Os,
}

impl PathResolver for DirResolver {
    fn target_os(&self) -> Os {
        self.os
    }

    fn resolve(&self, var: &str) -> Option<PathBuf> {
        let def = vars::find(var)?;
        def.os
            .contains(&self.os)
            .then(|| self.root.join("vars").join(var))
    }
}

#[cfg(debug_assertions)]
pub fn from_env() -> Option<(DirResolver, NoProcesses, PathBuf)> {
    let root = std::env::var_os("PURGEWISE_TEST_ROOT")?;
    let os = match std::env::var("PURGEWISE_TEST_OS").ok()?.as_str() {
        "windows" => Os::Windows,
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        _ => return None,
    };
    let data = std::env::var_os("PURGEWISE_TEST_DATA")?;
    Some((
        DirResolver {
            root: root.into(),
            os,
        },
        NoProcesses,
        data.into(),
    ))
}

#[cfg(not(debug_assertions))]
pub fn from_env() -> Option<(DirResolver, NoProcesses, PathBuf)> {
    None
}
