//! Checks whether applications are running, for rules with `requires_closed`.

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Tells which of the given process names are currently running.
pub trait ProcessProbe {
    /// Returns the subset of `names` that has at least one running process.
    fn running(&self, names: &[String]) -> Vec<String>;
}

impl<T: ProcessProbe + ?Sized> ProcessProbe for &T {
    fn running(&self, names: &[String]) -> Vec<String> {
        (**self).running(names)
    }
}

/// A probe that reports nothing as running. Used in tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProcesses;

impl ProcessProbe for NoProcesses {
    fn running(&self, _names: &[String]) -> Vec<String> {
        Vec::new()
    }
}

/// Lists the real processes of the current machine.
///
/// Names are compared case-insensitively against both the process name and
/// the executable's file name (`chrome.exe` on Windows, `Google Chrome` on
/// macOS, `chrome` on Linux). The executable name matters on Linux, where the
/// process name is cut to 15 characters.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcesses;

impl ProcessProbe for SystemProcesses {
    fn running(&self, names: &[String]) -> Vec<String> {
        if names.is_empty() {
            return Vec::new();
        }
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let mut running: Vec<String> = Vec::new();
        for p in sys.processes().values() {
            running.push(p.name().to_string_lossy().to_lowercase());
            if let Some(exe) = p.exe().and_then(|e| e.file_name()) {
                running.push(exe.to_string_lossy().to_lowercase());
            }
        }
        names
            .iter()
            .filter(|n| running.contains(&n.to_lowercase()))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_nothing_that_does_not_exist() {
        let names = vec!["purgewise-no-such-process-xyz".to_string()];
        assert!(SystemProcesses.running(&names).is_empty());
        assert!(SystemProcesses.running(&[]).is_empty());
    }

    #[test]
    fn finds_the_test_process_itself() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().to_uppercase();
        assert_eq!(
            SystemProcesses.running(std::slice::from_ref(&name)),
            vec![name]
        );
    }
}
