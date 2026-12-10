//! OS-specific integrations behind a common interface.

pub mod resolver;

pub use purgewise_rules::Os;
pub use resolver::{PathResolver, resolve_path};

/// Returns the operating system of the current build, if it is supported.
pub const fn current_os() -> Option<Os> {
    if cfg!(target_os = "windows") {
        Some(Os::Windows)
    } else if cfg!(target_os = "macos") {
        Some(Os::Macos)
    } else if cfg!(target_os = "linux") {
        Some(Os::Linux)
    } else {
        None
    }
}
