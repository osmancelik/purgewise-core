//! OS-specific integrations behind a common interface.

pub mod fsx;
pub mod process;
pub mod resolver;
pub mod system;

pub use fsx::{data_dir, is_link};
pub use process::{NoProcesses, ProcessProbe, SystemProcesses};
pub use purgewise_rules::Os;
pub use resolver::{PathResolver, resolve_path};
pub use system::SystemResolver;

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
