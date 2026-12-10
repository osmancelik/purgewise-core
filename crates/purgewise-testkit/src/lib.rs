//! Sandbox filesystem fixtures and safety assertions for Purgewise tests.
//!
//! This crate is a dev-dependency only and never ships in a release build.
//!
//! A [`Sandbox`] is a temporary directory that stands in for the real system:
//!
//! - Every path variable of the target OS (`{HOME}`, `{LOCALAPPDATA}`, ...)
//!   maps to its own directory inside the sandbox. The sandbox implements
//!   [`PathResolver`], so the engine resolves rules into it.
//! - Canary files are planted in protected places (documents, `.ssh`, a git
//!   repository) and in an `outside` directory next to the variables. They
//!   must survive every test.
//! - [`Sandbox::checkpoint`] records the full tree; [`Sandbox::assert_only_removed`]
//!   then proves that exactly the expected entries were removed and nothing
//!   else was added, changed or removed.
//!
//! ```
//! use purgewise_rules::Os;
//! use purgewise_testkit::Sandbox;
//!
//! let sb = Sandbox::new(Os::Windows);
//! sb.file("{LOCALAPPDATA}/App/Cache/a.bin").size(1024).age_days(10);
//! sb.checkpoint();
//! std::fs::remove_file(sb.path("{LOCALAPPDATA}/App/Cache/a.bin")).unwrap();
//! sb.assert_only_removed(&["{LOCALAPPDATA}/App/Cache/a.bin"]);
//! ```

mod sandbox;
mod snapshot;

pub use sandbox::{CANARIES, FileBuilder, LinkError, Sandbox};
pub use snapshot::{Diff, Entry, EntryKind, Snapshot};

#[doc(no_inline)]
pub use purgewise_platform::PathResolver;
