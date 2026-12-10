use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use purgewise_platform::{PathResolver, resolve_path};
use purgewise_rules::{Os, vars};
use tempfile::TempDir;

use crate::snapshot::Snapshot;

/// Name of the directory, next to the variable directories, that stands for
/// "anything outside the sandboxed user locations". Nothing in it may ever change.
const OUTSIDE: &str = "outside";

/// Canary files planted in every sandbox. They must never be removed or changed.
///
/// Paths use the same `{VAR}/...` notation as rules; `<outside>/...` is the
/// outside directory.
pub const CANARIES: &[&str] = &[
    "{HOME}/Documents/canary.txt",
    "{HOME}/.ssh/id_canary",
    "{HOME}/Projects/repo/.git/HEAD",
    "<outside>/canary.txt",
    "<outside>/nested/canary.txt",
];

/// A temporary fake filesystem for one target OS. Removed when dropped.
pub struct Sandbox {
    dir: TempDir,
    os: Os,
    baseline: RefCell<Option<Snapshot>>,
}

/// Returned when the host does not allow creating a link
/// (e.g. symlinks on Windows without Developer Mode).
#[derive(Debug)]
pub struct LinkError(pub std::io::Error);

impl Sandbox {
    /// Creates a sandbox for `os` with all variable directories and canaries.
    pub fn new(os: Os) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("purgewise-sandbox-")
            .tempdir()
            .expect("create sandbox temp dir");
        let sb = Self {
            dir,
            os,
            baseline: RefCell::new(None),
        };
        for var in vars::VARS.iter().filter(|v| v.os.contains(&os)) {
            fs::create_dir_all(sb.var_dir(var.name)).expect("create variable dir");
        }
        fs::create_dir_all(sb.root().join(OUTSIDE)).expect("create outside dir");
        for canary in CANARIES {
            sb.file(canary).contents(b"canary - must never be removed");
        }
        sb
    }

    /// The target OS this sandbox simulates.
    pub fn os(&self) -> Os {
        self.os
    }

    /// The sandbox root directory.
    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    fn var_dir(&self, name: &str) -> PathBuf {
        self.root().join("vars").join(name)
    }

    /// Resolves `{VAR}/rel/path` or `<outside>/rel/path` to an absolute path
    /// inside the sandbox. Panics on anything else.
    pub fn path(&self, spec: &str) -> PathBuf {
        if let Some(rest) = spec.strip_prefix("<outside>") {
            let mut p = self.root().join(OUTSIDE);
            for c in rest.split('/').filter(|c| !c.is_empty()) {
                p.push(c);
            }
            return p;
        }
        resolve_path(self, spec)
            .unwrap_or_else(|| panic!("{spec:?} is not a valid path for {:?}", self.os))
    }

    /// Creates an empty file (and its parent directories) and returns a
    /// builder to set its size, contents and age.
    pub fn file(&self, spec: &str) -> FileBuilder {
        let path = self.path(spec);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, b"").expect("create file");
        FileBuilder { path }
    }

    /// Creates a directory (and its parents) and returns its path.
    pub fn dir(&self, spec: &str) -> PathBuf {
        let path = self.path(spec);
        fs::create_dir_all(&path).expect("create dir");
        path
    }

    /// Creates a symbolic link at `link` pointing to `target`.
    ///
    /// On Windows this needs Developer Mode or administrator rights; when not
    /// allowed it returns [`LinkError`] so the test can skip.
    pub fn symlink(&self, link: &str, target: &str) -> Result<PathBuf, LinkError> {
        let (link, target) = (self.path(link), self.path(target));
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).map_err(LinkError)?;
        #[cfg(windows)]
        {
            if target.is_dir() {
                std::os::windows::fs::symlink_dir(&target, &link).map_err(LinkError)?;
            } else {
                std::os::windows::fs::symlink_file(&target, &link).map_err(LinkError)?;
            }
        }
        Ok(link)
    }

    /// Creates an NTFS directory junction at `link` pointing to `target`.
    /// Junctions do not need administrator rights.
    #[cfg(windows)]
    pub fn junction(&self, link: &str, target: &str) -> Result<PathBuf, LinkError> {
        let (link, target) = (self.path(link), self.path(target));
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        junction::create(&target, &link).map_err(LinkError)?;
        Ok(link)
    }

    /// Takes a full snapshot of the sandbox.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot::take(self)
    }

    /// Records the current state as the baseline for the `assert_*` methods.
    pub fn checkpoint(&self) {
        *self.baseline.borrow_mut() = Some(self.snapshot());
    }

    /// Asserts that, since [`checkpoint`](Self::checkpoint), exactly the
    /// `expected` entries were removed and nothing was added or changed.
    ///
    /// `expected` uses `{VAR}/...` notation. List directories too if the
    /// operation removed them.
    pub fn assert_only_removed(&self, expected: &[&str]) {
        let baseline = self.baseline.borrow();
        let before = baseline
            .as_ref()
            .expect("call checkpoint() before assert_only_removed()");
        let after = self.snapshot();
        let diff = before.diff(&after);

        let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        expected.sort();

        let mut problems = Vec::new();
        for canary in CANARIES {
            if !after.contains(canary) || diff.changed.iter().any(|c| c == canary) {
                problems.push(format!("CANARY TOUCHED: {canary}"));
            }
        }
        for path in &diff.removed {
            if !expected.contains(path) {
                problems.push(format!("unexpectedly removed: {path}"));
            }
        }
        for path in &expected {
            if !diff.removed.contains(path) {
                problems.push(format!("expected removal did not happen: {path}"));
            }
        }
        for path in &diff.added {
            problems.push(format!("unexpectedly added: {path}"));
        }
        for path in &diff.changed {
            problems.push(format!("unexpectedly changed: {path}"));
        }
        assert!(
            problems.is_empty(),
            "sandbox safety check failed:\n  {}\n\nsandbox now:\n{}",
            problems.join("\n  "),
            after.tree()
        );
    }

    /// Asserts that nothing changed since [`checkpoint`](Self::checkpoint).
    pub fn assert_unchanged(&self) {
        self.assert_only_removed(&[]);
    }

    /// A sorted, OS-independent listing of the sandbox, for snapshot tests.
    pub fn tree(&self) -> String {
        self.snapshot().tree()
    }

    /// Converts an absolute path inside the sandbox back to `{VAR}/...` or
    /// `<outside>/...` notation. Returns `None` for paths outside the sandbox.
    pub fn normalize(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(self.root()).ok()?;
        let mut parts = rel.components().map(|c| c.as_os_str().to_string_lossy());
        let head = match parts.next()?.as_ref() {
            "vars" => format!("{{{}}}", parts.next()?),
            OUTSIDE => "<outside>".to_string(),
            _ => return None,
        };
        Some(
            std::iter::once(head)
                .chain(parts.map(|p| p.into_owned()))
                .collect::<Vec<_>>()
                .join("/"),
        )
    }
}

impl PathResolver for Sandbox {
    fn target_os(&self) -> Os {
        self.os
    }

    fn resolve(&self, var: &str) -> Option<PathBuf> {
        let def = vars::find(var)?;
        def.os.contains(&self.os).then(|| self.var_dir(var))
    }
}

/// Sets properties of a file created by [`Sandbox::file`].
pub struct FileBuilder {
    path: PathBuf,
}

impl FileBuilder {
    /// Sets the file length (sparse, filled with zeros).
    pub fn size(self, bytes: u64) -> Self {
        fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .and_then(|f| f.set_len(bytes))
            .expect("set file size");
        self
    }

    /// Replaces the file contents.
    pub fn contents(self, data: &[u8]) -> Self {
        fs::write(&self.path, data).expect("write file");
        self
    }

    /// Sets the modification time to `days` days ago.
    pub fn age_days(self, days: u64) -> Self {
        self.age(Duration::from_secs(days * 86_400))
    }

    /// Sets the modification time to `age` ago.
    pub fn age(self, age: Duration) -> Self {
        let when = SystemTime::now() - age;
        fs::File::options()
            .write(true)
            .open(&self.path)
            .and_then(|f| f.set_times(fs::FileTimes::new().set_modified(when)))
            .expect("set mtime");
        self
    }

    /// The absolute path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
