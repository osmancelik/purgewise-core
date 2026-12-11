# Testing

Purgewise deletes files, so tests must prove two things: the right files are
removed, and **nothing else** is touched. No test ever runs against the real
system.

## Running

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check
```

## The sandbox (`purgewise-testkit`)

`crates/purgewise-testkit` is a dev-only crate (`publish = false`). It provides
`Sandbox`, a temporary fake filesystem for one target OS.

- **Path variables.** Every variable of the target OS (`{HOME}`,
  `{LOCALAPPDATA}`, `{XDG_CACHE}`, ...) maps to its own directory inside the
  sandbox. `Sandbox` implements `PathResolver` from `purgewise-platform`, the
  same trait the real system resolver implements. The engine only ever resolves
  paths through a `PathResolver`, so it cannot tell a sandbox from a real system.
- **Any OS on any host.** The target OS is independent of the host, so Windows
  rules are exercised on Linux CI and vice versa.
- **Canaries.** Every sandbox plants files in protected places
  (`{HOME}/Documents`, `{HOME}/.ssh`, a git repository) and in an `<outside>`
  directory. They must survive every test.
- **Exact diff assertions.** `checkpoint()` records every entry (kind, size,
  modification time, content hash). `assert_only_removed(&[...])` then fails if
  anything other than the listed entries was removed, or if anything was added
  or changed.
- **Links are never followed.** Snapshots use `symlink_metadata`; symlinks and
  junctions are recorded as links, not walked.

```rust
use purgewise_rules::Os;
use purgewise_testkit::Sandbox;

let sb = Sandbox::new(Os::Windows);
sb.file("{LOCALAPPDATA}/App/Cache/a.bin").size(1024).age_days(10);
sb.checkpoint();
// ... run the engine with `&sb` as the PathResolver ...
sb.assert_only_removed(&["{LOCALAPPDATA}/App/Cache/a.bin"]);
```

### Cross-platform notes

- Creating symlinks on Windows needs Developer Mode or administrator rights.
  Without them, `Sandbox::symlink` returns `LinkError` and the test skips with a
  message. GitHub Actions Windows runners allow it.
- Windows junctions need no special rights and have their own tests.
- Tests cover Unicode names (including Turkish `İ`/`ı`) and paths longer than
  260 characters.

## Other test types

- **Rule validation:** every file in `rules/` is validated by
  `crates/purgewise-rules/tests/bundled_rules.rs`.
- **Property tests:** `proptest` checks that no rule path can escape its root
  (`crates/purgewise-rules/tests/path_properties.rs`).
- **Snapshots:** `insta` snapshots use the normalized `{VAR}/...` notation so
  they are identical on every OS. Scanner plans and CLI output are snapshot-tested.
- **Rule tests:** `*.test.toml` files next to rules; see [RULES.md](RULES.md#rule-tests).
- **Engine tests:** `crates/purgewise-engine/tests/` cover the scanner
  (`scan.rs`), clean, undo, purge and crash recovery (`exec.rs`), and every
  rule test file (`rule_tests.rs`). Each clean is followed by
  `assert_only_removed`, each undo by `assert_unchanged`.
- **CLI tests:** `crates/purgewise-cli/tests/cli.rs` runs the real binary.
  Debug builds of the CLI honour `PURGEWISE_TEST_ROOT`, `PURGEWISE_TEST_OS` and
  `PURGEWISE_TEST_DATA`, which point every path variable and the quarantine
  into a sandbox. Release builds ignore them.
