# Rule format

Cleanup targets are declared in TOML files under `rules/`. The engine never
hard-codes what to clean: everything it removes comes from a rule that a human
can read and review.

## Principles

- **One file per application.** `rules/browsers/chrome.toml` holds every Chrome rule.
- **Every rule explains itself.** `why` is required and shown to the user.
- **No shell commands.** A rule either lists file targets or names a built-in
  handler implemented in Rust. Rule files can never execute arbitrary commands.
- **Write rules from official documentation and your own research.** Do not copy
  rules from other cleaners (e.g. BleachBit cleaners, winapp2.ini).

## Example

```toml
schema = 1

[app]
id = "chrome"
name = "Google Chrome"
detect.windows = "{LOCALAPPDATA}/Google/Chrome/User Data"
detect.macos = "{APP_SUPPORT}/Google/Chrome"
detect.linux = "{XDG_CONFIG}/google-chrome"
processes = { windows = ["chrome.exe"], macos = ["Google Chrome"], linux = ["chrome"] }

[[rule]]
id = "chrome.cache"
name = "Cache"
category = "browser"
risk = "safe"
why = "Cached web content. Chrome downloads it again when needed."
requires_closed = true

  [[rule.target]]
  os = "windows"
  root = "{LOCALAPPDATA}/Google/Chrome/User Data"
  profiles = ["Default", "Profile *"]
  paths = ["Cache/Cache_Data/**", "Code Cache/**", "GPUCache/**"]
```

## Reference

### File

| Key | Required | Description |
|---|---|---|
| `schema` | yes | Format version. Currently `1`. |
| `[app]` | yes | Application metadata. |
| `[[rule]]` | yes | One or more rules. |

### `[app]`

| Key | Required | Description |
|---|---|---|
| `id` | yes | Lowercase id (`[a-z0-9_-]`). Prefix of every rule id in the file. |
| `name` | yes | Display name. |
| `detect.<os>` | no | Path that exists when the app is installed. Without it, rules are always shown on that OS. |
| `processes.<os>` | no | Process names used for `requires_closed`. |

### `[[rule]]`

| Key | Required | Description |
|---|---|---|
| `id` | yes | `<app id>.<name>`, e.g. `chrome.cache`. Unique across all files. |
| `name` | yes | Display name (English). |
| `category` | yes | `system`, `browser`, `app`, `dev` or `privacy`. |
| `risk` | yes | `safe`, `review` or `risky`. Only `safe` rules are enabled by default. |
| `why` | yes | Why the data can be removed (English). |
| `requires_closed` | no | The app must not be running. Default `false`. |
| `elevation` | no | Needs administrator/root. Default `false`. |
| `full_disk_access` | no | Needs Full Disk Access on macOS. Default `false`. |
| `handler` | no | Built-in handler name. Mutually exclusive with targets. |
| `os` | with `handler` | OS the handler rule applies to. |
| `[[rule.target]]` | without `handler` | File targets. |

**Risk levels**

- `safe`: regenerated automatically, no user-visible loss (caches, temp files).
- `review`: small user-visible effect, e.g. being signed out of websites (cookies).
- `risky`: possible data loss or noticeable side effects. Shown with a warning.

### `[[rule.target]]`

| Key | Required | Description |
|---|---|---|
| `os` | yes | `windows`, `macos` or `linux`. |
| `root` | yes | Base directory. Must start with a path variable. No globs. |
| `profiles` | no | Directory names or globs under `root` (e.g. browser profiles). `paths` are matched inside each. |
| `paths` | yes | Relative glob patterns. |
| `exclude` | no | Relative glob patterns that are never matched. |
| `min_age` | no | Only files older than this: `30m`, `12h`, `7d`. |
| `mode` | no | `contents` (default): remove matched files, keep directories. `path`: remove the matched path itself. |

### Path variables

Variables are resolved with OS APIs (Known Folders, `NSFileManager`, XDG), not
environment variables. Paths always use `/`, on every OS.

| Variable | OS |
|---|---|
| `{HOME}`, `{TEMP}` | all |
| `{LOCALAPPDATA}`, `{APPDATA}`, `{PROGRAMDATA}`, `{WINDIR}` | Windows |
| `{LIBRARY}`, `{CACHES}`, `{APP_SUPPORT}`, `{LOGS}` | macOS |
| `{XDG_CACHE}`, `{XDG_CONFIG}`, `{XDG_DATA}` | Linux |

### Globs

`*`, `**`, `?`, `[abc]` and `{a,b}`. Matching happens only below `root`, and
symbolic links and junctions are never followed.

### Handlers

`windows.recycle_bin`, `macos.trash`, `linux.trash`, `linux.apt_clean`,
`linux.dnf_clean`, `linux.pacman_cache`, `linux.journal_vacuum`.

New handlers are added in Rust code, with tests, by maintainers.

## Validation

`cargo test -p purgewise-rules` validates every file in `rules/`. A rule file is
rejected if, among others:

- an unknown key is present, or `schema` is unsupported;
- an id is malformed or duplicated (within or across files);
- `name` or `why` is empty;
- a root does not start with a known variable, or uses one not available on that OS;
- a path is absolute, has a drive letter, uses `\`, or contains `.`/`..`;
- a glob is invalid;
- a `risky` rule has a pattern starting with `**`;
- a handler is unknown, or a rule has both a handler and targets.

At scan time the engine additionally refuses any resolved path that falls
inside the protected path list (system roots, user documents, `.ssh`, `.git`,
keychains, ...).

## Rule tests

Tests run with `cargo test -p purgewise-engine --test rule_tests`. Every rule
must have at least one case for every OS it has targets for; the test fails
otherwise.

Each rule file can have a test file next to it with the same name and a
`.test.toml` extension, e.g. `rules/browsers/chrome.test.toml`. Tests need no
Rust: they describe a fake filesystem and what the rule must and must not match.
They run inside the sandbox described in [TESTING.md](TESTING.md), so a test can
never touch a real system, and Windows rules are tested on every OS.

```toml
[[case]]
name = "cache in default and extra profiles"
os = "windows"
rules = ["chrome.cache"]

# Files to create. A string, or a table with `path`, `size` (bytes) and `age_days`.
files = [
  "{LOCALAPPDATA}/Google/Chrome/User Data/Default/Cache/Cache_Data/f_000001",
  { path = "{LOCALAPPDATA}/Google/Chrome/User Data/Profile 2/GPUCache/data_0", size = 4096 },
  "{LOCALAPPDATA}/Google/Chrome/User Data/Default/Bookmarks",
]

# Exactly these must be planned for removal. Everything else must stay,
# including the sandbox canaries.
remove = [
  "{LOCALAPPDATA}/Google/Chrome/User Data/Default/Cache/Cache_Data/f_000001",
  "{LOCALAPPDATA}/Google/Chrome/User Data/Profile 2/GPUCache/data_0",
]
```

Every new rule should come with at least one case, including a file that looks
similar but must **not** be removed (like `Bookmarks` above).

## Translations

`name` and `why` are written in English. Translations live in separate locale
files keyed by rule id (planned: Fluent `.ftl` files under `locales/`).
