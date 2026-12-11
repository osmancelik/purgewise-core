# purgewise-core

The open-source engine, cleanup rules and CLI behind **Purgewise**, an original cross-platform (Windows, macOS, Linux) system cleaner.

> Status: **alpha (M1)**. The CLI scans, cleans into quarantine and undoes.
> Nothing is ever deleted for good until the 7-day quarantine expires or you
> run `purgewise quarantine purge`.

- Plan: [docs/PLAN.md](docs/PLAN.md)
- How the engine works: [docs/ENGINE.md](docs/ENGINE.md)
- Rule format: [docs/RULES.md](docs/RULES.md)
- Testing: [docs/TESTING.md](docs/TESTING.md)
- License: [Apache-2.0](LICENSE)

## Layout

| Path | Purpose |
|---|---|
| `crates/purgewise-rules` | Rule schema, parsing, validation |
| `crates/purgewise-engine` | Scanner, plan, executor, quarantine, journal |
| `crates/purgewise-platform` | Windows / macOS / Linux integrations |
| `crates/purgewise-cli` | The `purgewise` binary |
| `crates/purgewise-testkit` | Sandbox fixtures and safety assertions (dev-only) |
| `rules/` | Declarative TOML cleanup rules |

## Build

```sh
cargo build --release
./target/release/purgewise --help
```

Requires Rust 1.89 or newer.

## Using the CLI

```sh
purgewise scan                 # what can be cleaned, per rule; changes nothing
purgewise scan --verbose       # every item, plus what was skipped and why
purgewise clean                # scan, confirm, move items to quarantine
purgewise clean --dry-run      # same as scan
purgewise history              # past cleanups
purgewise undo --last          # restore the most recent cleanup
purgewise undo <id>            # restore a specific cleanup
purgewise quarantine           # what quarantine holds and where
purgewise quarantine purge     # delete expired quarantine for good
purgewise rules list           # rules for this OS
purgewise rules show chrome.cache
```

Only `safe` rules run by default. Add `--include-review` or `--include-risky`,
or name rules or apps with `--rule chrome.cache --rule edge`. Every command
accepts `--json` for scripts and `--rules-dir <dir>` to try rules under
development.

Cleaned items stay in quarantine for 7 days, on the same disk, so the space is
released when the quarantine expires (or now with `purgewise quarantine purge`).

Exit codes: `0` success, `1` error, `2` declined at the prompt, `3` some items
were skipped or failed (the report lists them).
