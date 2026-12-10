# purgewise-core

The open-source engine, cleanup rules and CLI behind **Purgewise**, an original cross-platform (Windows, macOS, Linux) system cleaner.

> Status: early development (M0). Nothing here deletes anything yet.

- Plan: [docs/PLAN.md](docs/PLAN.md)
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
cargo build
cargo run -p purgewise-cli
```
