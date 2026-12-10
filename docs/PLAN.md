# Purgewise — Project Plan

> Status: **Plan v1.1** (2026-12-10). This is the public plan for `purgewise-core`: the open-source engine, cleanup rules and CLI behind Purgewise.

## Contents
1. Vision and principles
2. Target users and positioning
3. Feature scope
4. Licensing and project structure
5. Technology stack
6. Architecture and safety model
7. Supported platforms and cleanup targets
8. Repository layout
9. Testing strategy
10. CI/CD and workflow
11. Packaging and distribution
12. Community
13. Roadmap
14. Risks
15. Ecosystem and competition

---

## 1. Vision and principles

Purgewise is an **original**, cross-platform (Windows, macOS, Linux) system cleaner and maintenance tool for a global audience.

- **Originality.** No code, cleaner rules, UI, icons, text or branding from CCleaner or any other product. No reverse engineering. Cleanup targets are derived from official OS and application documentation and our own research.
- **Safety first.** The default flow is **scan → preview → confirm**. Deleted items go to quarantine and can be restored.
- **No snake oil.** No registry cleaner, RAM optimizer, "PC booster" or driver updater. Only actions with measurable, explainable results.
- **Lightweight.** Small installer, low memory use, fast scans.

## 2. Target users and positioning

**Users:** both home users and technical users. Defaults are safe and simple for home users; a **developer mode** exposes advanced options, dev caches and raw details for technical users.

**Positioning (differentiators):**
- **Transparency:** human-readable rules; for each item, show *why* it can be removed, its *size* and its *risk*; **zero telemetry**.
- **Undo:** every operation is journaled and can be reverted from quarantine. This is the headline differentiator.
- **Launch message:** *"Regret a cleanup? Undo it."* Undo and quarantine lead all launch material.
- **Developer mode:** advanced view and developer-focused targets.

## 3. Feature scope

### MVP
| Module | Description |
|---|---|
| System cleanup | OS temp files, user caches, trash/recycle bin, old logs, crash dumps, thumbnail caches |
| Browser cleanup | Chrome, Edge, Firefox, Brave, Safari (macOS): cache, history, cookies, session data, each selectable; warns or skips if the browser is running |
| Dry-run and restore | Every scan produces a plan to review; cleaned items go to quarantine and can be restored |
| Startup manager | List startup items and **disable/enable only** (never delete) |
| Disk analysis | Folder size visualization (treemap), largest files |
| Disk health | SMART status in plain language (via smartmontools data), as a tab in the GUI |
| CLI | `purgewise scan`, `purgewise clean --dry-run`, etc. |

### v1.x
- Scheduled cleanup (Task Scheduler / systemd timers / launchd)
- Duplicate file finder
- Application uninstaller with leftover detection
- Developer caches (npm, pip, cargo, Gradle, Xcode DerivedData, Docker, …)

### Out of scope
Registry cleaner, RAM optimizer, "PC booster", driver updater, antivirus features.

## 4. Licensing and project structure

- `purgewise-core` is licensed under **Apache-2.0** and contains the engine, cleanup rules and CLI.
- The Purgewise desktop app is built on top of this core and consumes it as a versioned dependency.
- Contributions require sign-off under the **DCO/CLA** described in `CONTRIBUTING.md`.
- Rules are written from official documentation and our own research. They must not be copied from other cleaners' rule sets (e.g. BleachBit cleaners, winapp2.ini).

## 5. Technology stack

| Layer | Choice |
|---|---|
| Core engine, CLI, helper | **Rust** (stable), Cargo workspace |
| Desktop shell | **Tauri v2** |
| UI | **Svelte + Vite + TypeScript** |
| Rules | **TOML** (our own schema) |
| Parallelism | `rayon` |

Rationale: small binaries and low RAM (important for a cleaner's image), memory safety, fast parallel filesystem scanning, one codebase, and the CLI and GUI share the same engine. Electron was rejected for size and memory; Go/Wails and .NET/Avalonia were considered as alternatives.

## 6. Architecture and safety model

```
┌───────────────────────────────────────────┐
│ CLI (purgewise)  ·  Purgewise desktop app │
└───────────────┬───────────────────────────┘
                │ shared API
┌───────────────▼───────────────────────────┐
│ purgewise-core                            │
│  rules     : load + validate TOML rules   │
│  scanner   : read-only, produces a plan   │
│  executor  : quarantine + journal + undo  │
│  platform  : windows / macos / linux      │
└───────────────┬───────────────────────────┘
                │ only when needed
┌───────────────▼───────────────────────────┐
│ elevated helper (UAC / polkit / macOS)    │
│ (part of the desktop app)                 │
└───────────────────────────────────────────┘
```

**Components**
- **Rule engine:** declarative TOML rules. Each rule has a risk level: `safe`, `review`, `risky`. The schema is versioned and leaves room for a rule *kind* (cleanup today; settings tweaks and app equivalents later) so future tools share the same format, lint and PR flow.
- **Scanner:** strictly read-only; produces a `CleanPlan` (items, sizes, reasons, risk). Parallel with `rayon`.
- **Executor:** only acts on a confirmed plan; moves items to **quarantine**, writes a **journal** and supports **undo**. The journal is a generic **reversible operation** log: every operation records an `apply` and a `revert` step. File quarantine is the first operation type; settings and registry changes (future Tweaks) reuse the same mechanism. This is designed in M1.
- **Platform modules:** OS-specific code behind traits.
- **Shared API:** the same engine API is used by the CLI and the desktop app.

**Safety rules**
- **Path allowlist:** a rule may only act under its declared roots; protected paths (system roots, user documents, `.ssh`, `.git`, keychains, …) are never touched.
- **No symlink/junction following** during scan or delete.
- **Only `safe` rules are enabled by default**; `review` and `risky` require explicit opt-in.
- **Least privilege:** the app runs as a normal user; an **elevated helper process** is started only when an operation needs admin/root, with a narrow allowlist of operations.
- **Quarantine:** 7 days by default; oldest entries are purged first if space is low.
- Skip or warn when the owning application (e.g. a browser) is running.

### Rule example (illustrative)
```toml
id = "chrome.cache"
name = "Google Chrome — Cache"
category = "browser"
risk = "safe"
requires_closed = ["chrome"]
why = "Cached web content; the browser re-downloads it when needed."

[[target]]
os = "windows"
root = "{LOCALAPPDATA}/Google/Chrome/User Data"
profiles = "*"
paths = ["Cache/Cache_Data", "Code Cache", "GPUCache"]
```

## 7. Supported platforms and cleanup targets

| OS | Versions | Architectures | Notes |
|---|---|---|---|
| Windows | 10 22H2+, 11 | x64, ARM64 | UAC for elevated operations |
| macOS | 12 Monterey+ | Universal (Intel + Apple Silicon) | **Full Disk Access onboarding** (TCC); SIP-protected paths excluded |
| Linux | Ubuntu 22.04+, Fedora 39+, Debian 12+, Arch | x64 (ARM64 later) | Wayland and X11; polkit for elevation |

Core + CLI ship on **all three platforms** first. The **GUI ships on Windows and Linux first** (where the main open-core competitor has no GUI), with the **macOS GUI right after**.

Initial target inventory (each verified against official docs before becoming a rule):
- **Windows:** `%TEMP%`, `C:\Windows\Temp`, Recycle Bin (Shell API), Windows Update download cache, Delivery Optimization cache, thumbnail/icon cache, WER reports and minidumps; startup from Run keys, Startup folders, Task Scheduler (list + disable).
- **macOS:** per-app `~/Library/Caches`, `~/Library/Logs`, diagnostic reports, `~/.Trash`; Safari (needs Full Disk Access); Login Items and LaunchAgents (list + disable).
- **Linux:** XDG `~/.cache`, user-owned old files in `/tmp` and `/var/tmp`, freedesktop Trash, thumbnails; package caches via their own tools (apt, dnf, pacman), `journalctl --vacuum-*`, unused Flatpak runtimes, old Snap revisions; autostart `.desktop` files and user systemd units.
- **Browsers (all OSes):** Chrome, Edge, Brave, Firefox (incl. Flatpak/Snap profiles on Linux), Safari on macOS.

## 8. Repository layout

```
purgewise-core/
├─ Cargo.toml                 # workspace
├─ crates/
│  ├─ purgewise-rules/        # rule schema, parsing, validation, lint
│  ├─ purgewise-engine/       # scanner, plan, executor, quarantine, journal
│  ├─ purgewise-platform/     # windows / macos / linux modules
│  └─ purgewise-cli/          # `purgewise` binary
├─ rules/
│  ├─ windows/  macos/  linux/  browsers/  common/
├─ docs/
├─ tests/                     # sandbox FS fixtures, CLI snapshots
├─ .github/workflows/
└─ LICENSE (Apache-2.0)  README.md  CONTRIBUTING.md  SECURITY.md
```

## 9. Testing strategy
- **Unit tests** for rules, planning, path validation.
- **Sandbox filesystem tests:** fake directory trees in temp dirs; never touch the real system.
- **Rule lint:** schema validation, root/allowlist checks, required `why` and `risk` fields.
- **E2E CLI tests:** `--dry-run` output snapshots on all 3 OSes.
- Property tests: no plan can ever include a path outside its rule's roots or inside a protected path.
- Manual release testing on clean VMs (Win 10/11, last two macOS versions, Ubuntu LTS + Fedora).

## 10. CI/CD and workflow
- **GitHub Actions**: `cargo fmt --check`, `clippy`, tests, rule lint. Linux and Windows run on every push/PR; while the repository is private, macOS runs weekly and on manual dispatch (back on every push once public).
- **cargo-deny** for licenses, advisories and duplicate dependencies.
- **Signed release builds on tag.**
- **Conventional Commits**, protected `main`, squash merge, **release-please** for versioning and changelogs.

## 11. Packaging and distribution

| OS | Formats | Signing | Channels |
|---|---|---|---|
| Windows | MSI / NSIS | **Azure Trusted Signing** | Website, **winget**, **Scoop** |
| macOS | DMG (universal) | Developer ID + **notarization** | Website, **Homebrew cask** |
| Linux | AppImage, `.deb`, `.rpm` | GPG-signed | GitHub Releases, **Flathub**, AUR (community) |
| CLI | — | — | `cargo install purgewise-cli` |

- App updates via the **Tauri updater** (signed manifests).
- **Rule updates are shipped separately** from app updates (signed rule packs).
- Note: Flatpak sandboxing limits a cleaner; the Flathub build needs explicit filesystem permissions and must document reduced scope.

## 12. Community
- GitHub Discussions and a Discord server.
- Rule contributions as **good first issues** (one rule = one small, reviewable PR).

## 13. Roadmap

| Milestone | Scope | Estimate |
|---|---|---|
| **M0 — Skeleton** | Repos, licenses, workspace, CI, lint, contribution docs | 2–3 weeks |
| **M1 — Core + CLI alpha** | Rule schema, scanner, plan, executor, quarantine/undo, first rules on 3 OSes; repository goes public | 4–6 weeks |
| **M2 — GUI beta** | Tauri app on Windows + Linux (macOS right after): scan, preview, clean, restore, startup manager, disk analysis, disk health tab | 4–6 weeks |
| **M3 — v1.0 launch** | Signing, notarization, store/package channels, updater, website | — |

## 14. Risks
- **Data loss** → read-only scanner, allowlists, quarantine + undo, sandbox tests.
- **Antivirus false positives** → code signing, consistent publisher identity, vendor whitelisting requests.
- **Trademark/legal** → no use of competitor names or look-alike UI; comparative mentions only.
- **Platform changes** (macOS permissions, browser profile paths) → rules updated independently of the app.

## 15. Ecosystem and competition

**Differentiation:** quarantine + undo for everything, human-readable TOML rules with a *why* for each item, Apache-2.0, single Rust binary.

**Originality:** we never read, reference or copy GPL-licensed cleaner code or rules (e.g. Mole, BleachBit). Rules come from official documentation and our own research. Claims about other tools are verified before they are published.

**Future tools on the same engine** (scan → preview → confirm → journal → undo), sharing the rule format, lint and contribution flow:
- **Tweaks:** reversible Windows privacy and debloat settings (v1.x).
- **Move:** app inventory, portable install manifests and a community app-equivalents catalog.

**Focus rule:** no new tool starts before Purgewise v1.0 (M3).
