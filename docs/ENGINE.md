# How the engine works

Purgewise never deletes what it finds. It **moves** it into a quarantine and
writes down every move, so any cleanup can be undone. Permanent deletion only
happens when quarantine expires (7 days by default) or when the user purges it.

```
scan ──► plan ──► (user confirms) ──► execute ──► journal + quarantine
                                                        │
                                          undo ◄────────┤
                                          purge ◄───────┘  (after expiry, or on request)
```

The CLI and the desktop app use the same API, `purgewise_engine::Engine`:

| Method | What it does |
|---|---|
| `scan(&ScanOptions, &Control)` | Read-only. Returns a `CleanPlan`. |
| `execute(&CleanPlan, &Control)` | Moves the plan's items into quarantine as one transaction. |
| `history()` | Past transactions, newest first. |
| `undo(id, OnConflict, &Control)` | Moves a transaction's items back. |
| `purge(&PurgePolicy)` | Deletes quarantined items for good. |

`Control` carries progress callbacks and cancellation. All results are
`serde`-serializable, so the desktop app forwards them to its UI unchanged.

## Scan

The scanner turns rules into a `CleanPlan` and changes nothing on disk.

1. Rules are selected: only `safe` by default, `review` and `risky` on opt-in;
   a rule named by id always runs.
2. A rule whose app is not installed (`detect` path missing) is reported as
   `not_installed`. A rule whose app is running (`requires_closed`) is reported
   as `app_running`: its items are listed but will not be cleaned.
3. Each target root is resolved through the `PathResolver`. If the root, or any
   directory between the path variable and the root, is a link, the target is
   skipped.
4. Directories are walked without following links, starting only from the
   literal prefix of each pattern (`Cache/Cache_Data/**` starts in
   `Cache/Cache_Data`). Targets are walked in parallel.
5. Every candidate is checked against the protected paths (below) and
   `min_age`. Links, protected entries and unreadable entries are recorded as
   `skipped`, with the reason.

On Windows, every reparse point counts as a link, not only symlinks and
junctions: cloud placeholders (OneDrive) and deduplicated files are never touched.

### Protected paths

No plan item may be, be inside, or contain:

- any path variable directory itself (`{HOME}`, `{LOCALAPPDATA}`, ...);
- user data and secrets under `{HOME}`: Desktop, Documents, Downloads, Music,
  Pictures, Videos, Movies, OneDrive, iCloud Drive, `.ssh`, `.gnupg`, `.aws`,
  `.azure`, `.kube`, `.docker`, `.password-store`;
- `{LIBRARY}/Keychains` and `{LIBRARY}/Mobile Documents` on macOS,
  `{XDG_DATA}/keyrings` on Linux;
- Purgewise's own data directory;
- any path with a `.git` component.

## Execute

Each `execute` opens a **transaction** in the quarantine store:

```
<data dir>/quarantine/
  .lock                       held while any process changes the store
  20261211-143000-1a2b/
    journal.jsonl             one JSON event per line, each flushed to disk
    files/000001              moved items, under short names
```

The data directory is `{LOCALAPPDATA}/Purgewise` on Windows,
`{APP_SUPPORT}/Purgewise` on macOS and `{XDG_DATA}/purgewise` on Linux, shared
by the CLI and the desktop app. It is created on the first cleanup.

For every plan item:

1. It is checked again: same kind, size and modification time as in the scan,
   not a link, no link between its rule root and itself, not protected.
   Anything that changed is skipped.
2. An `intent` event is journaled, then the item is renamed into `files/`.
   Across volumes it is copied, verified and then removed.
3. A `done` or `failed` event is journaled. A failure (e.g. a file in use)
   never stops the other items.

Expired transactions are purged before a new one starts.

## Journal and undo

The journal is a log of **reversible operations**. Each `intent` records the
operation in full (`OpRecord`), so it can be both applied and reverted. Moving a
path to quarantine is the first kind of operation; later tools (settings
tweaks, startup items) add variants and reuse the same journal, history, undo
and crash recovery.

`undo` restores a transaction's items newest first. If something already
exists at an item's original path (an app rebuilt its cache), the item stays in
quarantine by default (`OnConflict::Skip`) or is restored next to it as
`name (restored).ext` (`OnConflict::Rename`). Restores also refuse to go
through links. Undo can be repeated until everything is back.

## Crash recovery

Before any change, the engine finishes transactions that have no `commit`
event. For each `intent` without an outcome, the disk decides: if the item is
in quarantine and gone from its original place, the move happened (`done`);
otherwise it did not (`failed`), and any partial copy is removed. A torn last
journal line is cut off. An undo that stopped half-way is completed by running
it again.

## Not in M1

- Built-in handlers (Recycle Bin, Trash, package caches): they cannot be
  undone and will come later with an explicit warning.
- Rules that need elevation are reported as `needs_elevation` and skipped; the
  elevated helper belongs to the desktop app.
- Low-disk-space purging of the oldest quarantine first.
