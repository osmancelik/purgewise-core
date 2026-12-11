//! The scanner: turns rules into a [`CleanPlan`]. Strictly read-only.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use purgewise_platform::{PathResolver, ProcessProbe, is_link, resolve_path};
use purgewise_rules::validate::parse_age;
use purgewise_rules::{App, Mode, Risk, Rule, RuleSet, Target, vars};
use rayon::prelude::*;

use crate::control::{Control, Progress};
use crate::plan::{
    CleanPlan, EntryKind, Fingerprint, PlanItem, RuleStatus, RuleSummary, SkipReason, Skipped,
};
use crate::safety::Protected;

/// Which rules to scan.
///
/// With an empty `rules` list, every rule applies whose risk is enabled:
/// `safe` always, `review` and `risky` only when included. A rule id named in
/// `rules` is always scanned, whatever its risk. An app id (e.g. `chrome`)
/// selects that app's rules, filtered by risk.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub rules: Vec<String>,
    pub include_review: bool,
    pub include_risky: bool,
}

impl Selection {
    fn risk_enabled(&self, risk: Risk) -> bool {
        match risk {
            Risk::Safe => true,
            Risk::Review => self.include_review,
            Risk::Risky => self.include_risky,
        }
    }

    fn selects(&self, app: &App, rule: &Rule) -> bool {
        if self.rules.is_empty() {
            return self.risk_enabled(rule.risk);
        }
        self.rules.contains(&rule.id)
            || (self.rules.contains(&app.id) && self.risk_enabled(rule.risk))
    }
}

/// Options for [`scan`].
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub selection: Selection,
    /// The process already has administrator/root rights.
    pub elevated: bool,
}

/// Errors that stop a scan.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("unknown rule or app id: {0}")]
    UnknownId(String),
    #[error("cancelled")]
    Cancelled,
}

/// One target of one rule, resolved and ready to walk.
struct Job {
    rule_id: String,
    root: PathBuf,
    root_display: String,
    profiles: Option<GlobSet>,
    paths: GlobSet,
    exclude: GlobSet,
    starts: Vec<String>,
    min_age: Option<Duration>,
    mode: Mode,
}

#[derive(Default)]
struct Found {
    items: Vec<PlanItem>,
    skipped: Vec<Skipped>,
}

/// Scans the selected rules and returns a plan. Changes nothing on disk.
pub fn scan(
    rules: &RuleSet,
    resolver: &dyn PathResolver,
    probe: &dyn ProcessProbe,
    protected: &Protected,
    opts: &ScanOptions,
    ctl: &Control,
) -> Result<CleanPlan, ScanError> {
    for id in &opts.selection.rules {
        if !rules.rules().any(|(a, r)| r.id == *id || a.id == *id) {
            return Err(ScanError::UnknownId(id.clone()));
        }
    }

    let os = resolver.target_os();
    let now = SystemTime::now();
    let mut summaries = Vec::new();
    let mut jobs = Vec::new();
    let mut found = Found::default();

    for (app, rule) in rules.rules() {
        if !opts.selection.selects(app, rule) {
            continue;
        }
        let handler = rule.handler.as_ref().filter(|_| rule.os == Some(os));
        let targets: Vec<&Target> = rule.targets.iter().filter(|t| t.os == os).collect();
        if handler.is_none() && targets.is_empty() {
            continue; // Rule does not apply to this OS.
        }

        let status = if let Some(h) = handler {
            RuleStatus::HandlerNotSupported { handler: h.clone() }
        } else if !installed(app, resolver) {
            RuleStatus::NotInstalled
        } else if rule.elevation && !opts.elevated {
            RuleStatus::NeedsElevation
        } else {
            let names = app.processes.get(os).cloned().unwrap_or_default();
            let running = if rule.requires_closed {
                probe.running(&names)
            } else {
                Vec::new()
            };
            if running.is_empty() {
                RuleStatus::Ready
            } else {
                RuleStatus::AppRunning { apps: running }
            }
        };

        if matches!(status, RuleStatus::Ready | RuleStatus::AppRunning { .. }) {
            for t in targets {
                if let Some(job) = prepare(rule, t, resolver, &mut found.skipped) {
                    jobs.push(job);
                }
            }
        }
        summaries.push(RuleSummary {
            id: rule.id.clone(),
            app: app.name.clone(),
            name: rule.name.clone(),
            category: rule.category,
            risk: rule.risk,
            why: rule.why.clone(),
            status,
            items: 0,
            bytes: 0,
        });
    }

    let results: Vec<Found> = jobs
        .par_iter()
        .map(|job| {
            if ctl.is_cancelled() {
                return Found::default();
            }
            ctl.report(Progress::Scanning {
                rule_id: job.rule_id.clone(),
            });
            let mut f = Found::default();
            walk_job(job, protected, now, &mut f);
            f
        })
        .collect();
    if ctl.is_cancelled() {
        return Err(ScanError::Cancelled);
    }
    for f in results {
        found.items.extend(f.items);
        found.skipped.extend(f.skipped);
    }

    found.items.sort_by(|a, b| a.display.cmp(&b.display));
    found.items.dedup_by(|a, b| a.path == b.path);
    found.skipped.sort_by(|a, b| a.display.cmp(&b.display));
    found.skipped.dedup();
    for s in &mut summaries {
        for item in found.items.iter().filter(|i| i.rule_id == s.id) {
            s.items += 1;
            s.bytes += item.fingerprint.size;
        }
    }

    Ok(CleanPlan {
        os,
        created_at: now,
        rules: summaries,
        items: found.items,
        skipped: found.skipped,
    })
}

/// An app counts as installed if it has no `detect` path for this OS, or the path exists.
fn installed(app: &App, resolver: &dyn PathResolver) -> bool {
    match app.detect.get(resolver.target_os()) {
        None => true,
        Some(spec) => resolve_path(resolver, spec).is_some_and(|p| fs::symlink_metadata(p).is_ok()),
    }
}

fn glob(pattern: &str) -> Glob {
    // Rules are validated, so patterns compile.
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .expect("validated glob")
}

fn glob_set(patterns: &[String]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(glob(p));
    }
    b.build().expect("validated globs")
}

/// Directory prefixes (relative) to start walking from: the literal leading
/// components of each pattern. Walking only these keeps scans fast without
/// changing what matches.
fn start_dirs(patterns: &[String]) -> Vec<String> {
    let mut starts: Vec<String> = patterns
        .iter()
        .map(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            let literal = parts[..parts.len() - 1]
                .iter()
                .take_while(|c| !c.contains(['*', '?', '[', '{']))
                .copied()
                .collect::<Vec<_>>();
            literal.join("/")
        })
        .collect();
    starts.sort();
    starts.dedup();
    let all = starts.clone();
    starts.retain(|s| {
        !all.iter()
            .any(|o| o != s && (o.is_empty() || s.starts_with(&format!("{o}/"))))
    });
    starts
}

/// Resolves a target. Returns `None` (possibly recording a skip) if there is
/// nothing to walk.
fn prepare(
    rule: &Rule,
    t: &Target,
    resolver: &dyn PathResolver,
    skipped: &mut Vec<Skipped>,
) -> Option<Job> {
    let root = resolve_path(resolver, &t.root)?;
    let (var, rest) = vars::split(&t.root)?;
    // The variable's own directory may legitimately be redirected (e.g. a
    // moved Documents folder), but nothing between it and the root may be a link.
    let mut dir = resolver.resolve(var)?;
    for component in rest.split('/').filter(|c| !c.is_empty()) {
        dir.push(component);
        match fs::symlink_metadata(&dir) {
            Err(_) => return None,
            Ok(m) if is_link(&m) => {
                skipped.push(Skipped {
                    rule_id: rule.id.clone(),
                    display: t.root.clone(),
                    reason: SkipReason::Link,
                });
                return None;
            }
            Ok(m) if !m.is_dir() => return None,
            Ok(_) => {}
        }
    }
    if !fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    Some(Job {
        rule_id: rule.id.clone(),
        root,
        root_display: t.root.clone(),
        profiles: (!t.profiles.is_empty()).then(|| glob_set(&t.profiles)),
        paths: glob_set(&t.paths),
        exclude: glob_set(&t.exclude),
        starts: start_dirs(&t.paths),
        min_age: t.min_age.as_deref().and_then(parse_age),
        mode: t.mode,
    })
}

fn walk_job(job: &Job, protected: &Protected, now: SystemTime, out: &mut Found) {
    let mut bases = Vec::new();
    match &job.profiles {
        None => bases.push((job.root.clone(), job.root_display.clone())),
        Some(profiles) => {
            let entries = match fs::read_dir(&job.root) {
                Ok(e) => e,
                Err(e) => {
                    out.skipped
                        .push(skip(job, &job.root_display, unreadable(&e)));
                    return;
                }
            };
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !profiles.is_match(&name) {
                    continue;
                }
                let display = format!("{}/{name}", job.root_display);
                match entry.metadata() {
                    Ok(m) if is_link(&m) => out.skipped.push(skip(job, &display, SkipReason::Link)),
                    Ok(m) if m.is_dir() => bases.push((entry.path(), display)),
                    _ => {}
                }
            }
        }
    }

    for (base, base_display) in bases {
        for start in &job.starts {
            let mut dir = base.clone();
            for c in start.split('/').filter(|c| !c.is_empty()) {
                dir.push(c);
            }
            let walker = Walker {
                job,
                protected,
                now,
                base_display: &base_display,
            };
            match fs::symlink_metadata(&dir) {
                Ok(m) if is_link(&m) => {
                    let display = join_display(&base_display, start);
                    out.skipped.push(skip(job, &display, SkipReason::Link));
                }
                Ok(m) if m.is_dir() => walker.walk(&dir, start, out),
                _ => {}
            }
        }
    }
}

struct Walker<'a> {
    job: &'a Job,
    protected: &'a Protected,
    now: SystemTime,
    base_display: &'a str,
}

impl Walker<'_> {
    fn walk(&self, dir: &Path, rel: &str, out: &mut Found) {
        let job = self.job;
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                let display = join_display(self.base_display, rel);
                out.skipped.push(skip(job, &display, unreadable(&e)));
                return;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    let display = join_display(self.base_display, rel);
                    out.skipped.push(skip(job, &display, unreadable(&e)));
                    continue;
                }
            };
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                let display = join_display(self.base_display, &format!("{rel}/?"));
                out.skipped
                    .push(skip(job, &display, SkipReason::NonUnicodeName));
                continue;
            };
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            if job.exclude.is_match(&child) {
                continue;
            }
            let display = join_display(self.base_display, &child);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    out.skipped.push(skip(job, &display, unreadable(&e)));
                    continue;
                }
            };
            let matched = job.paths.is_match(&child);
            if is_link(&meta) {
                if matched {
                    out.skipped.push(skip(job, &display, SkipReason::Link));
                }
                continue;
            }
            if meta.is_dir() {
                if matched && job.mode == Mode::Path {
                    self.candidate(path, display, EntryKind::Dir, &meta, out);
                } else if self.protected.contains(&path) {
                    // Never descend into protected trees such as a `.git` directory.
                    if matched {
                        out.skipped.push(skip(job, &display, SkipReason::Protected));
                    }
                } else {
                    self.walk(&path, &child, out);
                }
            } else if meta.is_file() && matched {
                self.candidate(path, display, EntryKind::File, &meta, out);
            }
        }
    }

    fn candidate(
        &self,
        path: PathBuf,
        display: String,
        kind: EntryKind,
        meta: &fs::Metadata,
        out: &mut Found,
    ) {
        let job = self.job;
        let modified = meta.modified().ok();
        if let Some(min_age) = job.min_age {
            let old_enough = modified
                .and_then(|m| self.now.duration_since(m).ok())
                .is_some_and(|age| age >= min_age);
            if !old_enough {
                return;
            }
        }
        if self.protected.contains(&path) {
            out.skipped.push(skip(job, &display, SkipReason::Protected));
            return;
        }
        let size = match kind {
            EntryKind::File => meta.len(),
            EntryKind::Dir => match dir_size(&path, self.protected) {
                Ok(size) => size,
                Err(reason) => {
                    out.skipped.push(skip(job, &display, reason));
                    return;
                }
            },
        };
        out.items.push(PlanItem {
            rule_id: job.rule_id.clone(),
            path,
            root: job.root.clone(),
            display,
            fingerprint: Fingerprint {
                kind,
                size,
                modified,
            },
        });
    }
}

/// Total size of the files below `dir`. Links are counted as entries but not
/// followed. Fails if the directory holds a protected path or cannot be read,
/// because the whole directory would be moved.
pub(crate) fn dir_size(dir: &Path, protected: &Protected) -> Result<u64, SkipReason> {
    let mut total = 0;
    let entries = fs::read_dir(dir).map_err(|e| unreadable(&e))?;
    for entry in entries {
        let entry = entry.map_err(|e| unreadable(&e))?;
        let path = entry.path();
        if protected.contains(&path) {
            return Err(SkipReason::Protected);
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| unreadable(&e))?;
        if is_link(&meta) {
            continue;
        }
        if meta.is_dir() {
            total += dir_size(&path, protected)?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

fn join_display(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{rel}")
    }
}

fn skip(job: &Job, display: &str, reason: SkipReason) -> Skipped {
    Skipped {
        rule_id: job.rule_id.clone(),
        display: display.to_string(),
        reason,
    }
}

fn unreadable(e: &std::io::Error) -> SkipReason {
    SkipReason::Unreadable {
        error: e.kind().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_dirs_use_literal_prefixes() {
        let s = |v: &[&str]| start_dirs(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            s(&["Cache/Cache_Data/**", "Code Cache/**"]),
            ["Cache/Cache_Data", "Code Cache"]
        );
        assert_eq!(s(&["Cache/**", "Cache/a/**"]), ["Cache"]);
        assert_eq!(s(&["*.log", "Cache/**"]), [""]);
        assert_eq!(s(&["a/b/file.txt"]), ["a/b"]);
        assert_eq!(s(&["a/*/b/**"]), ["a"]);
    }
}
