//! Human-readable reports.

use std::fmt::Write as _;
use std::path::Path;

use purgewise_engine::time::format_utc;
use purgewise_engine::{
    CleanPlan, ExecReport, ItemProblem, PurgeReport, RuleStatus, SkipReason, TxnStatus, TxnSummary,
    UndoReport,
};
use purgewise_rules::{App, Os, Rule, RuleSet};

/// `1.5 MiB`, `512 B`.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `3 items (5.0 KiB)`.
pub fn count_size(items: usize, bytes: u64) -> String {
    let noun = if items == 1 { "item" } else { "items" };
    format!("{items} {noun} ({})", size(bytes))
}

fn status(s: &RuleStatus) -> String {
    match s {
        RuleStatus::Ready => "ready".into(),
        RuleStatus::NotInstalled => "not installed".into(),
        RuleStatus::AppRunning { apps } => format!("close {} first", apps.join(", ")),
        RuleStatus::NeedsElevation => "needs admin rights".into(),
        RuleStatus::HandlerNotSupported { .. } => "not supported yet".into(),
    }
}

fn reason(r: &SkipReason) -> String {
    match r {
        SkipReason::Link => "link, never followed".into(),
        SkipReason::Protected => "protected path".into(),
        SkipReason::NonUnicodeName => "name is not valid Unicode".into(),
        SkipReason::Unreadable { error } => format!("unreadable: {error}"),
    }
}

/// The plan as a table, with items and skips when `verbose`.
pub fn plan(plan: &CleanPlan, verbose: bool) -> String {
    let mut out = String::new();
    if plan.rules.is_empty() {
        out.push_str("No rules selected for this system.\n");
        return out;
    }
    let w = plan
        .rules
        .iter()
        .map(|r| r.id.len())
        .max()
        .unwrap_or(4)
        .max(4);
    writeln!(
        out,
        "{:<w$}  {:<6}  {:>6}  {:>10}  STATUS",
        "RULE", "RISK", "ITEMS", "SIZE"
    )
    .unwrap();
    for r in &plan.rules {
        writeln!(
            out,
            "{:<w$}  {:<6}  {:>6}  {:>10}  {}",
            r.id,
            r.risk.as_str(),
            r.items,
            size(r.bytes),
            status(&r.status)
        )
        .unwrap();
        if verbose {
            writeln!(out, "    why: {}", r.why).unwrap();
            for item in plan.items.iter().filter(|i| i.rule_id == r.id) {
                writeln!(
                    out,
                    "    {} ({})",
                    item.display,
                    size(item.fingerprint.size)
                )
                .unwrap();
            }
        }
    }
    if verbose && !plan.skipped.is_empty() {
        writeln!(out, "\nSkipped:").unwrap();
        for s in &plan.skipped {
            writeln!(
                out,
                "    {} [{}]: {}",
                s.display,
                s.rule_id,
                reason(&s.reason)
            )
            .unwrap();
        }
    }
    writeln!(
        out,
        "\nTotal: {} can be moved to quarantine.",
        count_size(plan.cleanable_items(), plan.cleanable_bytes())
    )
    .unwrap();
    out
}

/// What to do after a scan.
pub fn scan_hint(plan: &CleanPlan) -> String {
    if plan.cleanable_items() == 0 {
        "Nothing to clean.".into()
    } else {
        "Run `purgewise clean` to move these items to quarantine. They can be restored for 7 days with `purgewise undo`.".into()
    }
}

fn problems(out: &mut String, title: &str, list: &[ItemProblem]) {
    if list.is_empty() {
        return;
    }
    writeln!(out, "{title}:").unwrap();
    for p in list {
        writeln!(out, "    {}: {}", p.display, p.reason).unwrap();
    }
}

pub fn exec_report(r: &ExecReport) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "\nMoved {} to quarantine.",
        count_size(r.moved, r.bytes)
    )
    .unwrap();
    problems(&mut out, "Skipped", &r.skipped);
    problems(&mut out, "Failed", &r.failed);
    if r.cancelled {
        writeln!(out, "Cancelled before all items were moved.").unwrap();
    }
    if r.moved > 0 {
        writeln!(out, "Cleanup id: {}", r.txn).unwrap();
        writeln!(
            out,
            "The space is released on {}, or now with `purgewise quarantine purge --txn {}`.",
            format_utc(r.expires_at),
            r.txn
        )
        .unwrap();
        writeln!(out, "Undo with `purgewise undo {}`.", r.txn).unwrap();
    }
    out
}

pub fn undo_report(r: &UndoReport) -> String {
    let mut out = String::new();
    writeln!(
        out,
        "Restored {} from cleanup {}.",
        count_size(r.restored, r.bytes),
        r.txn
    )
    .unwrap();
    problems(&mut out, "Still in quarantine", &r.skipped);
    problems(&mut out, "Failed", &r.failed);
    if !r.skipped.is_empty() {
        writeln!(
            out,
            "Use `--on-conflict rename` to restore them next to the existing entries."
        )
        .unwrap();
    }
    out
}

fn txn_status(s: TxnStatus) -> &'static str {
    match s {
        TxnStatus::InQuarantine => "in quarantine",
        TxnStatus::PartlyRestored => "partly restored",
        TxnStatus::Restored => "restored",
    }
}

pub fn history(list: &[TxnSummary]) -> String {
    if list.is_empty() {
        return "No cleanups on record.\n".into();
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<22}  {:<20}  {:>18}  {:<16}  EXPIRES",
        "ID", "DATE", "CLEANED", "STATUS"
    )
    .unwrap();
    for t in list {
        writeln!(
            out,
            "{:<22}  {:<20}  {:>18}  {:<16}  {}",
            t.id,
            format_utc(t.created_at),
            count_size(t.items, t.bytes),
            txn_status(t.status),
            format_utc(t.expires_at)
        )
        .unwrap();
    }
    out
}

pub fn quarantine(list: &[TxnSummary], dir: &Path) -> String {
    let items: usize = list.iter().map(|t| t.held_items).sum();
    let bytes: u64 = list.iter().map(|t| t.held_bytes).sum();
    let mut out = format!(
        "{} in quarantine, from {} cleanup(s).\nLocation: {}\n",
        count_size(items, bytes),
        list.iter().filter(|t| t.held_items > 0).count(),
        dir.display()
    );
    if items > 0 {
        out.push_str(
            "Free the space now with `purgewise quarantine purge --all` (cannot be undone).\n",
        );
    }
    out
}

pub fn purge_report(r: &PurgeReport) -> String {
    if r.txns.is_empty() {
        return "Nothing to purge.\n".into();
    }
    format!(
        "Deleted {} from {} cleanup(s) for good.\n",
        count_size(r.items, r.bytes),
        r.txns.len()
    )
}

pub fn listed_rules(rules: &RuleSet, os: Option<Os>) -> impl Iterator<Item = (&App, &Rule)> {
    rules.rules().filter(move |(_, r)| {
        os.is_none_or(|os| r.targets.iter().any(|t| t.os == os) || r.os == Some(os))
    })
}

pub fn rules_list(rules: &RuleSet, os: Option<Os>) -> String {
    let mut out = String::new();
    let list: Vec<_> = listed_rules(rules, os).collect();
    let w = list
        .iter()
        .map(|(_, r)| r.id.len())
        .max()
        .unwrap_or(4)
        .max(4);
    writeln!(out, "{:<w$}  {:<6}  {:<8}  NAME", "ID", "RISK", "CATEGORY").unwrap();
    for (app, r) in list {
        let category = format!("{:?}", r.category).to_lowercase();
        writeln!(
            out,
            "{:<w$}  {:<6}  {:<8}  {} — {}",
            r.id,
            r.risk.as_str(),
            category,
            app.name,
            r.name
        )
        .unwrap();
    }
    out
}

pub fn rule_details(app: &App, r: &Rule) -> String {
    let mut out = String::new();
    writeln!(out, "{} — {} {}", r.id, app.name, r.name).unwrap();
    writeln!(out, "risk:     {}", r.risk).unwrap();
    writeln!(
        out,
        "category: {}",
        format!("{:?}", r.category).to_lowercase()
    )
    .unwrap();
    writeln!(out, "why:      {}", r.why).unwrap();
    if r.requires_closed {
        writeln!(out, "requires the app to be closed").unwrap();
    }
    for t in &r.targets {
        writeln!(out, "target ({}): {}", t.os, t.root).unwrap();
        if !t.profiles.is_empty() {
            writeln!(out, "    profiles: {}", t.profiles.join(", ")).unwrap();
        }
        writeln!(out, "    paths:    {}", t.paths.join(", ")).unwrap();
        if !t.exclude.is_empty() {
            writeln!(out, "    exclude:  {}", t.exclude.join(", ")).unwrap();
        }
        if let Some(age) = &t.min_age {
            writeln!(out, "    older than {age}").unwrap();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(5 * 1024 * 1024 * 1024), "5.0 GiB");
        assert_eq!(count_size(1, 10), "1 item (10 B)");
    }
}
