//! `purgewise`: the command-line interface.
//!
//! A thin layer over the engine API, shared with the desktop app. Every
//! command prints a human-readable report, or JSON with `--json`.

mod output;
mod sandbox;

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use purgewise_engine::{
    Control, Engine, EngineError, OnConflict, PurgePolicy, ScanOptions, Selection,
};
use purgewise_platform::{PathResolver, ProcessProbe};
use purgewise_rules::RuleSet;

/// Exit codes.
const EXIT_ERROR: u8 = 1;
const EXIT_DECLINED: u8 = 2;
const EXIT_PARTIAL: u8 = 3;

#[derive(Parser)]
#[command(
    name = "purgewise",
    version,
    about = "Safe, transparent system cleaner. Every cleanup can be undone.",
    after_help = "Cleaned items go to quarantine for 7 days. Undo with `purgewise undo`."
)]
struct Cli {
    /// Use the rules in this directory instead of the bundled rules.
    #[arg(long, global = true, value_name = "DIR")]
    rules_dir: Option<PathBuf>,
    /// Print machine-readable JSON instead of a report.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show what can be cleaned. Changes nothing.
    Scan {
        #[command(flatten)]
        select: Select,
        /// List every item, and the entries that were skipped.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Move what a scan finds into quarantine, after confirmation.
    Clean {
        #[command(flatten)]
        select: Select,
        /// Only show what would be cleaned (same as `scan`).
        #[arg(long)]
        dry_run: bool,
        /// Do not ask for confirmation.
        #[arg(short, long)]
        yes: bool,
        /// List every item.
        #[arg(short, long)]
        verbose: bool,
    },
    /// List past cleanups.
    History,
    /// Restore a cleanup from quarantine.
    Undo {
        /// Cleanup id from `purgewise history`.
        #[arg(required_unless_present = "last", conflicts_with = "last")]
        id: Option<String>,
        /// Undo the most recent cleanup.
        #[arg(long)]
        last: bool,
        /// What to do if something already exists at an item's original path.
        #[arg(long, value_enum, default_value_t = Conflict::Skip)]
        on_conflict: Conflict,
    },
    /// Show or empty the quarantine.
    Quarantine {
        #[command(subcommand)]
        action: Option<QuarantineAction>,
    },
    /// List, show and check cleanup rules.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
}

#[derive(Args)]
struct Select {
    /// Only this rule (e.g. `chrome.cache`) or app (e.g. `chrome`). Repeatable.
    #[arg(long = "rule", value_name = "ID")]
    rules: Vec<String>,
    /// Include rules with a small user-visible effect (e.g. cookies).
    #[arg(long)]
    include_review: bool,
    /// Include rules that may lose data. Read their `why` first.
    #[arg(long)]
    include_risky: bool,
}

impl Select {
    fn options(&self) -> ScanOptions {
        ScanOptions {
            selection: Selection {
                rules: self.rules.clone(),
                include_review: self.include_review,
                include_risky: self.include_risky,
            },
            elevated: false,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Conflict {
    /// Keep the item in quarantine.
    Skip,
    /// Restore it next to the existing entry as `name (restored)`.
    Rename,
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Delete quarantined items for good. Cannot be undone.
    Purge {
        /// Every cleanup, not only expired ones.
        #[arg(long, conflicts_with = "txn")]
        all: bool,
        /// Only this cleanup.
        #[arg(long, value_name = "ID")]
        txn: Option<String>,
        /// Do not ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// List the rules for this OS (all OSes with `--all`).
    List {
        #[arg(long)]
        all: bool,
    },
    /// Show one rule in full.
    Show { id: String },
    /// Validate the rule files in a directory.
    Lint { dir: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(cli: &Cli) -> Result<u8, Box<dyn std::error::Error>> {
    if let Command::Rules {
        action: RulesAction::Lint { dir },
    } = &cli.command
    {
        return lint(dir);
    }
    let rules = match &cli.rules_dir {
        Some(dir) => RuleSet::load_dir(dir)?,
        None => RuleSet::bundled(),
    };
    if let Some((resolver, probe, data)) = sandbox::from_env() {
        let engine = Engine::new(rules, resolver, probe, data)?;
        return dispatch(cli, &engine);
    }
    dispatch(cli, &Engine::system(rules)?)
}

fn dispatch<R: PathResolver, P: ProcessProbe>(
    cli: &Cli,
    engine: &Engine<R, P>,
) -> Result<u8, Box<dyn std::error::Error>> {
    let os = engine.resolver().target_os();
    match &cli.command {
        Command::Scan { select, verbose } => {
            let plan = engine.scan(&select.options(), &Control::default())?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                print!("{}", output::plan(&plan, *verbose));
                println!("{}", output::scan_hint(&plan));
            }
            Ok(0)
        }
        Command::Clean {
            select,
            dry_run,
            yes,
            verbose,
        } => {
            let plan = engine.scan(&select.options(), &Control::default())?;
            if !cli.json {
                print!("{}", output::plan(&plan, *verbose));
            }
            if *dry_run || plan.cleanable_items() == 0 {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                } else if plan.cleanable_items() == 0 {
                    println!("Nothing to clean.");
                }
                return Ok(0);
            }
            if !yes {
                let question = format!(
                    "Move {} to quarantine?",
                    output::count_size(plan.cleanable_items(), plan.cleanable_bytes())
                );
                if !confirm(&question)? {
                    println!("Nothing was changed.");
                    return Ok(EXIT_DECLINED);
                }
            }
            let report = engine.execute(&plan, &Control::default())?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", output::exec_report(&report));
            }
            let partial = !report.skipped.is_empty() || !report.failed.is_empty();
            Ok(if partial { EXIT_PARTIAL } else { 0 })
        }
        Command::History => {
            let history = engine.history()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&history)?);
            } else {
                print!("{}", output::history(&history));
            }
            Ok(0)
        }
        Command::Undo {
            id,
            last,
            on_conflict,
        } => {
            let id = match (id, last) {
                (Some(id), _) => id.clone(),
                (None, _) => engine
                    .history()?
                    .into_iter()
                    .find(|t| t.held_items > 0)
                    .map(|t| t.id)
                    .ok_or("no cleanup with items in quarantine")?,
            };
            let on_conflict = match on_conflict {
                Conflict::Skip => OnConflict::Skip,
                Conflict::Rename => OnConflict::Rename,
            };
            let report = engine.undo(&id, on_conflict, &Control::default())?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", output::undo_report(&report));
            }
            let partial = !report.skipped.is_empty() || !report.failed.is_empty();
            Ok(if partial { EXIT_PARTIAL } else { 0 })
        }
        Command::Quarantine { action: None } => {
            let history = engine.history()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&history)?);
            } else {
                print!("{}", output::quarantine(&history, engine.store().dir()));
            }
            Ok(0)
        }
        Command::Quarantine {
            action: Some(QuarantineAction::Purge { all, txn, yes }),
        } => {
            let policy = match (all, txn) {
                (true, _) => PurgePolicy::All,
                (_, Some(id)) => PurgePolicy::Txn(id.clone()),
                _ => PurgePolicy::Expired,
            };
            if policy != PurgePolicy::Expired && !yes {
                let what = match &policy {
                    PurgePolicy::Txn(id) => format!("cleanup {id}"),
                    _ => "everything in quarantine".to_string(),
                };
                if !confirm(&format!("Delete {what} for good? This cannot be undone."))? {
                    println!("Nothing was changed.");
                    return Ok(EXIT_DECLINED);
                }
            }
            let report = engine.purge(&policy)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", output::purge_report(&report));
            }
            Ok(0)
        }
        Command::Rules { action } => {
            match action {
                RulesAction::List { all } => {
                    let filter = (!all).then_some(os);
                    if cli.json {
                        let ids: Vec<_> = output::listed_rules(engine.rules(), filter)
                            .map(|(_, r)| &r.id)
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&ids)?);
                    } else {
                        print!("{}", output::rules_list(engine.rules(), filter));
                    }
                }
                RulesAction::Show { id } => {
                    let (app, rule) = engine
                        .rules()
                        .get(id)
                        .ok_or_else(|| format!("unknown rule: {id}"))?;
                    print!("{}", output::rule_details(app, rule));
                }
                RulesAction::Lint { .. } => unreachable!("handled before the engine starts"),
            }
            Ok(0)
        }
    }
}

fn lint(dir: &std::path::Path) -> Result<u8, Box<dyn std::error::Error>> {
    match RuleSet::load_dir(dir) {
        Ok(set) => {
            println!(
                "ok: {} rules in {} files",
                set.rules().count(),
                set.files().len()
            );
            Ok(0)
        }
        Err(purgewise_rules::RuleSetError::Invalid(issues)) => {
            for issue in &issues {
                println!("{issue}");
            }
            println!("{} problem(s)", issues.len());
            Ok(EXIT_ERROR)
        }
        Err(e) => Err(e.into()),
    }
}

/// Asks a yes/no question on the terminal. Refuses when there is no terminal,
/// so scripts must pass `--yes` explicitly.
fn confirm(question: &str) -> Result<bool, EngineError> {
    if !std::io::stdin().is_terminal() {
        return Err(EngineError::Io(std::io::Error::other(
            "no terminal to confirm on; pass --yes to proceed without confirmation",
        )));
    }
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}
