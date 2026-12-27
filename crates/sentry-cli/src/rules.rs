use std::{
    io::Write,
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use clap::{Args, Subcommand};
use sentry_detect::{Credentials, OpenObserveConfig};
use sentry_rules::{
    ALERT_STREAM, DEFAULT_SOURCE, INTERVAL_MINUTES, Report, Rule, Updater, UpdaterOptions,
};
use tokio::time::MissedTickBehavior;
use tracing::{error, info};

use crate::{run::now, secret};

const PASSWORD: &str = "OPENOBSERVE_RULES_PASSWORD";
const PASSWORD_FILE: &str = "OPENOBSERVE_RULES_PASSWORD_FILE";
const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How long to wait after a failed update.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
const INTERVAL: Duration = Duration::from_secs(INTERVAL_MINUTES as u64 * 60);

/// The sign-in is separate from the one that reads logs. The password comes
/// from OPENOBSERVE_RULES_PASSWORD or OPENOBSERVE_RULES_PASSWORD_FILE.
#[derive(Args)]
pub struct RulesArgs {
    /// Address of OpenObserve
    #[arg(long, env = "OPENOBSERVE_URL")]
    openobserve_url: String,
    /// OpenObserve organisation
    #[arg(long, env = "OPENOBSERVE_ORG", default_value = "default")]
    openobserve_org: String,
    /// User that may change pipelines in OpenObserve
    #[arg(long, env = "OPENOBSERVE_RULES_USER")]
    openobserve_rules_user: String,
    /// Where to download the Sigma rules, as a .tar.gz made by Git
    #[arg(long, env = "LOG_SENTRY_RULES_SOURCE", default_value = DEFAULT_SOURCE)]
    source: String,
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Download the rules, try them on past logs and install those that pass
    Update {
        /// Keep running, and update once a week
        #[arg(long, conflicts_with = "dry_run")]
        watch: bool,
        /// Show what would change without changing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// List the installed rules
    List,
    /// Restore the rules from before the last change, and pause updates
    Rollback,
    /// Let updates continue after a rollback
    Resume,
    /// Turn a rule off for good
    Disable { id: String },
    /// Let the next update add a rule again
    Enable { id: String },
}

pub async fn run(args: RulesArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
    let password = secret::read(PASSWORD, PASSWORD_FILE)?
        .with_context(|| format!("set {PASSWORD} or {PASSWORD_FILE}"))?;
    let config = OpenObserveConfig {
        url: args.openobserve_url,
        org: args.openobserve_org,
        credentials: Credentials {
            user: args.openobserve_rules_user,
            password,
        },
    };
    let updater = Updater::new(args.source, &config, UpdaterOptions::default(), state_dir)?;

    match args.command {
        RulesCommand::Update { watch: true, .. } => watch(&updater).await?,
        RulesCommand::Update { dry_run, .. } => {
            let report = updater.update(now()?, dry_run).await?;
            print(&describe(&report, dry_run))?;
        }
        RulesCommand::List => print(&list(&updater)?)?,
        RulesCommand::Rollback => {
            let set = updater.rollback().await?;
            print(&format!(
                "Restored {} rules from commit {}. Updates are paused until you run \
                 \"sentry-cli rules resume\".",
                set.rules.len(),
                set.commit
            ))?;
        }
        RulesCommand::Resume => {
            updater.resume()?;
            print("Updates continue.")?;
        }
        RulesCommand::Disable { id } => {
            let id = id.to_ascii_lowercase();
            let state = updater.state()?;
            ensure!(
                state.installed.rules.iter().any(|rule| rule.id == id),
                "no installed rule has the id {id}"
            );
            updater.disable(&id).await?;
            print("The rule is off.")?;
        }
        RulesCommand::Enable { id } => {
            ensure!(
                updater.enable(&id.to_ascii_lowercase())?,
                "you have not turned off a rule with the id {id}"
            );
            print("The next update can add the rule again.")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Updates once a week, also across restarts, and runs the rules that count
/// over a long time. It never stops by itself.
async fn watch(updater: &Updater) -> anyhow::Result<()> {
    let mut timer = tokio::time::interval(INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failed_at: Option<Instant> = None;
    loop {
        timer.tick().await;
        // Read each time, because the other commands change it.
        let state = updater.state()?;
        let waiting = failed_at.is_some_and(|time| time.elapsed() < RETRY_AFTER);
        if !state.paused && !waiting && is_due(state.updated_at, now()?) {
            failed_at = None;
            match updater.update(now()?, false).await {
                Ok(report) => print(&describe(&report, false))?,
                Err(problem) => {
                    failed_at = Some(Instant::now());
                    error!(
                        error = format!("{:#}", anyhow::Error::from(problem)),
                        "could not update the rules, will try again in an hour"
                    );
                }
            }
        }
        match updater.count(now()?).await {
            Ok(matches) => info!(matches, "ran the rules that count over a long time"),
            Err(problem) => error!(
                error = format!("{:#}", anyhow::Error::from(problem)),
                "could not run the rules that count over a long time, will try again"
            ),
        }
    }
}

fn is_due(updated_at: Option<i64>, now: i64) -> bool {
    updated_at.is_none_or(|last| {
        let passed = u128::try_from(now.saturating_sub(last)).unwrap_or(0);
        passed >= WEEK.as_micros()
    })
}

fn list(updater: &Updater) -> anyhow::Result<String> {
    let state = updater.state()?;
    let mut lines = vec![format!(
        "{} rules from commit {}{}",
        state.installed.rules.len(),
        state.installed.commit,
        if state.paused {
            ", updates are paused"
        } else {
            ""
        }
    )];
    lines.extend(state.installed.rules.iter().map(line));
    lines.extend(
        state
            .disabled
            .iter()
            .map(|id| format!("  {id}  turned off")),
    );
    Ok(lines.join("\n"))
}

fn describe(report: &Report, dry_run: bool) -> String {
    let mut lines = vec![format!(
        "Sigma commit {}{}",
        report.commit,
        if dry_run {
            " (nothing was changed)"
        } else {
            ""
        }
    )];
    for (label, rules) in [
        ("added", &report.added),
        ("changed", &report.changed),
        ("removed", &report.removed),
    ] {
        lines.push(format!("{label}: {}", rules.len()));
        lines.extend(rules.iter().map(line));
    }
    lines.push(format!("unchanged: {}", report.unchanged));
    lines.push(format!("held back: {}", report.held_back.len()));
    for (rule, reason) in &report.held_back {
        lines.push(format!("{}: {reason}", line(rule)));
    }
    lines.push(format!("not usable here: {}", report.skipped.len()));
    for skipped in &report.skipped {
        lines.push(format!("  {}: {}", skipped.path, skipped.reason));
    }
    lines.push(format!(
        "The rules run every {INTERVAL_MINUTES} minutes and their matches are stored in \
         {ALERT_STREAM}. Rules that count over a longer time need \"rules update --watch\"."
    ));
    lines.join("\n")
}

fn line(rule: &Rule) -> String {
    format!("  {}  {:<8}  {}", rule.id, rule.level.as_str(), rule.title)
}

fn print(text: &str) -> std::io::Result<()> {
    writeln!(std::io::stdout().lock(), "{text}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_is_due_after_a_week() {
        let week = i64::try_from(WEEK.as_micros()).unwrap();
        assert!(is_due(None, 0));
        assert!(!is_due(Some(5), week + 4));
        assert!(is_due(Some(5), week + 5));
        // The clock was set back.
        assert!(!is_due(Some(week), 0));
    }
}
