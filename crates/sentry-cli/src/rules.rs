use std::{
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use clap::{Args, Subcommand};
use indicatif::MultiProgress;
use log_sentry_detection::{
    DEFAULT_SOURCE, DetectionModule, INTERVAL_MINUTES, KnownBad, List, Report, Rule, Sentinel,
    Sources, Updater, UpdaterOptions, add_own_lists, known_lists, read_own_lists,
};
use log_sentry_openobserve::{ALERT_STREAM, OpenObserve};
use log_sentry_openobserve::{Credentials, OpenObserveConfig};
use sentry_core::TimeRange;
use tokio::time::MissedTickBehavior;
use tracing::{error, info, warn};

use crate::{progress::UpdateProgress, run::now, secret};

pub const PASSWORD: &str = "OPENOBSERVE_RULES_PASSWORD";
pub const PASSWORD_FILE: &str = "OPENOBSERVE_RULES_PASSWORD_FILE";
const SPAMHAUS: &str = "spamhaus";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How long to wait after a failed update.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);
/// The times in the state are in microseconds.
const HOUR_MICROS: i64 = 3_600_000_000;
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
    /// Use Microsoft Sentinel's rules for network connections and DNS too
    #[arg(
        long,
        env = "LOG_SENTRY_SENTINEL_RULES",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    sentinel: bool,
    /// Compare the logs with Spamhaus's DROP list
    #[arg(
        long,
        env = "LOG_SENTRY_SPAMHAUS_DROP",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    spamhaus: bool,
    /// The other public lists to compare the logs with, by name. Empty for none
    #[arg(
        long,
        env = "LOG_SENTRY_LISTS",
        default_value = "dshield,cins,emerging-threats,firehol,hagezi,hagezi-dns,hagezi-dns-addresses"
    )]
    lists: String,
    /// YAML file with more lists to compare the logs with, such as
    /// lists.local.yaml. Empty for none
    #[arg(long, env = "LOG_SENTRY_OWN_LISTS")]
    own_lists: Option<PathBuf>,
    /// Resolvers that may ask Unbound, such as Pi-hole, separated by commas.
    /// If there are logs of Unbound, the rules and lists also look at what other
    /// devices asked it. Empty to leave that out
    #[arg(long, env = "LOG_SENTRY_ALLOWED_RESOLVERS", default_value = "")]
    allowed_resolvers: String,
    /// Check Pi-hole's lookups as they arrive, for the serious DNS rules. All of
    /// Pi-hole's logs then go through one pipeline in OpenObserve
    #[arg(
        long,
        env = "LOG_SENTRY_REALTIME_RULES",
        default_value_t = false,
        action = clap::ArgAction::Set
    )]
    realtime: bool,
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Download the rules, try them on past logs and install those that pass
    Update {
        /// Keep running, update once a week and check Microsoft's rules daily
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

pub async fn run(
    args: RulesArgs,
    state_dir: &Path,
    screen: &MultiProgress,
) -> anyhow::Result<ExitCode> {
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
    let sources = Sources {
        sigma: args.source,
        sentinel: args.sentinel.then(Sentinel::default),
    };
    let options = UpdaterOptions::default();
    let mut module =
        OpenObserve::new(&config, options.retry.clone())?.with_real_time(args.realtime);
    // With --watch nobody is waiting, and its output is a log.
    let progress = match args.command {
        RulesCommand::Update { watch: false, .. } => Some(Arc::new(UpdateProgress::start(
            screen,
            "Connecting to OpenObserve",
        )?)),
        _ => None,
    };
    // The other commands use the searches that are already installed.
    if let RulesCommand::Update { watch, .. } = args.command {
        let resolvers = addresses(&args.allowed_resolvers)?;
        if !resolvers.is_empty() {
            add_unbound(&mut module, &resolvers, watch).await?;
        }
        // Installing says so too, but a dry run does not get there.
        if args.realtime
            && !watch
            && let Some(name) = module.other_real_time_pipeline().await?
        {
            warn!(
                pipeline = name,
                "pihole already has a real-time pipeline, so all rules stay on their schedule"
            );
        }
    }
    let module: Arc<dyn DetectionModule> = Arc::new(module);
    let mut updater = Updater::new(sources, Arc::clone(&module), options, state_dir);
    if let Some(progress) = &progress {
        updater = updater.with_progress(Arc::<UpdateProgress>::clone(progress));
    }

    let mut lists = chosen_lists(args.spamhaus, &args.lists)?;
    // Compose sets a variable to nothing if it has no value.
    if let Some(path) = args.own_lists.filter(|path| !path.as_os_str().is_empty()) {
        add_own_lists(&mut lists, read_own_lists(&path)?);
    }
    let known_bad = KnownBad::new(lists, module, state_dir);

    match args.command {
        RulesCommand::Update { watch: true, .. } => {
            watch(&updater, args.sentinel, &known_bad).await?;
        }
        RulesCommand::Update { dry_run, .. } => {
            let report = updater.update(now()?, dry_run).await?;
            if let Some(progress) = &progress {
                progress.clear();
            }
            print(&describe(&report, dry_run))?;
        }
        RulesCommand::List => print(&list(&updater, &known_bad, now()?)?)?,
        RulesCommand::Rollback => {
            let set = updater.rollback().await?;
            print(&format!(
                "Restored {} rules, {}. Updates are paused until you run \
                 \"sentry-cli rules resume\".",
                set.rules.len(),
                versions(&set.commit, set.sentinel_commit.as_deref())
            ))?;
        }
        RulesCommand::Resume => {
            updater.resume().await?;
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
                updater.enable(&id.to_ascii_lowercase()).await?,
                "you have not turned off a rule with the id {id}"
            );
            print("The next update can add the rule again.")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn addresses(list: &str) -> anyhow::Result<Vec<IpAddr>> {
    list.split(',')
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| {
            text.parse()
                .with_context(|| format!("{text} in the allowed resolvers is not an address"))
        })
        .collect()
}

/// Looks for logs of Unbound. With `keep_trying`, it waits until OpenObserve
/// answers, because the two can start at the same time.
async fn add_unbound(
    module: &mut OpenObserve,
    resolvers: &[IpAddr],
    keep_trying: bool,
) -> anyhow::Result<()> {
    loop {
        let end = now()?;
        let range = TimeRange {
            start: end.saturating_sub(7 * 24 * HOUR_MICROS),
            end,
        };
        match module.add_unbound(resolvers.to_vec(), range).await {
            Ok(found) => {
                info!(found, "looked for logs of Unbound");
                return Ok(());
            }
            Err(problem) if keep_trying => {
                error!(
                    error = format!("{:#}", anyhow::Error::from(problem)),
                    "could not look for logs of Unbound, will try again in a minute"
                );
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            Err(problem) => return Err(problem).context("could not look for logs of Unbound"),
        }
    }
}

/// Updates once a week and checks Microsoft's rules once a day, also across
/// restarts, and runs the rules that count over a long time. It never stops by
/// itself.
async fn watch(updater: &Updater, sentinel: bool, known_bad: &KnownBad) -> anyhow::Result<()> {
    let mut timer = tokio::time::interval(INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failed_at: Option<Instant> = None;
    loop {
        timer.tick().await;
        // Read each time, because the other commands change it.
        let state = updater.state()?;
        let waiting = failed_at.is_some_and(|time| time.elapsed() < RETRY_AFTER);
        if !state.paused && !waiting {
            let time = now()?;
            let result = if is_due(state.updated_at, WEEK, time) {
                updater.update(time, false).await.map(Some)
            } else if sentinel && is_due(state.sentinel_checked_at, DAY, time) {
                updater.update_sentinel(time).await
            } else {
                Ok(None)
            };
            failed_at = None;
            match result {
                Ok(Some(report)) => print(&describe(&report, false))?,
                Ok(None) => {}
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
        match known_bad.run(now()?).await {
            Ok(0) => {}
            Ok(matches) => info!(matches, "found addresses or domains on the public lists"),
            Err(problem) => error!(
                error = format!("{:#}", anyhow::Error::from(problem)),
                "could not compare the logs with the public lists, will try again"
            ),
        }
    }
}

/// The lists that are turned on, in the order in which matches are named.
fn chosen_lists(spamhaus: bool, names: &str) -> anyhow::Result<Vec<List>> {
    let mut names: Vec<&str> = names
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    let mut lists = known_lists();
    for name in &names {
        ensure!(
            lists.iter().any(|list| list.id == *name),
            "there is no list called {name}, the names are: {}",
            lists
                .iter()
                .map(|list| list.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    // Spamhaus has a setting of its own, which is older than the others.
    names.retain(|name| *name != SPAMHAUS);
    if spamhaus {
        names.push(SPAMHAUS);
    }
    lists.retain(|list| names.contains(&list.id.as_str()));
    Ok(lists)
}

fn is_due(last: Option<i64>, every: Duration, now: i64) -> bool {
    last.is_none_or(|last| {
        let passed = u128::try_from(now.saturating_sub(last)).unwrap_or(0);
        passed >= every.as_micros()
    })
}

fn list(updater: &Updater, known_bad: &KnownBad, now: i64) -> anyhow::Result<String> {
    let state = updater.state()?;
    let mut lines = vec![format!(
        "{} rules, {}{}",
        state.installed.rules.len(),
        versions(
            &state.installed.commit,
            state.installed.sentinel_commit.as_deref()
        ),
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
    let mut lists = known_bad.state()?.lists;
    for list in known_bad.lists() {
        let state = lists.remove(&list.id).unwrap_or_default();
        let mut line = match state.downloaded_at {
            None => format!("{}: not downloaded yet", list.title),
            Some(time) => format!(
                "{}: {} entries, {} hours old, matches: {} allowed, {} blocked ({})",
                list.title,
                state.entries,
                now.saturating_sub(time) / HOUR_MICROS,
                state.allowed,
                state.blocked,
                list.author
            ),
        };
        if let Some(problem) = state.problem {
            line.push_str(&format!("\n  last try: {problem}"));
        }
        lines.push(line);
    }
    Ok(lines.join("\n"))
}

fn describe(report: &Report, dry_run: bool) -> String {
    let mut lines = vec![format!(
        "{}{}",
        versions(&report.commit, report.sentinel_commit.as_deref()),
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
    lines.push(format!(
        "still running, but matching a lot: {}",
        report.noisy.len()
    ));
    for (rule, reason) in &report.noisy {
        lines.push(format!("{}: {reason}", line(rule)));
    }
    lines.push(format!(
        "short of older logs: {}",
        report.short_of_logs.len()
    ));
    for (rule, effect) in &report.short_of_logs {
        lines.push(format!("{}: {effect}", line(rule)));
    }
    lines.push(format!("held back: {}", report.held_back.len()));
    for (rule, reason) in &report.held_back {
        lines.push(format!("{}: {reason}", line(rule)));
    }
    lines.push(format!("not usable here: {}", report.skipped.len()));
    for skipped in &report.skipped {
        lines.push(format!("  {}: {}", skipped.path, skipped.reason));
    }
    lines.push(format!(
        "OpenObserve runs most rules every {INTERVAL_MINUTES} minutes, or as lookups arrive if \
         you turned that on. The others only run while \
         \"rules update --watch\" does. Matches are stored in {ALERT_STREAM}."
    ));
    lines.join("\n")
}

fn versions(sigma: &str, sentinel: Option<&str>) -> String {
    let mut text = format!("Sigma commit {sigma}");
    if let Some(commit) = sentinel {
        text.push_str(&format!(", Sentinel commit {commit}"));
    }
    text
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
        assert!(is_due(None, WEEK, 0));
        assert!(!is_due(Some(5), WEEK, week + 4));
        assert!(is_due(Some(5), WEEK, week + 5));
        // The clock was set back.
        assert!(!is_due(Some(week), WEEK, 0));
    }

    #[test]
    fn chooses_the_lists_by_name() {
        let ids = |spamhaus, names| -> Vec<_> {
            let lists = chosen_lists(spamhaus, names).unwrap();
            lists.into_iter().map(|list| list.id).collect()
        };
        assert_eq!(
            ids(true, "hagezi, dshield"),
            ["spamhaus", "dshield", "hagezi"]
        );
        assert_eq!(ids(true, ""), ["spamhaus"]);
        assert!(ids(false, "spamhaus").is_empty());
        assert!(chosen_lists(true, "dsheild").is_err());
    }
}
