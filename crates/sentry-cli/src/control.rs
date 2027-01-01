use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use anyhow::Context;
use clap::{Args, Subcommand};
use log_sentry_control::{
    Applied, Audit, AuditReport, Blocking, BlockingReport, CONTROL_STREAM, Config, Direction,
    Firewall, Layout, Mode, Place, plan, unknown_zones,
};
use log_sentry_unifi::{Fingerprint, UniFi, UniFiConfig, UniFiEnforcer};
use sentry_core::http::RetryPolicy;
use tracing::{error, info, warn};

use crate::{
    run::{LogArgs, now},
    secret,
};

const KEY: &str = "UNIFI_API_KEY";
const KEY_FILE: &str = "UNIFI_API_KEY_FILE";
/// How often the rules service compares the logs with the lists.
const EVERY: Duration = Duration::from_secs(60 * 60);
const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);

/// The API key is not an argument, because other users of the computer can see
/// those. It comes from UNIFI_API_KEY or UNIFI_API_KEY_FILE.
#[derive(Args)]
pub struct ControlArgs {
    #[command(subcommand)]
    command: ControlCommand,
}

#[derive(Subcommand)]
enum ControlCommand {
    /// Connect to the firewall, and show the zones and where rules would go
    Check(FirewallArgs),
    /// Print how the firewall is set up, as JSON, to check it or have it checked.
    /// This only reads. Passwords and keys are left out
    Export(UniFiArgs),
    /// Record what would be blocked, once an hour. Nothing is changed on the firewall
    Audit(LoopArgs),
    /// Do what the mode in the settings says, once an hour. With "mode: block", this
    /// adds rules and address lists to the firewall. With "mode: audit", it removes them
    Run {
        #[command(flatten)]
        args: LoopArgs,
        #[command(flatten)]
        lists: ListsArgs,
    },
    /// Remove every rule and address list that log-sentry added, and stop blocking
    Remove {
        #[command(flatten)]
        firewall: FirewallArgs,
        #[command(flatten)]
        lists: ListsArgs,
        /// Print what would be removed, without changing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Let "control run" block again after "control remove"
    Resume {
        #[command(flatten)]
        firewall: FirewallArgs,
        #[command(flatten)]
        lists: ListsArgs,
    },
}

#[derive(Args)]
struct LoopArgs {
    #[command(flatten)]
    firewall: FirewallArgs,
    #[command(flatten)]
    logs: LogArgs,
    /// Run once, then stop
    #[arg(long)]
    once: bool,
    /// Run once and print the results, without changing or storing anything
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ListsArgs {
    /// State folder of the rules service, which has the lists. It is only read
    /// [default: the state folder]
    #[arg(long, env = "LOG_SENTRY_LISTS_DIR")]
    lists_dir: Option<PathBuf>,
}

#[derive(Args)]
struct FirewallArgs {
    /// File with the zones, lists and safe addresses
    #[arg(
        long,
        env = "LOG_SENTRY_CONTROL_CONFIG",
        default_value = "control.local.yaml"
    )]
    config: PathBuf,
    #[command(flatten)]
    unifi: UniFiArgs,
}

#[derive(Args)]
struct UniFiArgs {
    /// Address of the UniFi gateway, such as https://192.168.1.1
    #[arg(long, env = "UNIFI_URL")]
    unifi_url: String,
    /// Site on the UniFi gateway, if it has more than one
    #[arg(long, env = "UNIFI_SITE")]
    unifi_site: Option<String>,
    /// SHA-256 fingerprint of the gateway's certificate
    #[arg(long, env = "UNIFI_CERT_SHA256")]
    unifi_cert_sha256: Option<String>,
}

impl FirewallArgs {
    fn blocking(&self, lists: &ListsArgs, state_dir: &Path) -> anyhow::Result<Blocking> {
        let lists = lists.lists_dir.as_deref();
        let lists = lists.filter(|dir| !dir.as_os_str().is_empty());
        let firewall = UniFiEnforcer::new(self.unifi.config()?)?;
        let lists = lists.unwrap_or(state_dir);
        Ok(Blocking::new(Box::new(firewall), state_dir, lists))
    }
}

impl UniFiArgs {
    /// This can only read.
    fn firewall(&self) -> anyhow::Result<UniFi> {
        Ok(UniFi::new(self.config()?)?)
    }

    fn config(&self) -> anyhow::Result<UniFiConfig> {
        let key =
            secret::read(KEY, KEY_FILE)?.with_context(|| format!("set {KEY} or {KEY_FILE}"))?;
        // Compose sets a variable to nothing if it has no value.
        let given = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
        let fingerprint = given(&self.unifi_cert_sha256)
            .map(|text| text.parse::<Fingerprint>())
            .transpose()
            .context("UNIFI_CERT_SHA256 is not valid")?;
        Ok(UniFiConfig {
            url: self.unifi_url.clone(),
            key,
            fingerprint,
            site: given(&self.unifi_site),
            retry: RetryPolicy::default(),
        })
    }
}

pub async fn run(args: ControlArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
    match args.command {
        ControlCommand::Check(args) => {
            let config = Config::read(&args.config)?;
            let layout = args
                .unifi
                .firewall()?
                .layout()
                .await
                .map_err(anyhow::Error::from_boxed)?;
            print(&describe(&config, &layout))?;
            Ok(if unknown_zones(&config, &layout).is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        ControlCommand::Export(args) => {
            let export = args.firewall()?.export().await;
            let export = export.map_err(anyhow::Error::from_boxed)?;
            print(&serde_json::to_string_pretty(&export)?)?;
            Ok(ExitCode::SUCCESS)
        }
        ControlCommand::Audit(args) => watch(args, None, state_dir).await,
        ControlCommand::Run { args, lists } => {
            let blocking = args.firewall.blocking(&lists, state_dir)?;
            watch(args, Some(&blocking), state_dir).await
        }
        ControlCommand::Remove {
            firewall,
            lists,
            dry_run,
        } => {
            let blocking = firewall.blocking(&lists, state_dir)?;
            let applied = blocking.remove(dry_run).await?;
            print(&changes(&applied, dry_run))?;
            if !dry_run {
                print("Blocking stays off until you run \"control resume\".")?;
            }
            Ok(ExitCode::SUCCESS)
        }
        ControlCommand::Resume { firewall, lists } => {
            firewall.blocking(&lists, state_dir)?.resume().await?;
            print("The next run of \"control run\" does what the mode in the settings says.")?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Runs once an hour. Without `blocking`, nothing can be changed on the firewall.
async fn watch(
    args: LoopArgs,
    blocking: Option<&Blocking>,
    state_dir: &Path,
) -> anyhow::Result<ExitCode> {
    let firewall = Box::new(args.firewall.unifi.firewall()?);
    let audit = Audit::new(args.logs.client()?, firewall, state_dir);
    // Finds a problem with the settings now, and not in the first run.
    Config::read(&args.firewall.config)?;
    loop {
        let result = run_once(&audit, blocking, &args.firewall.config, args.dry_run).await;
        if args.once || args.dry_run {
            return result.map(|()| ExitCode::SUCCESS);
        }
        let wait = match result {
            Ok(()) => EVERY,
            Err(error) => {
                error!(
                    error = format!("{error:#}"),
                    "the run failed, will try again in 5 minutes"
                );
                RETRY_AFTER
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn run_once(
    audit: &Audit,
    blocking: Option<&Blocking>,
    config: &Path,
    dry_run: bool,
) -> anyhow::Result<()> {
    // Read for each run, so an edit works without a restart.
    let config = Config::read(config)?;
    let mut mode = Mode::Audit;
    let blocked = match blocking {
        Some(blocking) => match block_once(blocking, &config, dry_run).await {
            Ok(now) => {
                mode = now;
                Ok(())
            }
            Err(error) => Err(error),
        },
        None => {
            if config.mode == Mode::Block {
                warn!("the settings have \"mode: block\", but \"control audit\" never blocks");
            }
            Ok(())
        }
    };
    // The audit still says what happens if blocking has a problem.
    let audited = audit_once(audit, &config, mode, dry_run).await;
    if let (Err(_), Err(error)) = (&blocked, &audited) {
        error!(error = format!("{error:#}"), "the audit failed too");
    }
    blocked.and(audited)
}

/// Returns whether log-sentry is blocking now.
async fn block_once(blocking: &Blocking, config: &Config, dry_run: bool) -> anyhow::Result<Mode> {
    match blocking.run(config, now()?, dry_run).await? {
        BlockingReport::Paused => {
            warn!(
                "not blocking, because of \"control remove\". Start again with \"control resume\""
            );
            Ok(Mode::Audit)
        }
        BlockingReport::Done(applied) => {
            if dry_run {
                print(&changes(&applied, dry_run))?;
            } else {
                for warning in &applied.warnings {
                    warn!("{}", clean(warning));
                }
                info!(
                    mode = config.mode.as_str(),
                    changes = applied.changes.len(),
                    "the firewall matches the settings"
                );
            }
            Ok(config.mode)
        }
    }
}

fn changes(applied: &Applied, dry_run: bool) -> String {
    let mut lines = vec![
        match (applied.changes.is_empty(), dry_run) {
            (true, _) => "Nothing has to change on the firewall.",
            (false, true) => "This would change on the firewall:",
            (false, false) => "This was changed on the firewall:",
        }
        .to_owned(),
    ];
    let changes = applied.changes.iter();
    lines.extend(changes.map(|change| format!("  {}", clean(change))));
    let warnings = applied.warnings.iter();
    lines.extend(warnings.map(|warning| format!("WARNING: {}", clean(warning))));
    lines.join("\n")
}

async fn audit_once(
    audit: &Audit,
    config: &Config,
    mode: Mode,
    dry_run: bool,
) -> anyhow::Result<()> {
    let AuditReport { rows, decisions } = audit.run(config, mode, now()?, dry_run).await?;
    if dry_run {
        // JSON escapes control characters, so log text cannot affect a terminal.
        for row in &rows {
            print(&row.to_string())?;
        }
    }
    info!(
        connections = rows.len(),
        ?decisions,
        stored_in = (!dry_run).then_some(CONTROL_STREAM),
        "audit finished"
    );
    Ok(())
}

fn describe(config: &Config, layout: &Layout) -> String {
    let mut lines = vec![
        format!(
            "Connected to UniFi Network {}. The zone-based firewall is on.",
            clean(&layout.version)
        ),
        match config.mode {
            Mode::Audit => "The settings say audit mode, so nothing is blocked.",
            Mode::Block => {
                "The settings say block mode. \"control run\" blocks, \"control audit\" does not."
            }
        }
        .into(),
        match layout.rules.iter().filter(|rule| rule.managed).count() {
            0 => "The gateway has no rules of log-sentry.".into(),
            count => format!("The gateway has {count} rules of log-sentry."),
        },
        String::new(),
        "Zones:".into(),
    ];
    for zone in &layout.zones {
        let networks: Vec<String> = zone.networks.iter().map(ToString::to_string).collect();
        lines.push(format!(
            "  {}{}: {}",
            clean(&zone.name),
            if config.zones.contains_key(&zone.name) {
                " (chosen)"
            } else {
                ""
            },
            if networks.is_empty() {
                "no known networks".into()
            } else {
                networks.join(", ")
            }
        ));
    }
    for zone in unknown_zones(config, layout) {
        lines.push(format!(
            "  WARNING: the settings have a zone called {zone}, and the gateway does not"
        ));
    }
    lines.push(String::new());
    lines.push("Where the rules would go:".into());
    for place in plan(config, layout) {
        lines.extend(describe_place(&place));
    }
    lines.join("\n")
}

fn describe_place(place: &Place<'_>) -> Vec<String> {
    let rule =
        |rule: &log_sentry_control::Rule| format!("{} \"{}\"", rule.index, clean(&rule.name));
    let position = match (place.before.last(), place.after.first()) {
        (None, None) => "you have no custom rules here".into(),
        (None, Some(next)) => format!("before all your custom rules, the first is {}", rule(next)),
        (Some(last), None) => format!("after all your custom rules, the last is {}", rule(last)),
        (Some(last), Some(next)) => format!("between {} and {}", rule(last), rule(next)),
    };
    let mut lines = vec![format!(
        "  {}, {}: {position}",
        place.zone,
        place.direction.as_str()
    )];
    let bypasses: Vec<String> = place.bypasses().map(rule).collect();
    if !bypasses.is_empty() {
        lines.push(format!(
            "    WARNING: these are checked first, and what they allow would not be blocked: {}",
            bypasses.join(", ")
        ));
    }
    if !place.logs_allowed {
        lines.push(match place.direction {
            Direction::Outgoing => {
                "    WARNING: no rule here logs what it allows, so audit mode will find nothing. \
                 Turn on logging for the rule that allows this traffic"
                    .into()
            }
            Direction::Incoming => {
                "    NOTE: no rule here logs what it allows. That is fine if you do not let \
                 anything in, such as with a port forward"
                    .into()
            }
        });
    }
    lines
}

/// Names come from the gateway, so they must not affect a terminal.
fn clean(text: &str) -> String {
    text.chars().filter(|char| !char.is_control()).collect()
}

fn print(text: &str) -> std::io::Result<()> {
    writeln!(std::io::stdout().lock(), "{text}")
}

#[cfg(test)]
mod tests {
    use log_sentry_control::{Action, Rule, Zone};

    use super::*;

    #[test]
    fn describes_zones_and_places() {
        let config = Config::parse(
            "lists: [firehol]\nposition: 10001\nzones: {Internal: {directions: [outgoing]}, X: {}}",
        )
        .unwrap();
        let rule = |index, name: &str| Rule {
            index,
            name: name.into(),
            from: "Internal".into(),
            to: "External".into(),
            custom: true,
            managed: false,
            action: Action::Allow,
            enabled: true,
            logs: false,
        };
        let layout = Layout {
            version: "11.1.67".into(),
            internet: "External".into(),
            zones: vec![Zone {
                name: "Internal".into(),
                networks: vec![],
            }],
            rules: vec![rule(10_000, "TV\u{1b}[2J"), rule(10_001, "Phones")],
        };
        let text = describe(&config, &layout);
        for expected in [
            "UniFi Network 11.1.67",
            "Internal (chosen): no known networks",
            "a zone called X",
            "Internal, outgoing: between 10000 \"TV[2J\" and 10001 \"Phones\"",
            "would not be blocked: 10000",
            "no rule here logs",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
    }
}
