use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use anyhow::Context;
use clap::{Args, Subcommand};
use log_sentry_control::{
    Audit, AuditReport, CONTROL_STREAM, Config, Direction, Firewall, Layout, Place, plan,
    unknown_zones,
};
use log_sentry_unifi::{Fingerprint, UniFi, UniFiConfig};
use sentry_core::http::RetryPolicy;
use tracing::{error, info};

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
    /// Record what would be blocked, once an hour. Nothing is changed on the firewall
    Audit {
        #[command(flatten)]
        firewall: FirewallArgs,
        #[command(flatten)]
        logs: LogArgs,
        /// Run once, then stop
        #[arg(long)]
        once: bool,
        /// Run once and print the results, without storing them or saving progress
        #[arg(long)]
        dry_run: bool,
    },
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
    fn firewall(&self) -> anyhow::Result<UniFi> {
        let key =
            secret::read(KEY, KEY_FILE)?.with_context(|| format!("set {KEY} or {KEY_FILE}"))?;
        // Compose sets a variable to nothing if it has no value.
        let given = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
        let fingerprint = given(&self.unifi_cert_sha256)
            .map(|text| text.parse::<Fingerprint>())
            .transpose()
            .context("UNIFI_CERT_SHA256 is not valid")?;
        Ok(UniFi::new(UniFiConfig {
            url: self.unifi_url.clone(),
            key,
            fingerprint,
            site: given(&self.unifi_site),
            retry: RetryPolicy::default(),
        })?)
    }
}

pub async fn run(args: ControlArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
    match args.command {
        ControlCommand::Check(args) => {
            let config = Config::read(&args.config)?;
            let layout = args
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
        ControlCommand::Audit {
            firewall,
            logs,
            once,
            dry_run,
        } => {
            let audit = Audit::new(logs.client()?, Box::new(firewall.firewall()?), state_dir);
            // Finds a problem with the settings now, and not in the first run.
            Config::read(&firewall.config)?;
            loop {
                let result = audit_once(&audit, &firewall.config, dry_run).await;
                if once || dry_run {
                    return result.map(|()| ExitCode::SUCCESS);
                }
                let wait = match result {
                    Ok(()) => EVERY,
                    Err(error) => {
                        error!(
                            error = format!("{error:#}"),
                            "the audit failed, will try again in 5 minutes"
                        );
                        RETRY_AFTER
                    }
                };
                tokio::time::sleep(wait).await;
            }
        }
    }
}

async fn audit_once(audit: &Audit, config: &Path, dry_run: bool) -> anyhow::Result<()> {
    // Read for each run, so an edit works without a restart.
    let config = Config::read(config)?;
    let AuditReport { rows, decisions } = audit.run(&config, now()?, dry_run).await?;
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
        "audit finished, nothing was changed on the firewall"
    );
    Ok(())
}

fn describe(config: &Config, layout: &Layout) -> String {
    let mut lines = vec![
        format!(
            "Connected to UniFi Network {}. The zone-based firewall is on.",
            clean(&layout.version)
        ),
        "This is audit mode, so nothing is changed on the gateway.".into(),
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
