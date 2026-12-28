use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::ExitCode,
    sync::Arc,
};

use anyhow::Context;
use clap::Args;
use log_sentry_openobserve::{Credentials, OpenObserve, OpenObserveConfig};
use sentry_core::http::RetryPolicy;
use sentry_replay::{Options, Plan, Replay, Step, Timing};

use crate::{
    rules::{PASSWORD, PASSWORD_FILE},
    secret,
};

/// Uses the sign-in and the state folder of "rules". The password comes from
/// OPENOBSERVE_RULES_PASSWORD or OPENOBSERVE_RULES_PASSWORD_FILE.
#[derive(Args)]
pub struct ReplayArgs {
    /// Address of OpenObserve
    #[arg(long, env = "OPENOBSERVE_URL")]
    openobserve_url: String,
    /// OpenObserve organisation
    #[arg(long, env = "OPENOBSERVE_ORG", default_value = "default")]
    openobserve_org: String,
    /// User that can read pipelines in OpenObserve
    #[arg(long, env = "OPENOBSERVE_RULES_USER")]
    openobserve_rules_user: String,
    /// Address of the Pi-hole to send lookups to
    #[arg(long, env = "LOG_SENTRY_REPLAY_DNS")]
    dns: IpAddr,
    /// Port of the Pi-hole
    #[arg(long, default_value_t = 53)]
    dns_port: u16,
    /// Address on your network that the firewall blocks for this container.
    /// The scan rules try it and other addresses that start the same
    #[arg(long, env = "LOG_SENTRY_REPLAY_BLOCKED_ADDRESS")]
    blocked_address: Option<Ipv4Addr>,
    /// Also send about 1000 DNS packets to an unused internet address, for the
    /// rule about DNS in the firewall log
    #[arg(long, env = "LOG_SENTRY_REPLAY_OUTSIDE_DNS")]
    outside_dns: bool,
    /// Test only the rule with this ID. Can be repeated
    #[arg(long)]
    rule: Vec<String>,
    /// Show what would be sent without sending anything
    #[arg(long)]
    dry_run: bool,
    /// Show what the rules and lists stored in the last 7 days, without sending
    /// anything. This covers the rules that need traffic from the internet
    #[arg(long, conflicts_with_all = ["dry_run", "rule"])]
    past: bool,
}

pub async fn run(args: ReplayArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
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
    let options = Options {
        blocked: args.blocked_address,
        outside: args.outside_dns,
        only: args.rule.iter().map(|id| id.to_ascii_lowercase()).collect(),
    };
    let server = SocketAddr::new(args.dns, args.dns_port);
    let replay = Replay::new(
        Arc::new(OpenObserve::new(&config, RetryPolicy::default())?),
        server,
        Timing::default(),
    );
    if args.past {
        print(&replay.past(state_dir).await?.to_string())?;
        return Ok(ExitCode::SUCCESS);
    }
    let plan = replay.plan(state_dir, &options).await?;
    if args.dry_run {
        print(&describe(&plan))?;
        return Ok(ExitCode::SUCCESS);
    }
    let report = replay.run(plan).await?;
    print(&report.to_string())?;
    Ok(if report.is_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn describe(plan: &Plan) -> String {
    let mut lines = vec![format!(
        "Would send {} lookups and connections (nothing was sent)",
        plan.times()
    )];
    for test in &plan.tests {
        lines.push(format!("  {}  {}", test.rule.id, test.rule.title));
        lines.push(format!("      {}", describe_step(&test.step)));
    }
    lines.join("\n")
}

fn describe_step(step: &Step) -> String {
    match step {
        Step::Lookups {
            name,
            record,
            times,
            stays_local,
            ..
        } => {
            let place = if *stays_local {
                "should stay on your network"
            } else {
                "goes to the internet"
            };
            format!("looks up {name} ({record}) {times} times, {place}")
        }
        Step::Connections { targets } => {
            let targets: Vec<String> = targets
                .iter()
                .map(|(address, port)| format!("{address}:{port}"))
                .collect();
            format!("tries to connect to {}", targets.join(", "))
        }
        Step::OutsideDns { target, times } => {
            format!("sends {times} DNS packets to {target}, where nothing is")
        }
        Step::Skip(reason) => format!("not tested: {reason}"),
        Step::Broken(reason) => format!("would fail: {reason}"),
    }
}

fn print(text: &str) -> std::io::Result<()> {
    writeln!(std::io::stdout().lock(), "{}", text.trim_end())
}
