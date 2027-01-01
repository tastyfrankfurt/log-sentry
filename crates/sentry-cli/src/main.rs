//! Command line interface for log-sentry.
#![forbid(unsafe_code)]

use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

mod alerts;
mod context;
mod control;
mod eval;
mod progress;
mod replay;
mod rules;
mod run;
mod secret;

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use indicatif::MultiProgress;
use sentry_core::{DEFAULT_MODEL, DEFAULT_SERVER_URL, DigestCheck, DigestStore, ModelConfig};
use sentry_triage::{
    AnswerMode, ClientOptions, ModelClient, Outcome, check_health, preload, watch,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    version,
    about = "Triages suspicious home network events with a local model"
)]
struct Cli {
    #[command(flatten)]
    settings: Settings,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Settings {
    /// Address of the model server (Ollama, or one with the same API)
    #[arg(long, global = true, env = "LOG_SENTRY_SERVER_URL", default_value = DEFAULT_SERVER_URL)]
    server_url: String,
    /// Model name
    #[arg(long, global = true, env = "LOG_SENTRY_MODEL", default_value = DEFAULT_MODEL)]
    model: String,
    /// Let the model reason before it answers, which is much slower
    #[arg(long, global = true, env = "LOG_SENTRY_REASONING")]
    reasoning: bool,
    /// Folder that holds the recorded model digest
    #[arg(
        long,
        global = true,
        env = "LOG_SENTRY_STATE_DIR",
        default_value = "state"
    )]
    state_dir: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Download the model if needed, then load it and keep it in memory
    Preload(PreloadArgs),
    /// Report whether the model is loaded and how much of it is in VRAM
    Health,
    /// Scan OpenObserve on a schedule and triage what it finds
    Run(run::RunArgs),
    /// Send a test alert to every alert output that is on
    TestAlert(run::TestAlertArgs),
    /// Keep the Sigma rules in OpenObserve up to date
    Rules(rules::RulesArgs),
    /// Record what the firewall should block, without changing it
    Control(control::ControlArgs),
    /// Test the installed rules with real, harmless traffic
    Replay(replay::ReplayArgs),
    /// Test the model on labelled cases
    Eval(eval::EvalArgs),
}

#[derive(Args)]
struct PreloadArgs {
    /// Seconds to wait for the model server to start
    #[arg(long, default_value_t = 120)]
    wait: u64,
    /// Keep running, and load the model again after a server restart
    #[arg(long)]
    watch: bool,
    /// Seconds between checks with --watch
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    interval: u64,
    /// Trust the model's current digest if it has changed
    #[arg(long)]
    accept_digest: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let screen = MultiProgress::new();
    let logs = progress::LogWriter(screen.clone());
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(io::stderr().is_terminal())
        .with_writer(move || logs.clone())
        .init();

    let cli = Cli::parse();
    // Dropping the command cancels any request that is in progress.
    tokio::select! {
        result = run(cli, &screen) => result,
        signal = shutdown_signal() => {
            signal.context("cannot listen for shutdown signals")?;
            info!("shutting down");
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run(cli: Cli, screen: &MultiProgress) -> anyhow::Result<ExitCode> {
    let config = ModelConfig {
        server_url: cli.settings.server_url,
        model: cli.settings.model,
    };
    let client = ModelClient::new(&config, ClientOptions::default())?;
    let digests = DigestStore::new(&cli.settings.state_dir);

    let mode = if cli.settings.reasoning {
        AnswerMode::Reasoning
    } else {
        AnswerMode::Schema
    };

    match cli.command {
        Command::Run(args) => run::run(args, &client, mode, &cli.settings.state_dir).await,
        Command::TestAlert(args) => run::test_alerts(args, &cli.settings.state_dir).await,
        Command::Rules(args) => rules::run(args, &cli.settings.state_dir, screen).await,
        Command::Control(args) => control::run(args, &cli.settings.state_dir).await,
        Command::Replay(args) => replay::run(args, &cli.settings.state_dir).await,
        Command::Eval(args) => eval::run(args, &client, mode).await,
        Command::Preload(args) => {
            let wait = Duration::from_secs(args.wait);
            let first = preload(&client, &digests, wait, args.accept_digest).await;
            if args.watch {
                match first {
                    Ok(outcome) => println!("{}", describe(&outcome)),
                    Err(error) => tracing::error!(
                        error = &error as &dyn std::error::Error,
                        "could not load the model, will try again"
                    ),
                }
                watch(&client, &digests, Duration::from_secs(args.interval), wait).await;
            } else {
                println!("{}", describe(&first?));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Health => Ok(match check_health(&client, &digests).await? {
            Some(outcome) => {
                println!("{}", describe(&outcome));
                ExitCode::SUCCESS
            }
            None => {
                println!("{} is not loaded", client.model());
                ExitCode::FAILURE
            }
        }),
    }
}

#[cfg(unix)]
async fn shutdown_signal() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

fn describe(outcome: &Outcome) -> String {
    let model = &outcome.model;
    let percent = (u128::from(model.size_vram) * 100)
        .checked_div(u128::from(model.size))
        .unwrap_or(0);
    let context = model
        .context_length
        .map_or_else(|| "not reported".to_owned(), |tokens| tokens.to_string());
    let digest = match &outcome.digest {
        DigestCheck::Matches => "matches the recorded one".to_owned(),
        DigestCheck::Unrecorded => "seen for the first time".to_owned(),
        DigestCheck::Changed { recorded } => format!("WARNING: changed from {recorded}"),
    };
    format!(
        "{name} is loaded\n  \
         memory:  {size}\n  \
         in VRAM: {vram} ({percent}%)\n  \
         context: {context}\n  \
         digest:  {digest_value} ({digest})",
        name = model.name,
        size = gib(model.size),
        vram = gib(model.size_vram),
        digest_value = model.digest,
    )
}

fn gib(bytes: u64) -> String {
    let tenths = u128::from(bytes) * 10 / (1 << 30);
    format!("{}.{} GiB", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use sentry_triage::LoadedModel;

    use super::*;

    #[test]
    fn arguments_are_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn describes_vram_and_a_changed_digest() {
        let text = describe(&Outcome {
            model: LoadedModel {
                name: "m".into(),
                digest: "new".into(),
                size: 4 << 30,
                size_vram: 3 << 30,
                context_length: Some(8192),
            },
            digest: DigestCheck::Changed {
                recorded: "old".into(),
            },
        });
        assert!(text.contains("in VRAM: 3.0 GiB (75%)"), "{text}");
        assert!(text.contains("WARNING: changed from old"), "{text}");
    }
}
