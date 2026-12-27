use std::{
    env, fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use clap::Args;
use secrecy::SecretString;
use sentry_detect::{
    Credentials, Detector, IpsAlert, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
    PiholeBypass, ScanOptions, Scanner,
};
use tracing::{error, info};

const PASSWORD: &str = "OPENOBSERVE_PASSWORD";
const PASSWORD_FILE: &str = "OPENOBSERVE_PASSWORD_FILE";

/// The password is not an argument, because other users of the computer can
/// see those. It comes from OPENOBSERVE_PASSWORD or OPENOBSERVE_PASSWORD_FILE.
#[derive(Args)]
pub struct RunArgs {
    /// Address of OpenObserve
    #[arg(long, env = "OPENOBSERVE_URL")]
    openobserve_url: String,
    /// OpenObserve organisation
    #[arg(long, env = "OPENOBSERVE_ORG", default_value = "default")]
    openobserve_org: String,
    /// User to sign in to OpenObserve with
    #[arg(long, env = "OPENOBSERVE_USER")]
    openobserve_user: String,
    /// Resolvers that may send DNS to the internet, separated by commas
    #[arg(
        long,
        env = "LOG_SENTRY_ALLOWED_RESOLVERS",
        value_delimiter = ',',
        required = true
    )]
    allowed_resolvers: Vec<IpAddr>,
    /// Seconds between scans
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(10..))]
    interval: u64,
    /// Scan once, then stop
    #[arg(long)]
    once: bool,
}

/// Scans on a schedule and prints each case as a line of JSON.
pub async fn run(args: RunArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
    let config = OpenObserveConfig {
        url: args.openobserve_url,
        org: args.openobserve_org,
        credentials: Credentials {
            user: args.openobserve_user,
            password: password()?,
        },
    };
    let client = OpenObserveClient::new(&config, OpenObserveOptions::default())?;
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(IpsAlert),
        Box::new(PiholeBypass::new(args.allowed_resolvers)),
    ];
    let scanner = Scanner::new(client, detectors, ScanOptions::default(), state_dir);

    loop {
        let clean = scan(&scanner).await?;
        if args.once {
            return Ok(if clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}

/// Runs one scan. Returns whether every detector worked.
async fn scan(scanner: &Scanner) -> anyhow::Result<bool> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is set before 1970")?;
    let scan = scanner.scan(i64::try_from(now.as_micros())?).await?;
    for failure in &scan.failures {
        error!(
            detector = failure.detector,
            error = &failure.error as &dyn std::error::Error,
            "detector failed, will search the same period again"
        );
    }
    let mut stdout = std::io::stdout().lock();
    for case in &scan.cases {
        // JSON escapes control characters, so log text cannot affect a terminal.
        writeln!(stdout, "{}", serde_json::to_string(case)?)?;
    }
    stdout.flush()?;
    scanner.commit(&scan)?;
    info!(
        cases = scan.cases.len(),
        failures = scan.failures.len(),
        "scan finished"
    );
    Ok(scan.failures.is_empty())
}

fn password() -> anyhow::Result<SecretString> {
    if let Some(path) = env::var_os(PASSWORD_FILE).map(PathBuf::from) {
        let text = fs::read_to_string(&path)
            .with_context(|| format!("cannot read the password file {}", path.display()))?;
        return Ok(text.trim_end_matches(['\r', '\n']).into());
    }
    match env::var(PASSWORD) {
        Ok(text) if !text.is_empty() => Ok(text.into()),
        _ => bail!("set {PASSWORD} or {PASSWORD_FILE}"),
    }
}
