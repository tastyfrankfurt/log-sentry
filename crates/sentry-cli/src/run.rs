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
use sentry_core::{Case, DigestStore};
use sentry_detect::{
    Credentials, Detector, IpsAlert, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
    PiholeBypass, ScanOptions, Scanner,
};
use sentry_triage::{AnswerMode, ModelClient, Triage, preload, triage};
use serde_json::{Value, json};
use tracing::{error, info};

const PASSWORD: &str = "OPENOBSERVE_PASSWORD";
const PASSWORD_FILE: &str = "OPENOBSERVE_PASSWORD_FILE";
/// Where the results are stored.
const RESULT_STREAM: &str = "llm_triage";
/// How long to wait for the model server when there are cases.
const MODEL_WAIT: Duration = Duration::from_secs(120);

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
    /// Print the results without storing them or saving progress
    #[arg(long)]
    dry_run: bool,
}

/// Scans on a schedule, asks the model about each case, and stores the results.
pub async fn run(
    args: RunArgs,
    model: &ModelClient,
    mode: AnswerMode,
    state_dir: &Path,
) -> anyhow::Result<ExitCode> {
    let config = OpenObserveConfig {
        url: args.openobserve_url,
        org: args.openobserve_org,
        credentials: Credentials {
            user: args.openobserve_user,
            password: password()?,
        },
    };
    let logs = OpenObserveClient::new(&config, OpenObserveOptions::default())?;
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(IpsAlert),
        Box::new(PiholeBypass::new(args.allowed_resolvers)),
    ];
    let runner = Runner {
        scanner: Scanner::new(logs.clone(), detectors, ScanOptions::default(), state_dir),
        digests: DigestStore::new(state_dir),
        logs,
        model,
        mode,
        dry_run: args.dry_run,
    };

    loop {
        let result = runner.scan().await;
        if args.once {
            return result.map(|clean| {
                if clean {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            });
        }
        if let Err(error) = result {
            error!(error = format!("{error:#}"), "scan failed, will try again");
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}

struct Runner<'a> {
    scanner: Scanner,
    digests: DigestStore,
    logs: OpenObserveClient,
    model: &'a ModelClient,
    mode: AnswerMode,
    dry_run: bool,
}

impl Runner<'_> {
    /// Runs one scan. Returns whether every detector worked.
    ///
    /// Progress is only saved at the end. If something fails before that, the
    /// same cases are found again, so a case can be stored twice but not lost.
    async fn scan(&self) -> anyhow::Result<bool> {
        let scan = self.scanner.scan(now()?).await?;
        for failure in &scan.failures {
            error!(
                detector = failure.detector,
                error = &failure.error as &dyn std::error::Error,
                "detector failed, will search the same period again"
            );
        }
        if !scan.cases.is_empty() {
            info!(cases = scan.cases.len(), "asking the model about new cases");
            let loaded = preload(self.model, &self.digests, MODEL_WAIT, false).await?;
            for case in &scan.cases {
                let result = triage(self.model, self.mode, case.detector, &case.lines).await;
                let row = result_row(case, &result, &loaded.model.name, &loaded.model.digest)?;
                // JSON escapes control characters, so log text cannot affect a terminal.
                writeln!(std::io::stdout().lock(), "{row}")?;
                if !self.dry_run {
                    self.logs.write(RESULT_STREAM, &[row]).await?;
                }
            }
        }
        if !self.dry_run {
            self.scanner.commit(&scan)?;
        }
        info!(
            cases = scan.cases.len(),
            failures = scan.failures.len(),
            "scan finished"
        );
        Ok(scan.failures.is_empty())
    }
}

/// The row that is stored for a case. `status` is `triaged` or `manual_review`,
/// and only a triaged case has a verdict.
fn result_row(
    case: &Case,
    result: &Triage,
    model: &str,
    model_digest: &str,
) -> anyhow::Result<Value> {
    let mut row = json!({
        "_timestamp": now()?,
        "detector": case.detector,
        "case_key": case.key,
        "last_seen": case.last_seen,
        "log_lines": case.lines.join("\n"),
        "model": model,
        "model_digest": model_digest,
    });
    match result {
        Triage::Assessed {
            assessment,
            attempts,
        } => {
            row["status"] = "triaged".into();
            row["attempts"] = (*attempts).into();
            row["verdict"] = json!(assessment.verdict);
            row["severity"] = json!(assessment.severity);
            row["confidence"] = assessment.confidence.into();
            row["evidence"] = assessment.evidence.join("\n").into();
            row["explanation"] = assessment.explanation.clone().into();
            row["next_checks"] = assessment.next_checks.join("\n").into();
        }
        Triage::ManualReview { reason, attempts } => {
            row["status"] = "manual_review".into();
            row["attempts"] = (*attempts).into();
            row["reason"] = reason.to_string().into();
        }
    }
    Ok(row)
}

fn now() -> anyhow::Result<i64> {
    let since_1970 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is set before 1970")?;
    Ok(i64::try_from(since_1970.as_micros())?)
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

#[cfg(test)]
mod tests {
    use sentry_core::{Assessment, Rejection, Severity, Verdict};
    use sentry_triage::Failure;

    use super::*;

    #[test]
    fn only_a_triaged_case_has_a_verdict() {
        let case = Case {
            detector: "ips_alert",
            key: "k".into(),
            last_seen: 5,
            lines: vec!["a".into(), "b".into()],
        };
        let assessed = Triage::Assessed {
            assessment: Assessment {
                verdict: Verdict::InsufficientEvidence,
                severity: Severity::Low,
                confidence: 0.5,
                evidence: vec![],
                explanation: "x".into(),
                next_checks: vec![],
            },
            attempts: 1,
        };
        let row = result_row(&case, &assessed, "m", "d").unwrap();
        assert_eq!(row["status"], "triaged");
        assert_eq!(row["verdict"], "insufficient_evidence");
        assert_eq!(row["log_lines"], "a\nb");

        let failed = Triage::ManualReview {
            reason: Failure::Rejected(Rejection::NoJson),
            attempts: 2,
        };
        let row = result_row(&case, &failed, "m", "d").unwrap();
        assert_eq!(row["status"], "manual_review");
        assert!(row.get("verdict").is_none());
        assert!(row.get("severity").is_none());
    }
}
