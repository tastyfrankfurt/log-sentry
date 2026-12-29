use std::{
    io::Write,
    net::IpAddr,
    path::Path,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Context;
use clap::Args;
use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_alert::Alert;
use sentry_core::{Case, DigestStore, Verdict};
use sentry_detect::{
    Detector, IpsAlert, ManyFailedLookups, PiholeBypass, Scan, ScanOptions, Scanner, SigmaMatch,
};
use sentry_triage::{AnswerMode, ModelClient, Triage, preload, triage};
use serde_json::{Value, json};
use tracing::{error, info};

use crate::{
    alerts::{AlertArgs, Alerts},
    context::ContextArgs,
    secret,
};

const PASSWORD: &str = "OPENOBSERVE_PASSWORD";
const PASSWORD_FILE: &str = "OPENOBSERVE_PASSWORD_FILE";
/// Where the results are stored.
const RESULT_STREAM: &str = "llm_triage";
/// How long to wait for the model server when there are cases.
const MODEL_WAIT: Duration = Duration::from_secs(120);

/// The password is not an argument, because other users of the computer can
/// see those. It comes from OPENOBSERVE_PASSWORD or OPENOBSERVE_PASSWORD_FILE.
#[derive(Args)]
pub struct LogArgs {
    /// Address of OpenObserve
    #[arg(long, env = "OPENOBSERVE_URL")]
    openobserve_url: String,
    /// OpenObserve organisation
    #[arg(long, env = "OPENOBSERVE_ORG", default_value = "default")]
    openobserve_org: String,
    /// User to sign in to OpenObserve with
    #[arg(long, env = "OPENOBSERVE_USER")]
    openobserve_user: String,
}

impl LogArgs {
    pub fn client(self) -> anyhow::Result<OpenObserveClient> {
        let password = secret::read(PASSWORD, PASSWORD_FILE)?
            .with_context(|| format!("set {PASSWORD} or {PASSWORD_FILE}"))?;
        let config = OpenObserveConfig {
            url: self.openobserve_url,
            org: self.openobserve_org,
            credentials: Credentials {
                user: self.openobserve_user,
                password,
            },
        };
        Ok(OpenObserveClient::new(
            &config,
            OpenObserveOptions::default(),
        )?)
    }
}

#[derive(Args)]
pub struct RunArgs {
    #[command(flatten)]
    logs: LogArgs,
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
    #[command(flatten)]
    context: ContextArgs,
    #[command(flatten)]
    alerts: AlertArgs,
}

#[derive(Args)]
pub struct TestAlertArgs {
    #[command(flatten)]
    logs: LogArgs,
    #[command(flatten)]
    alerts: AlertArgs,
}

/// Scans on a schedule, asks the model about each case, and stores the results.
pub async fn run(
    args: RunArgs,
    model: &ModelClient,
    mode: AnswerMode,
    state_dir: &Path,
) -> anyhow::Result<ExitCode> {
    // Finds a problem with the folder now and not at the first case.
    args.context.read()?;
    let logs = args.logs.client()?;
    let alerts = Alerts::new(args.alerts, &logs, state_dir)?;
    if !args.dry_run {
        alerts.dispatcher.prepare().await;
    }
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(IpsAlert::new(logs.clone())),
        Box::new(PiholeBypass::new(logs.clone(), args.allowed_resolvers)),
        Box::new(ManyFailedLookups::new(logs.clone())),
        Box::new(SigmaMatch::new(logs.clone())),
    ];
    let runner = Runner {
        scanner: Scanner::new(detectors, ScanOptions::default(), state_dir),
        digests: DigestStore::new(state_dir),
        logs,
        alerts,
        model,
        mode,
        context: args.context,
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

/// Sends a made-up alert to every output that is on, and prints the results.
pub async fn test_alerts(args: TestAlertArgs, state_dir: &Path) -> anyhow::Result<ExitCode> {
    let logs = args.logs.client()?;
    let alerts = Alerts::new(args.alerts, &logs, state_dir)?;
    if alerts.dispatcher.is_empty() {
        println!("No alert output is on.");
        return Ok(ExitCode::FAILURE);
    }
    let mut code = ExitCode::SUCCESS;
    for (output, result) in alerts.dispatcher.send_now(&Alert::test(now()?)).await {
        match result {
            Ok(()) => println!("{output}: sent"),
            Err(error) => {
                println!("{output}: failed: {:#}", anyhow::Error::from(error));
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}

struct Runner<'a> {
    scanner: Scanner,
    digests: DigestStore,
    logs: OpenObserveClient,
    alerts: Alerts,
    model: &'a ModelClient,
    mode: AnswerMode,
    context: ContextArgs,
    dry_run: bool,
}

impl Runner<'_> {
    /// Runs one scan. Returns whether every detector and alert output
    /// worked.
    ///
    /// Progress is only saved at the end. If something fails before that, the
    /// same cases are found again, so a case can be stored twice but not lost.
    async fn scan(&self) -> anyhow::Result<bool> {
        let mut scan = self.scanner.scan(now()?).await?;
        for failure in &scan.failures {
            error!(
                detector = failure.detector,
                error = &failure.error as &dyn std::error::Error,
                "detector failed, will search the same period again"
            );
        }
        let mut alerts = Vec::new();
        if !scan.cases.is_empty() {
            info!(cases = scan.cases.len(), "asking the model about new cases");
            // Read for each scan, so an edit works without a restart.
            let context = self.context.read()?;
            let loaded = preload(self.model, &self.digests, MODEL_WAIT, false).await?;
            for case in &mut scan.cases {
                let rules = context.for_case(case.detector, case.device);
                let mut result =
                    triage(self.model, self.mode, &rules, case.detector, &case.lines).await;
                if self.needs_more(&result, case).await {
                    result =
                        triage(self.model, self.mode, &rules, case.detector, &case.lines).await;
                }
                let case = &*case;
                let row = result_row(case, &result, &loaded.model.name, &loaded.model.digest)?;
                // JSON escapes control characters, so log text cannot affect a terminal.
                writeln!(std::io::stdout().lock(), "{row}")?;
                if !self.dry_run {
                    self.logs.write(RESULT_STREAM, &[row]).await?;
                    alerts.extend(self.alerts.for_case(case, &result, now()?));
                }
            }
        }
        let delivered = if self.dry_run {
            true
        } else {
            self.finish(&scan, &alerts).await?
        };
        info!(
            cases = scan.cases.len(),
            failures = scan.failures.len(),
            "scan finished"
        );
        Ok(scan.failures.is_empty() && delivered)
    }

    /// Gives a case more log lines if the model could not decide. The model
    /// has no say in what is searched. Without more lines, its answer stands.
    async fn needs_more(&self, result: &Triage, case: &mut Case) -> bool {
        let undecided = matches!(result, Triage::Assessed { assessment, .. }
            if assessment.verdict == Verdict::InsufficientEvidence);
        if !undecided {
            return false;
        }
        self.scanner.widen(case).await.unwrap_or_else(|error| {
            error!(
                detector = case.detector,
                error = &error as &dyn std::error::Error,
                "could not get more log lines"
            );
            false
        })
    }

    /// Saves the progress and sends the alerts. Returns whether they were sent.
    ///
    /// The alerts are saved first, so a stop in between cannot lose them. Once
    /// the results are stored, a problem with alerts must not repeat the scan.
    async fn finish(&self, scan: &Scan, alerts: &[Alert]) -> anyhow::Result<bool> {
        let queued = self.alerts.dispatcher.queue(alerts);
        self.scanner.commit(scan)?;
        let sent = match queued {
            Ok(()) => self.alerts.dispatcher.deliver().await,
            Err(error) => Err(error),
        };
        Ok(sent.unwrap_or_else(|error| {
            error!(
                error = &error as &dyn std::error::Error,
                "could not save or read the waiting alerts"
            );
            false
        }))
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
        "rule_id": case.rule.as_ref().map(|rule| &rule.id),
        "rule": case.rule.as_ref().map(|rule| {
            format!("{} by {}, {}", rule.title, rule.author, rule.url)
        }),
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

pub fn now() -> anyhow::Result<i64> {
    let since_1970 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is set before 1970")?;
    Ok(i64::try_from(since_1970.as_micros())?)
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
            device: None,
            last_seen: 5,
            lines: vec!["a".into(), "b".into()],
            ..Case::default()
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
