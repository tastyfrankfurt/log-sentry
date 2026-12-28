use std::{fmt, net::IpAddr};

use log_sentry_detection::Rule;
use serde_json::{Value, json};

/// How the test of one rule ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The match was stored.
    Passed,
    /// The rule did not react, for this reason.
    Failed(String),
    NotTested(String),
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed(_) => "failed",
            Self::NotTested(_) => "not_tested",
        }
    }

    fn reason(&self) -> &str {
        match self {
            Self::Passed => "",
            Self::Failed(reason) | Self::NotTested(reason) => reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Tested {
    pub rule: Rule,
    /// The name that was looked up, if the match has to be about it.
    pub target: Option<String>,
    pub outcome: Outcome,
}

#[derive(Debug, Clone)]
pub struct Report {
    /// The address that the logs show for the traffic.
    pub device: IpAddr,
    /// In Unix microseconds.
    pub started_at: i64,
    pub ended_at: i64,
    /// How many lookups and connections were made.
    pub sent: u64,
    /// Whether a harmless lookup raised an alert too.
    pub false_alarm: bool,
    pub tests: Vec<Tested>,
}

impl Report {
    /// Whether every rule that was tested reacted, and only to its own traffic.
    pub fn is_success(&self) -> bool {
        let failed = |test: &Tested| matches!(test.outcome, Outcome::Failed(_));
        !self.false_alarm && !self.tests.iter().any(failed)
    }

    /// One row for each rule.
    pub(crate) fn rows(&self) -> Vec<Value> {
        self.tests
            .iter()
            .map(|test| {
                let result = (test.outcome.label(), test.outcome.reason());
                row(self, test, result, self.ended_at)
            })
            .collect()
    }

    /// The rows from before the traffic is sent. The review of the matches needs
    /// them if the test is stopped early.
    pub(crate) fn running_rows(&self, until: i64) -> Vec<Value> {
        self.tests
            .iter()
            .filter(|test| !matches!(test.outcome, Outcome::NotTested(_)))
            .map(|test| row(self, test, ("running", ""), until))
            .collect()
    }
}

fn row(report: &Report, test: &Tested, (result, reason): (&str, &str), ended_at: i64) -> Value {
    json!({
        "run_id": report.started_at.to_string(),
        "started_at": report.started_at,
        "ended_at": ended_at,
        "device": report.device,
        "rule_id": test.rule.id,
        "rule_title": test.rule.title,
        "rule_level": test.rule.level.as_str(),
        "target": test.target.as_deref().unwrap_or_default(),
        "result": result,
        "reason": reason,
    })
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = |label: &str| {
            let tests = self.tests.iter();
            tests.filter(|test| test.outcome.label() == label).count()
        };
        writeln!(
            f,
            "{} passed, {} failed, {} not tested",
            count("passed"),
            count("failed"),
            count("not_tested")
        )?;
        writeln!(
            f,
            "Sent {} lookups and connections. The logs show them as {}.",
            self.sent, self.device
        )?;
        if self.false_alarm {
            writeln!(f, "PROBLEM: a harmless lookup raised an alert too.")?;
        }
        for (label, heading) in [
            ("failed", "Failed"),
            ("not_tested", "Not tested"),
            ("passed", "Passed"),
        ] {
            if count(label) == 0 {
                continue;
            }
            writeln!(f, "\n{heading}")?;
            for test in &self.tests {
                if test.outcome.label() != label {
                    continue;
                }
                write!(f, "  {}  {}", test.rule.id, test.rule.title)?;
                match test.outcome.reason() {
                    "" => writeln!(f)?,
                    reason => writeln!(f, "\n      {reason}")?,
                }
            }
        }
        Ok(())
    }
}
