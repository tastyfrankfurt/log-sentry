use std::{fmt, net::IpAddr};

use log_sentry_detection::{Rule, TestRecord, TestResult};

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
    fn result(&self) -> TestResult {
        match self {
            Self::Passed => TestResult::Passed,
            Self::Failed(_) => TestResult::Failed,
            Self::NotTested(_) => TestResult::NotTested,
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

    /// One record for each rule.
    pub(crate) fn records(&self) -> Vec<TestRecord> {
        self.tests
            .iter()
            .map(|test| {
                let result = (test.outcome.result(), test.outcome.reason());
                record(self, test, result, self.ended_at)
            })
            .collect()
    }

    /// The records from before the traffic is sent. The review of the matches needs
    /// them if the test is stopped early.
    pub(crate) fn running_records(&self, until: i64) -> Vec<TestRecord> {
        self.tests
            .iter()
            .filter(|test| !matches!(test.outcome, Outcome::NotTested(_)))
            .map(|test| record(self, test, (TestResult::Running, ""), until))
            .collect()
    }
}

fn record(
    report: &Report,
    test: &Tested,
    (result, reason): (TestResult, &str),
    ended_at: i64,
) -> TestRecord {
    TestRecord {
        run_id: report.started_at.to_string(),
        started_at: report.started_at,
        ended_at,
        device: report.device,
        rule_id: test.rule.id.clone(),
        rule_title: test.rule.title.clone(),
        rule_level: test.rule.level.as_str(),
        target: test.target.clone().unwrap_or_default(),
        result,
        reason: reason.to_owned(),
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = |result: TestResult| {
            let tests = self.tests.iter();
            tests.filter(|test| test.outcome.result() == result).count()
        };
        writeln!(
            f,
            "{} passed, {} failed, {} not tested",
            count(TestResult::Passed),
            count(TestResult::Failed),
            count(TestResult::NotTested)
        )?;
        writeln!(
            f,
            "Sent {} lookups and connections. The logs show them as {}.",
            self.sent, self.device
        )?;
        if self.false_alarm {
            writeln!(f, "PROBLEM: a harmless lookup raised an alert too.")?;
        }
        for (result, heading) in [
            (TestResult::Failed, "Failed"),
            (TestResult::NotTested, "Not tested"),
            (TestResult::Passed, "Passed"),
        ] {
            if count(result) == 0 {
                continue;
            }
            writeln!(f, "\n{heading}")?;
            for test in &self.tests {
                if test.outcome.result() != result {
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
