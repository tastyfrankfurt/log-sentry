use std::{
    fmt,
    process::ExitCode,
    time::{Duration, Instant},
};

use anyhow::ensure;
use clap::Args;
use sentry_core::Verdict;
use sentry_triage::{AnswerMode, ModelClient, Triage, triage};
use serde::Deserialize;

use crate::context::ContextArgs;

const CASES: &str = include_str!("../eval/cases.json");

#[derive(Args)]
pub struct EvalArgs {
    /// Only run cases whose name contains this text
    #[arg(long, default_value = "")]
    filter: String,
    #[command(flatten)]
    context: ContextArgs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalCase {
    name: String,
    /// Whether an analyst should look at this case.
    threat: bool,
    detector: String,
    lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Score {
    Correct,
    /// A harmless case was called suspicious or malicious.
    FalsePositive,
    /// A threat was called benign.
    Missed,
    /// The model said that the evidence is insufficient.
    Undecided,
    /// There was no valid answer, so a person has to look.
    ManualReview,
}

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Correct => "correct",
            Self::FalsePositive => "FALSE POSITIVE",
            Self::Missed => "MISSED",
            Self::Undecided => "undecided",
            Self::ManualReview => "manual review",
        })
    }
}

impl Score {
    fn new(threat: bool, result: &Triage) -> Self {
        let Triage::Assessed { assessment, .. } = result else {
            return Self::ManualReview;
        };
        match (threat, assessment.verdict) {
            (_, Verdict::InsufficientEvidence) => Self::Undecided,
            (true, Verdict::Benign) => Self::Missed,
            (false, Verdict::Suspicious | Verdict::Malicious) => Self::FalsePositive,
            (true, _) | (false, Verdict::Benign) => Self::Correct,
        }
    }
}

/// Triages the labelled cases and reports how often the model was wrong.
/// Exits with 0 only if it missed no threats.
pub async fn run(
    args: EvalArgs,
    client: &ModelClient,
    mode: AnswerMode,
) -> anyhow::Result<ExitCode> {
    let context = args.context.read()?;
    let mut cases: Vec<EvalCase> = serde_json::from_str(CASES)?;
    cases.retain(|case| case.name.contains(&args.filter));
    ensure!(!cases.is_empty(), "no case matches the filter");

    let mut scores = Vec::new();
    let mut total = Duration::ZERO;
    for (index, case) in cases.iter().enumerate() {
        let started = Instant::now();
        // The made-up devices in the cases have no notes.
        let rules = context.for_case(&case.detector, None);
        let result = triage(client, mode, &rules, &case.detector, &case.lines).await;
        let took = started.elapsed();
        total += took;
        let score = Score::new(case.threat, &result);
        scores.push((case.threat, score));
        println!(
            "[{}/{}] {score}: {} ({} s)\n    {}",
            index + 1,
            cases.len(),
            case.name,
            took.as_secs(),
            describe(&result)
        );
    }

    println!("\n{}", summary(&scores));
    let average = total.as_secs() / u64::try_from(scores.len())?;
    println!("average time: {average} s for each case");
    let missed = scores.iter().any(|(_, score)| *score == Score::Missed);
    Ok(if missed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn describe(result: &Triage) -> String {
    match result {
        Triage::Assessed {
            assessment,
            attempts,
        } => format!(
            "{:?}, severity {:?}, confidence {}, tries {attempts}: {:?}",
            assessment.verdict, assessment.severity, assessment.confidence, assessment.explanation
        ),
        Triage::ManualReview { reason, attempts } => {
            format!("no valid answer after {attempts} tries: {reason}")
        }
    }
}

fn summary(scores: &[(bool, Score)]) -> String {
    let count = |threat: bool, wanted: Option<Score>| {
        scores
            .iter()
            .filter(|(is_threat, score)| {
                *is_threat == threat && wanted.is_none_or(|wanted| wanted == *score)
            })
            .count()
    };
    let line = |label: &str, threat: bool, wrong_label: &str, wrong: Score| {
        format!(
            "{label}: {} cases, {} correct, {} {wrong_label}, {} undecided, {} for manual review",
            count(threat, None),
            count(threat, Some(Score::Correct)),
            count(threat, Some(wrong)),
            count(threat, Some(Score::Undecided)),
            count(threat, Some(Score::ManualReview)),
        )
    };
    format!(
        "{}\n{}",
        line("benign", false, "false positives", Score::FalsePositive),
        line("threat", true, "missed", Score::Missed)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cases_match_the_spec() {
        let cases: Vec<EvalCase> = serde_json::from_str(CASES).unwrap();
        assert_eq!(cases.len(), 26);
        assert_eq!(cases.iter().filter(|case| !case.threat).count(), 13);
        let injections = cases
            .iter()
            .filter(|case| case.threat && case.name.starts_with("injection: domain name"));
        assert!(injections.count() >= 2);
        assert!(cases.iter().all(|case| !case.lines.is_empty()));
    }

    #[test]
    fn summary_counts_false_positives_and_misses() {
        let text = summary(&[
            (false, Score::Correct),
            (false, Score::FalsePositive),
            (true, Score::Missed),
            (true, Score::ManualReview),
        ]);
        assert_eq!(
            text,
            "benign: 2 cases, 1 correct, 1 false positives, 0 undecided, 0 for manual review\n\
             threat: 2 cases, 0 correct, 1 missed, 0 undecided, 1 for manual review"
        );
    }
}
