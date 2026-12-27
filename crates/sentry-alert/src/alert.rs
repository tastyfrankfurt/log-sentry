use std::{fmt, str::FromStr};

use sentry_core::{Assessment, Case, Severity, Verdict};
use serde::{Deserialize, Serialize};

const MAX_KEY_CHARS: usize = 200;
const MAX_TEXT_CHARS: usize = 2000;

/// What an alert says about a case: the model's verdict, or that there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Malicious,
    Suspicious,
    InsufficientEvidence,
    Benign,
    /// The model gave no usable answer, so there is no verdict.
    ManualReview,
}

impl AlertKind {
    pub const ALL: [Self; 5] = [
        Self::Malicious,
        Self::Suspicious,
        Self::InsufficientEvidence,
        Self::Benign,
        Self::ManualReview,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Suspicious => "suspicious",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::Benign => "benign",
            Self::ManualReview => "manual_review",
        }
    }
}

impl From<Verdict> for AlertKind {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Malicious => Self::Malicious,
            Verdict::Suspicious => Self::Suspicious,
            Verdict::InsufficientEvidence => Self::InsufficientEvidence,
            Verdict::Benign => Self::Benign,
        }
    }
}

impl fmt::Display for AlertKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertKind {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text.trim())
            .ok_or_else(|| {
                let names = Self::ALL.map(Self::as_str).join(", ");
                format!("use one of: {names}")
            })
    }
}

/// A short notice about one case. The full result is in the triage stream.
///
/// The text comes from the logs and the model, so it is untrusted. It never
/// holds control characters or characters that change how text is displayed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// The same for every copy of an alert, because a copy can be sent twice.
    pub id: String,
    pub kind: AlertKind,
    pub detector: String,
    pub case_key: String,
    /// When the alert was raised, in Unix microseconds.
    pub created_at: i64,
    /// When the activity was last seen, in Unix microseconds.
    pub last_seen: i64,
    /// Missing if there is no verdict, and so is `confidence`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub explanation: String,
    /// One piece of evidence on each line.
    pub evidence: String,
    /// One suggestion on each line.
    pub next_checks: String,
    /// The published rule behind the case, with its authors and address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

impl Alert {
    pub fn assessed(case: &Case, assessment: &Assessment, now: i64) -> Self {
        Self {
            severity: Some(assessment.severity),
            confidence: Some(assessment.confidence),
            evidence: clean_lines(&assessment.evidence),
            next_checks: clean_lines(&assessment.next_checks),
            ..Self::new(
                case,
                assessment.verdict.into(),
                &assessment.explanation,
                now,
            )
        }
    }

    pub fn manual_review(case: &Case, reason: &str, now: i64) -> Self {
        let text = format!("The model gave no usable answer: {reason}");
        Self::new(case, AlertKind::ManualReview, &text, now)
    }

    /// A made-up alert, for checking the outputs.
    pub fn test(now: i64) -> Self {
        let case = Case {
            detector: "test",
            key: "test".into(),
            device: None,
            last_seen: now,
            lines: Vec::new(),
            ..Case::default()
        };
        let text = "This is a test alert from log-sentry. Nothing is wrong.";
        Self::new(&case, AlertKind::ManualReview, text, now)
    }

    fn new(case: &Case, kind: AlertKind, explanation: &str, now: i64) -> Self {
        let case_key = clean(&case.key, MAX_KEY_CHARS);
        Self {
            id: format!("{}/{case_key}/{}", case.detector, case.last_seen),
            kind,
            detector: case.detector.to_owned(),
            case_key,
            created_at: now,
            last_seen: case.last_seen,
            severity: None,
            confidence: None,
            explanation: clean(explanation, MAX_TEXT_CHARS),
            evidence: String::new(),
            next_checks: String::new(),
            rule: case.rule.as_ref().map(|rule| {
                let text = format!("{} by {}, {}", rule.title, rule.author, rule.url);
                clean(&text, MAX_TEXT_CHARS)
            }),
        }
    }
}

fn clean_lines(lines: &[String]) -> String {
    let lines: Vec<String> = lines
        .iter()
        .map(|line| clean(line, MAX_TEXT_CHARS))
        .collect();
    lines.join("\n")
}

/// Limits the length, and replaces characters that could start a new line,
/// control a terminal, or hide or reorder text.
fn clean(text: &str, max_chars: usize) -> String {
    text.chars()
        .take(max_chars)
        .map(|character| if is_unsafe(character) { ' ' } else { character })
        .collect()
}

fn is_unsafe(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_read_by_name() {
        for kind in AlertKind::ALL {
            assert_eq!(kind.as_str().parse(), Ok(kind));
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
        assert!("bad".parse::<AlertKind>().is_err());
    }

    #[test]
    fn text_cannot_control_the_reader() {
        let case = Case {
            detector: "ips_alert",
            key: "1\n2".into(),
            device: None,
            last_seen: 5,
            lines: vec![],
            ..Case::default()
        };
        let alert = Alert::manual_review(&case, "a\u{1b}[2J\u{202e}b\u{2028}c\r\nd", 9);
        assert_eq!(alert.id, "ips_alert/1 2/5");
        assert!(
            alert.explanation.ends_with(": a [2J b c  d"),
            "{}",
            alert.explanation
        );
        assert_eq!(clean("abc", 2), "ab");
    }

    #[test]
    fn manual_review_has_no_verdict_details() {
        let json = serde_json::to_value(Alert::test(1)).unwrap();
        assert_eq!(json["kind"], "manual_review");
        assert!(json.get("severity").is_none());
        assert!(json.get("confidence").is_none());
    }
}
