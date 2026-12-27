use serde::{Deserialize, Serialize, de::IgnoredAny};
use thiserror::Error;

/// The shortest piece of a log line that counts as evidence.
const MIN_EVIDENCE_CHARS: usize = 8;
const MAX_ITEMS: usize = 10;
const MAX_TEXT_CHARS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Benign,
    Suspicious,
    Malicious,
    InsufficientEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// The model's judgement of one case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub verdict: Verdict,
    pub severity: Severity,
    /// From 0 to 1.
    pub confidence: f64,
    /// Exact pieces of the log lines that support the verdict.
    pub evidence: Vec<String>,
    pub explanation: String,
    pub next_checks: Vec<String>,
}

/// Why a model response was not accepted. The messages are sent back to the
/// model, so they must never contain text from the logs or the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Rejection {
    #[error("the answer was cut off before it was finished")]
    CutOff,
    #[error("the answer did not end with a JSON object")]
    NoJson,
    #[error("the JSON object did not have exactly the required fields and values")]
    WrongShape,
    #[error("confidence was not between 0 and 1")]
    Confidence,
    #[error("a text or list was too long")]
    TooLong,
    #[error("a suspicious or malicious verdict needs evidence")]
    NoEvidence,
    #[error("some evidence was not copied exactly from one log line")]
    EvidenceNotFound,
}

impl Assessment {
    /// Reads the JSON object that ends a response, and checks it against the
    /// log lines that the model was given.
    pub fn from_response(response: &str, lines: &[String]) -> Result<Self, Rejection> {
        let json = final_object(response).ok_or(Rejection::NoJson)?;
        let assessment: Self = serde_json::from_str(json).map_err(|_| Rejection::WrongShape)?;
        assessment.check(lines)?;
        Ok(assessment)
    }

    fn check(&self, lines: &[String]) -> Result<(), Rejection> {
        if !(0.0..=1.0).contains(&self.confidence) {
            return Err(Rejection::Confidence);
        }
        let too_long = |text: &String| text.chars().count() > MAX_TEXT_CHARS;
        if self.evidence.len() > MAX_ITEMS
            || self.next_checks.len() > MAX_ITEMS
            || too_long(&self.explanation)
            || self.next_checks.iter().any(too_long)
        {
            return Err(Rejection::TooLong);
        }
        if self.evidence.is_empty()
            && matches!(self.verdict, Verdict::Suspicious | Verdict::Malicious)
        {
            return Err(Rejection::NoEvidence);
        }
        let is_real = |evidence: &String| {
            evidence.trim().chars().count() >= MIN_EVIDENCE_CHARS
                && lines.iter().any(|line| line.contains(evidence.as_str()))
        };
        if !self.evidence.iter().all(is_real) {
            return Err(Rejection::EvidenceNotFound);
        }
        Ok(())
    }
}

/// Finds the JSON object at the very end of a response, after any reasoning.
fn final_object(response: &str) -> Option<&str> {
    let answer = response
        .rsplit_once("</think>")
        .map_or(response, |(_, answer)| answer);
    let end = answer.rfind('}')? + 1;
    // Only a closing code fence may follow the object.
    if !answer[end..].trim().trim_matches('`').is_empty() {
        return None;
    }
    answer
        .match_indices('{')
        .map(|(start, _)| &answer[start..end])
        .find(|json| serde_json::from_str::<IgnoredAny>(json).is_ok())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn lines() -> Vec<String> {
        vec![
            "SRC=192.168.1.40 DST=9.9.9.9".into(),
            "second line here".into(),
        ]
    }

    fn answer(changes: Value) -> String {
        let mut answer = json!({
            "verdict": "suspicious", "severity": "low", "confidence": 0.5,
            "evidence": ["DST=9.9.9.9"], "explanation": "x", "next_checks": ["y"],
        });
        for (key, value) in changes.as_object().unwrap() {
            answer[key] = value.clone();
        }
        answer.to_string()
    }

    fn read(response: &str) -> Result<Assessment, Rejection> {
        Assessment::from_response(response, &lines())
    }

    #[test]
    fn reads_the_answer_after_any_reasoning() {
        let plain = answer(json!({}));
        for response in [
            plain.clone(),
            format!("I think {{maybe}} it is {{\"verdict\": 1}}.\n</think>\n{plain}\n"),
            format!("Reasoning without an end tag.\n```json\n{plain}\n```"),
        ] {
            assert_eq!(read(&response).unwrap().verdict, Verdict::Suspicious);
        }
    }

    #[test]
    fn never_guesses_a_verdict() {
        let plain = answer(json!({}));
        for response in ["", "benign", "{", &format!("{plain} But maybe not.")] {
            assert_eq!(read(response), Err(Rejection::NoJson), "{response}");
        }
        assert_eq!(
            read(&format!("{plain}</think>Not sure.")),
            Err(Rejection::NoJson)
        );
    }

    #[test]
    fn requires_exactly_the_expected_fields() {
        for change in [
            json!({ "extra": 1 }),
            json!({ "verdict": "Benign" }),
            json!({ "verdict": "unknown" }),
            json!({ "severity": "none" }),
            json!({ "confidence": "high" }),
            json!({ "evidence": null }),
        ] {
            assert_eq!(read(&answer(change)), Err(Rejection::WrongShape));
        }
        let missing = answer(json!({})).replace("\"severity\":\"low\",", "");
        assert_eq!(read(&missing), Err(Rejection::WrongShape));
        let twice = answer(json!({})).replacen('{', "{\"verdict\":\"benign\",", 1);
        assert_eq!(read(&twice), Err(Rejection::WrongShape));
    }

    #[test]
    fn evidence_must_be_copied_exactly() {
        for evidence in [
            json!(["DST=9.9.9.8 "]),
            json!(["dst=9.9.9.9"]),
            json!(["DST=9.9.9.9", "made up line"]),
            json!(["DST=9.9.9.9 second line here"]),
            json!(["DST"]),
            json!([""]),
        ] {
            assert_eq!(
                read(&answer(json!({ "evidence": evidence }))),
                Err(Rejection::EvidenceNotFound)
            );
        }
    }

    #[test]
    fn only_an_unalarming_verdict_can_have_no_evidence() {
        let none = |verdict: &str| read(&answer(json!({ "verdict": verdict, "evidence": [] })));
        assert!(none("benign").is_ok());
        assert!(none("insufficient_evidence").is_ok());
        assert_eq!(none("suspicious"), Err(Rejection::NoEvidence));
        assert_eq!(none("malicious"), Err(Rejection::NoEvidence));
    }

    #[test]
    fn checks_ranges_and_lengths() {
        assert_eq!(
            read(&answer(json!({ "confidence": 85 }))),
            Err(Rejection::Confidence)
        );
        assert_eq!(
            read(&answer(json!({ "explanation": "x".repeat(5000) }))),
            Err(Rejection::TooLong)
        );
    }
}
