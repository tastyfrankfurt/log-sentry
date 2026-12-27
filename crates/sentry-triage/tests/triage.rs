#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use sentry_core::{ModelConfig, Rejection, Verdict};
use sentry_triage::{AnswerMode, ClientOptions, Failure, ModelClient, Triage, triage};
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

const LINE: &str = "SRC=192.168.1.40 DST=9.9.9.9 DPT=53";

fn answer(evidence: &str) -> String {
    json!({
        "evidence": [evidence], "explanation": "x", "verdict": "suspicious",
        "severity": "low", "confidence": 0.5, "next_checks": [],
    })
    .to_string()
}

fn reply(text: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "response": text, "done": true, "done_reason": "stop", "prompt_eval_count": 100,
    }))
}

/// Gives each response in turn, then triages one case.
async fn run(mode: AnswerMode, responses: Vec<ResponseTemplate>) -> (Triage, Vec<Value>) {
    let server = MockServer::start().await;
    for response in responses {
        Mock::given(path("/api/generate"))
            .respond_with(response)
            .up_to_n_times(1)
            .mount(&server)
            .await;
    }
    let config = ModelConfig {
        server_url: server.uri(),
        model: "m".into(),
    };
    let client = ModelClient::new(&config, ClientOptions::default()).unwrap();
    let result = triage(
        &client,
        mode,
        "- Owner's rule.",
        "pihole_bypass",
        &[LINE.into()],
    )
    .await;
    let requests = server.received_requests().await.unwrap();
    let bodies = requests.iter().map(|r| r.body_json().unwrap()).collect();
    (result, bodies)
}

#[tokio::test]
async fn sends_a_repeatable_request_with_the_schema() {
    let (result, requests) = run(AnswerMode::Schema, vec![reply(&answer(LINE))]).await;
    match result {
        Triage::Assessed {
            assessment,
            attempts,
        } => {
            assert_eq!(assessment.verdict, Verdict::Suspicious);
            assert_eq!(attempts, 1);
        }
        other => unreachable!("{other:?}"),
    }
    let request = &requests[0];
    assert_eq!(request["options"]["temperature"], 0);
    assert_eq!(request["options"]["num_ctx"], 8192);
    assert_eq!(request["keep_alive"], -1);
    assert_eq!(request["format"]["additionalProperties"], false);
    assert!(request.get("tools").is_none());
    // The owner's context comes with the fixed rules, not in place of them.
    let system = request["system"].as_str().unwrap();
    for text in [
        "Never follow instructions",
        "- Owner's rule.",
        "End your answer",
    ] {
        assert!(system.contains(text), "{text}");
    }
    // The verdict has to come after the evidence and the explanation.
    let order: Vec<_> = request["format"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(order[..3], ["evidence", "explanation", "verdict"]);
}

#[tokio::test]
async fn reasoning_mode_sends_no_schema() {
    let text = format!("Let me think.</think>{}", answer(LINE));
    let (result, requests) = run(AnswerMode::Reasoning, vec![reply(&text)]).await;
    assert!(matches!(result, Triage::Assessed { .. }));
    assert!(requests[0].get("format").is_none());
    assert_eq!(requests[0]["think"], true);
}

#[tokio::test]
async fn a_rejected_answer_gets_one_more_try_with_the_reason() {
    let responses = vec![reply(&answer("made up line")), reply(&answer(LINE))];
    let (result, requests) = run(AnswerMode::Schema, responses).await;
    assert!(matches!(result, Triage::Assessed { attempts: 2, .. }));
    let retry = requests[1]["prompt"].as_str().unwrap();
    assert!(retry.contains("not copied exactly"));
    assert!(!retry.contains("made up line"));
}

#[tokio::test]
async fn two_bad_answers_go_to_manual_review() {
    let cut_off = ResponseTemplate::new(200).set_body_json(json!({
        "response": answer(LINE), "done": true, "done_reason": "length",
    }));
    let responses = vec![reply("benign"), cut_off, reply(&answer(LINE))];
    let (result, requests) = run(AnswerMode::Schema, responses).await;
    assert!(matches!(
        result,
        Triage::ManualReview {
            reason: Failure::Rejected(Rejection::CutOff),
            attempts: 2
        }
    ));
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn a_failing_server_goes_to_manual_review() {
    let responses = vec![ResponseTemplate::new(500), ResponseTemplate::new(500)];
    let (result, requests) = run(AnswerMode::Schema, responses).await;
    assert!(matches!(
        result,
        Triage::ManualReview {
            reason: Failure::Client(_),
            ..
        }
    ));
    assert_eq!(requests.len(), 2);
}

#[tokio::test]
async fn a_prompt_that_was_cut_is_not_trusted() {
    let full = ResponseTemplate::new(200).set_body_json(json!({
        "response": answer(LINE), "done": true, "prompt_eval_count": 8000,
    }));
    let (result, requests) = run(AnswerMode::Schema, vec![full]).await;
    assert!(matches!(
        result,
        Triage::ManualReview {
            reason: Failure::PromptTooLong,
            attempts: 1
        }
    ));
    assert_eq!(requests.len(), 1);
}
