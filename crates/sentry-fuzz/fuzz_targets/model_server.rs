//! The model client on answers from a broken or hostile model server.
#![no_main]

use std::sync::LazyLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sentry_core::ModelConfig;
use sentry_fuzz::{Harness, RETRY, Reply, Request, Status, TIMEOUT};
use sentry_triage::{ClientOptions, ModelClient};
use serde_json::{Value, json};

const MODEL: &str = "hf.co/a/b:Q8_0";

/// One request for each input, because requests take most of the time.
#[derive(Debug, Arbitrary)]
enum Input {
    Version(Vec<u8>),
    InstalledDigest(List),
    Loaded(List),
    Load(Vec<u8>),
    Pull(Pull),
}

#[derive(Debug, Arbitrary)]
enum List {
    Models(Vec<Model>),
    Raw(Status, Vec<u8>),
}

#[derive(Debug, Arbitrary)]
struct Model {
    /// The model that is asked for, unless this gives another name.
    name: Option<String>,
    digest: String,
    size: u64,
    size_vram: Option<u64>,
    context_length: Option<u32>,
}

#[derive(Debug, Arbitrary)]
enum Pull {
    Updates(Vec<Update>),
    Raw(Status, Vec<Vec<u8>>),
}

#[derive(Debug, Arbitrary)]
struct Update {
    status: Option<String>,
    error: Option<String>,
    /// Small, so that `completed` is often far larger than it.
    total: Option<u8>,
    completed: Option<u64>,
}

fn ok(body: Vec<u8>) -> Reply {
    Reply {
        status: Status::Ok,
        chunks: vec![body],
    }
}

fn list(list: &List) -> Reply {
    match list {
        List::Models(models) => {
            let models: Vec<Value> = models
                .iter()
                .map(|model| {
                    json!({
                        "name": model.name.as_deref().unwrap_or(MODEL),
                        "digest": model.digest,
                        "size": model.size,
                        "size_vram": model.size_vram.unwrap_or_default(),
                        "context_length": model.context_length,
                    })
                })
                .collect();
            ok(json!({ "models": models }).to_string().into_bytes())
        }
        List::Raw(status, body) => Reply {
            status: *status,
            chunks: vec![body.clone()],
        },
    }
}

fn pull(pull: &Pull) -> Reply {
    match pull {
        Pull::Updates(updates) => Reply {
            status: Status::Ok,
            chunks: updates
                .iter()
                .map(|update| {
                    let line = json!({
                        "status": update.status.as_deref().unwrap_or("pulling"),
                        "error": update.error,
                        "total": update.total,
                        "completed": update.completed,
                    });
                    format!("{line}\n").into_bytes()
                })
                .collect(),
        },
        Pull::Raw(status, chunks) => Reply {
            status: *status,
            chunks: chunks.clone(),
        },
    }
}

static SETUP: LazyLock<(Harness, ModelClient)> = LazyLock::new(|| {
    let harness = Harness::start().expect("the fake server starts");
    let config = ModelConfig {
        server_url: harness.url.clone(),
        model: MODEL.into(),
    };
    let options = ClientOptions {
        connect_timeout: TIMEOUT,
        request_timeout: TIMEOUT,
        load_timeout: TIMEOUT,
        generate_timeout: TIMEOUT,
        pull_timeout: TIMEOUT,
        pull_idle_timeout: TIMEOUT,
        retry: RETRY,
    };
    let client = ModelClient::new(&config, options).expect("the client is valid");
    (harness, client)
});

fuzz_target!(|input: Input| {
    let (harness, client) = &*SETUP;
    let reply = match &input {
        Input::Version(body) | Input::Load(body) => ok(body.clone()),
        Input::InstalledDigest(models) | Input::Loaded(models) => list(models),
        Input::Pull(updates) => pull(updates),
    };
    // The answer may be an error, but nothing may panic or hang.
    harness.run(move |_: &Request| reply.clone(), async {
        match input {
            Input::Version(_) => drop(client.version().await),
            Input::InstalledDigest(_) => drop(client.installed_digest().await),
            Input::Loaded(_) => drop(client.loaded().await),
            Input::Load(_) => drop(client.load().await),
            Input::Pull(_) => drop(client.pull().await),
        }
    });
});
