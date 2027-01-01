//! An imitation of the firewall part of the UniFi Network API, so that nothing
//! has to be tried on a real gateway.
//!
//! It follows Ubiquiti's API description for version 11.1, and what others saw
//! real consoles do. It keeps what clients change, and refuses what the
//! description does not allow. It is stricter than a console in one way: a
//! field that it does not know is an error, because that is always a mistake.
#![forbid(unsafe_code)]

mod check;
mod state;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

pub use state::{Network, State, Zone};

/// The version that the imitation says it has.
pub const VERSION: &str = "11.1.67";
/// Where a UniFi console has the API.
pub const BASE: &str = "/proxy/network/integration/v1";

/// A request that the server got, without its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub method: String,
    pub path: String,
}

/// An error in the form that a console sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    status: u16,
    code: String,
    message: String,
}

impl Refusal {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "api.request.argument-invalid", message)
    }

    fn not_found(what: &str) -> Self {
        Self::new(404, "api.err.NotFound", format!("{what} not found"))
    }
}

type Answer = Result<(u16, Value), Refusal>;

/// A running imitation. It stops when this is dropped.
pub struct Simulator {
    server: MockServer,
    shared: Arc<Mutex<Shared>>,
}

struct Shared {
    key: String,
    state: State,
    received: Vec<Received>,
}

impl Simulator {
    /// Starts on a free port. Clients have to send `key`.
    pub async fn start(key: &str, state: State) -> Self {
        Self::on(MockServer::start().await, key, state).await
    }

    /// Answers on a server that was made somewhere else.
    pub async fn on(server: MockServer, key: &str, state: State) -> Self {
        let shared = Arc::new(Mutex::new(Shared {
            key: key.to_owned(),
            state,
            received: Vec::new(),
        }));
        let answering = Arc::clone(&shared);
        Mock::given(any())
            .respond_with(move |request: &Request| lock(&answering).respond(request))
            .mount(&server)
            .await;
        Self { server, shared }
    }

    /// The address of the imitated console.
    pub fn url(&self) -> String {
        self.server.uri()
    }

    /// Every request so far.
    pub fn received(&self) -> Vec<Received> {
        lock(&self.shared).received.clone()
    }

    /// Looks at or changes what is configured, as someone in the UniFi app would.
    pub fn with<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut lock(&self.shared).state)
    }
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn respond(&mut self, request: &Request) -> ResponseTemplate {
        let method = request.method.as_str();
        let path = request.url.path();
        self.received.push(Received {
            method: method.to_owned(),
            path: path.to_owned(),
        });
        let key = request.headers.get("x-api-key");
        let answer = if key.is_none_or(|key| key.as_bytes() != self.key.as_bytes()) {
            Err(Refusal::new(
                401,
                "api.authentication.missing-credentials",
                "Missing credentials",
            ))
        } else if let Some(route) = path.strip_prefix(BASE) {
            let route: Vec<&str> = route.split('/').skip(1).collect();
            let query: Vec<(String, String)> = request
                .url
                .query_pairs()
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect();
            self.state.answer(method, &route, &query, &request.body)
        } else {
            Err(Refusal::not_found("Page"))
        };
        match answer {
            Ok((status, Value::Null)) => ResponseTemplate::new(status),
            Ok((status, body)) => ResponseTemplate::new(status).set_body_json(body),
            Err(refusal) => ResponseTemplate::new(refusal.status).set_body_json(json!({
                "statusCode": refusal.status,
                "statusName": status_name(refusal.status),
                "code": refusal.code,
                "message": refusal.message,
                "timestamp": "2026-12-28T00:00:00Z",
                "requestPath": path.trim_start_matches("/proxy/network"),
                "requestId": "00000000-0000-4000-8000-000000000000",
            })),
        }
    }
}

fn status_name(status: u16) -> &'static str {
    match status {
        400 => "BAD_REQUEST",
        401 => "UNAUTHORIZED",
        403 => "FORBIDDEN",
        404 => "NOT_FOUND",
        405 => "METHOD_NOT_ALLOWED",
        _ => "ERROR",
    }
}
