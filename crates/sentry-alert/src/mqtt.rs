use std::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use reqwest::Url;
use rumqttc::{AsyncClient, Event, Incoming, MqttOptions as ConnectOptions, Outgoing, QoS};
use secrecy::{ExposeSecret, SecretString};
use sentry_core::http::RetryPolicy;
use serde_json::{Value, json};

use crate::{Alert, AlertError, AlertKind, Output, OutputFuture};

const CLIENT_ID: &str = "log-sentry";
const ALERT_TOPIC: &str = "log-sentry/alert";
/// Where Home Assistant looks for new entities.
const DISCOVERY_TOPIC: &str = "homeassistant/event/log_sentry/alert/config";
const DEFAULT_PORT: u16 = 1883;
/// Home Assistant does not record attributes larger than 16 KB together.
const MAX_EXPLANATION_CHARS: usize = 1000;
const MAX_PACKET_BYTES: usize = 64 * 1024;

/// Which broker to use. The password never appears in debug output or logs.
#[derive(Debug, Clone)]
pub struct MqttConfig {
    /// Such as `mqtt://broker.example:1883`.
    pub url: String,
    pub login: Option<(String, SecretString)>,
}

/// Time limits and retry behaviour.
#[derive(Debug, Clone)]
pub struct MqttOptions {
    /// For connecting, sending everything and getting it confirmed.
    pub timeout: Duration,
    /// How long Home Assistant gets to subscribe after it first learns about
    /// the alert entity. It would miss an alert that is sent before that.
    pub settle: Duration,
    pub retry: RetryPolicy,
}

impl Default for MqttOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            settle: Duration::from_secs(3),
            retry: RetryPolicy {
                attempts: 3,
                ..RetryPolicy::default()
            },
        }
    }
}

/// Publishes each alert to an MQTT broker, and describes the topic so that
/// Home Assistant adds an event entity for it.
pub struct MqttOutput {
    host: String,
    port: u16,
    login: Option<(String, SecretString)>,
    options: MqttOptions,
    announced: AtomicBool,
}

impl fmt::Debug for MqttOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqttOutput")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

struct Message {
    topic: &'static str,
    /// Whether the broker keeps the message for later subscribers.
    retain: bool,
    payload: Vec<u8>,
}

impl MqttOutput {
    pub fn new(config: MqttConfig, options: MqttOptions) -> Result<Self, AlertError> {
        let invalid = |text: &str| AlertError::Config(format!("invalid MQTT URL: {text}"));
        let url = Url::parse(&config.url).map_err(|error| invalid(&error.to_string()))?;
        if url.scheme() != "mqtt" {
            return Err(invalid("use mqtt://, because TLS is not supported"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("do not put credentials in the URL"));
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() {
            return Err(invalid("use only a host and a port"));
        }
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| invalid("the host is missing"))?;
        Ok(Self {
            host: host.trim_matches(['[', ']']).to_owned(),
            port: url.port().unwrap_or(DEFAULT_PORT),
            login: config.login,
            options,
            announced: AtomicBool::new(false),
        })
    }

    /// Tells Home Assistant about the alert entity, once.
    async fn announce(&self) -> Result<(), AlertError> {
        if self.announced.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.publish(&[discovery()?]).await?;
        tokio::time::sleep(self.options.settle).await;
        self.announced.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn publish(&self, messages: &[Message]) -> Result<(), AlertError> {
        self.options
            .retry
            .run("publish to MQTT", AlertError::is_retryable, || async {
                tokio::time::timeout(self.options.timeout, self.session(messages))
                    .await
                    .map_err(|_| AlertError::MqttTimeout)?
            })
            .await
    }

    /// Connects, publishes everything, and waits until the broker has it.
    async fn session(&self, messages: &[Message]) -> Result<(), AlertError> {
        let mut connect = ConnectOptions::new(CLIENT_ID, &self.host, self.port);
        connect.set_max_packet_size(MAX_PACKET_BYTES, MAX_PACKET_BYTES);
        if let Some((user, password)) = &self.login {
            connect.set_credentials(user, password.expose_secret());
        }
        // Room for every message and the disconnect, as nothing is taken out
        // of the queue until the loop below runs.
        let (client, mut events) = AsyncClient::new(connect, messages.len().saturating_add(1));
        for message in messages {
            client.try_publish(
                message.topic,
                QoS::AtLeastOnce,
                message.retain,
                message.payload.clone(),
            )?;
        }
        let mut unconfirmed = messages.len();
        while unconfirmed > 0 {
            if let Event::Incoming(Incoming::PubAck(_)) = events.poll().await? {
                unconfirmed -= 1;
            }
        }
        client.try_disconnect()?;
        // Everything has arrived, so an error while leaving does not matter.
        while let Ok(event) = events.poll().await {
            if matches!(event, Event::Outgoing(Outgoing::Disconnect)) {
                break;
            }
        }
        Ok(())
    }
}

impl Output for MqttOutput {
    fn name(&self) -> &'static str {
        "mqtt"
    }

    fn prepare(&self) -> OutputFuture<'_> {
        Box::pin(self.announce())
    }

    fn send<'a>(&'a self, alerts: &'a [Alert]) -> OutputFuture<'a> {
        Box::pin(async move {
            self.announce().await?;
            // The description is repeated in case the broker has lost it.
            let mut messages = vec![discovery()?];
            for alert in alerts {
                messages.push(Message {
                    topic: ALERT_TOPIC,
                    retain: false,
                    payload: serde_json::to_vec(&payload(alert))?,
                });
            }
            self.publish(&messages).await
        })
    }
}

/// Describes the alert entity. Everything in it is fixed text.
/// See <https://www.home-assistant.io/integrations/event.mqtt>.
fn discovery() -> Result<Message, AlertError> {
    let config = json!({
        "name": "Alert",
        "unique_id": "log_sentry_alert",
        "default_entity_id": "event.log_sentry_alert",
        "icon": "mdi:shield-alert",
        "state_topic": ALERT_TOPIC,
        "qos": 1,
        "event_types": AlertKind::ALL,
        "device": { "identifiers": ["log_sentry"], "name": "log-sentry" },
        "origin": { "name": "log-sentry", "sw_version": env!("CARGO_PKG_VERSION") },
    });
    Ok(Message {
        topic: DISCOVERY_TOPIC,
        retain: true,
        payload: serde_json::to_vec(&config)?,
    })
}

/// The part of an alert that fits in a notification. The evidence is left
/// out, because it is raw log text.
fn payload(alert: &Alert) -> Value {
    json!({
        "event_type": alert.kind,
        "id": plain(&alert.id),
        "detector": alert.detector,
        "case_key": plain(&alert.case_key),
        "created_at": alert.created_at,
        "last_seen": alert.last_seen,
        "severity": alert.severity,
        "confidence": alert.confidence,
        "explanation": plain(&alert.explanation),
        "rule": alert.rule.as_deref().map(plain),
    })
}

/// Home Assistant shows notifications as Markdown or HTML, so this takes out
/// what a link, an image, a tag or a template needs.
fn plain(text: &str) -> String {
    text.chars()
        .take(MAX_EXPLANATION_CHARS)
        .map(|character| match character {
            '<' | '[' | '{' => '(',
            '>' | ']' | '}' => ')',
            '`' => '\'',
            other => other,
        })
        .collect::<String>()
        .replace("://", ": //")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(url: &str) -> Result<MqttOutput, AlertError> {
        let config = MqttConfig {
            url: url.into(),
            login: Some(("user".into(), "example-password".into())),
        };
        MqttOutput::new(config, MqttOptions::default())
    }

    #[test]
    fn checks_the_url() {
        let address = |url| {
            output(url)
                .map(|output| (output.host, output.port))
                .unwrap()
        };
        assert_eq!(address("mqtt://broker"), ("broker".into(), 1883));
        assert_eq!(address("mqtt://[fd00::1]:99/"), ("fd00::1".into(), 99));
        for url in [
            "",
            "broker:1883",
            "mqtt://",
            "mqtts://broker",
            "mqtt://user:secret@broker",
            "mqtt://broker/topic",
        ] {
            let error = output(url).unwrap_err().to_string();
            assert!(error.contains("invalid MQTT URL"), "{url}: {error}");
            assert!(!error.contains("secret"), "{error}");
        }
    }

    #[test]
    fn debug_output_hides_the_password() {
        let text = format!("{:?}", output("mqtt://broker").unwrap());
        assert!(!text.contains("example-password"), "{text}");
    }

    #[test]
    fn untrusted_text_cannot_hold_markup() {
        assert_eq!(
            plain("![x](http://evil.example) <a href='y'> {{ states }} `z`"),
            "!(x)(http: //evil.example) (a href='y') (( states )) 'z'"
        );
    }
}
