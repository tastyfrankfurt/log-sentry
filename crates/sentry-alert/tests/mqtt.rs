#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

//! Runs the MQTT output against a small broker written for the test.

use std::time::Duration;

use sentry_alert::{Alert, AlertError, MqttConfig, MqttOptions, MqttOutput, Output};
use sentry_core::http::RetryPolicy;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

#[derive(Debug, PartialEq)]
enum Seen {
    Connect(Vec<u8>),
    Publish {
        topic: String,
        retain: bool,
        payload: Value,
    },
    Disconnect,
}

#[derive(Clone, Copy)]
enum Broker {
    Accepts,
    Refuses,
    NeverConfirms,
}

/// Reads one packet: its first byte and its body.
async fn packet(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let first = stream.read_u8().await.ok()?;
    let (mut length, mut shift) = (0_usize, 0);
    loop {
        let byte = stream.read_u8().await.ok()?;
        length |= usize::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((first, body))
}

async fn serve(mut stream: TcpStream, broker: Broker, seen: mpsc::UnboundedSender<Seen>) {
    while let Some((first, body)) = packet(&mut stream).await {
        match first >> 4 {
            1 => {
                seen.send(Seen::Connect(body)).unwrap();
                let code = if matches!(broker, Broker::Refuses) {
                    5
                } else {
                    0
                };
                stream.write_all(&[0x20, 2, 0, code]).await.unwrap();
            }
            3 => {
                assert_eq!((first >> 1) & 3, 1, "QoS");
                let end = 2 + usize::from(u16::from_be_bytes([body[0], body[1]]));
                seen.send(Seen::Publish {
                    topic: String::from_utf8(body[2..end].to_vec()).unwrap(),
                    retain: first & 1 == 1,
                    payload: serde_json::from_slice(&body[end + 2..]).unwrap(),
                })
                .unwrap();
                if !matches!(broker, Broker::NeverConfirms) {
                    let reply = [0x40, 2, body[end], body[end + 1]];
                    stream.write_all(&reply).await.unwrap();
                }
            }
            14 => seen.send(Seen::Disconnect).unwrap(),
            _ => {}
        }
    }
}

async fn start(broker: Broker) -> (MqttOutput, mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = MqttConfig {
        url: format!("mqtt://{}", listener.local_addr().unwrap()),
        login: Some(("writer".into(), "example-password".into())),
    };
    let (sender, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream, broker, sender.clone()));
        }
    });
    let options = MqttOptions {
        timeout: Duration::from_millis(500),
        settle: Duration::ZERO,
        retry: RetryPolicy {
            attempts: 2,
            backoff_start: Duration::from_millis(5),
            backoff_max: Duration::from_millis(5),
        },
    };
    (MqttOutput::new(config, options).unwrap(), receiver)
}

fn contains(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|part| part == text.as_bytes())
}

#[tokio::test]
async fn announces_the_entity_and_publishes_alerts() {
    let (output, mut seen) = start(Broker::Accepts).await;
    output.prepare().await.unwrap();

    let Some(Seen::Connect(body)) = seen.recv().await else {
        panic!("no connection")
    };
    assert!(contains(&body, "writer") && contains(&body, "example-password"));
    let Some(Seen::Publish {
        topic,
        retain,
        payload,
    }) = seen.recv().await
    else {
        panic!("no description")
    };
    assert_eq!(topic, "homeassistant/event/log_sentry/alert/config");
    assert!(retain);
    assert_eq!(payload["state_topic"], "log-sentry/alert");
    let kinds = payload["event_types"].as_array().unwrap().clone();
    assert_eq!(seen.recv().await, Some(Seen::Disconnect));

    // More than the client can have unconfirmed at a time.
    let alerts = vec![Alert::test(7); 150];
    output.send(&alerts).await.unwrap();
    drop(output);
    let mut published = Vec::new();
    while let Some(event) = seen.recv().await {
        match event {
            Seen::Publish {
                topic,
                retain,
                payload,
            } if topic == "log-sentry/alert" => {
                assert!(!retain);
                published.push(payload);
            }
            Seen::Disconnect => break,
            _ => {}
        }
    }
    assert_eq!(published.len(), 150);
    assert_eq!(published[0]["event_type"], "manual_review");
    assert!(kinds.contains(&published[0]["event_type"]));
    assert!(published[0].get("evidence").is_none());
}

#[tokio::test]
async fn a_refused_sign_in_is_not_retried() {
    let (output, mut seen) = start(Broker::Refuses).await;
    let error = output.send(&[Alert::test(7)]).await.unwrap_err();
    assert!(matches!(error, AlertError::MqttRefused(_)), "{error}");
    assert!(matches!(seen.recv().await, Some(Seen::Connect(_))));
    assert!(seen.try_recv().is_err());
}

#[tokio::test]
async fn unconfirmed_alerts_are_an_error() {
    let (output, _seen) = start(Broker::NeverConfirms).await;
    let error = output.send(&[Alert::test(7)]).await.unwrap_err();
    assert!(matches!(error, AlertError::MqttTimeout), "{error}");
}
