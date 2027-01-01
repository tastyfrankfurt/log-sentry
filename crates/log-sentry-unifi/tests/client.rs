#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{sync::Arc, time::Duration};

use log_sentry_control::{Firewall, Layout};
use log_sentry_unifi::{Fingerprint, UniFi, UniFiConfig, UniFiError};
use log_sentry_unifi_sim::{Simulator, State};
use sentry_core::http::RetryPolicy;
use serde_json::{Value, json};

fn config(url: &str) -> UniFiConfig {
    UniFiConfig {
        url: url.into(),
        key: "secret-key".into(),
        fingerprint: None,
        site: None,
        retry: RetryPolicy {
            attempts: 1,
            backoff_start: Duration::ZERO,
            ..RetryPolicy::default()
        },
    }
}

async fn read(state: State, change: impl FnOnce(&mut UniFiConfig)) -> Result<Layout, UniFiError> {
    let simulator = Simulator::start("secret-key", state).await;
    let mut config = config(&simulator.url());
    change(&mut config);
    let result = UniFi::new(config)?.layout().await;
    // Whatever happens, nothing may be changed on the gateway.
    let received = simulator.received();
    assert!(!received.is_empty());
    assert!(received.iter().all(|request| request.method == "GET"));
    result.map_err(|error| *error.downcast().unwrap())
}

#[tokio::test]
async fn reads_zones_networks_and_rules() {
    let mut state = State::home();
    // More than fit on one page.
    for at in 0..250 {
        state.add_policy(&format!("Rule {at}"), "BLOCK", "IoT", "External", true);
    }
    let layout = read(state, |_| {}).await.unwrap();
    assert_eq!(layout.version, log_sentry_unifi_sim::VERSION);
    assert_eq!(layout.internet, "External");
    assert!(layout.zone("External").is_none());
    let zone = |address: &str| Some(layout.zone_of(address.parse().unwrap())?.name.as_str());
    assert_eq!(zone("192.168.1.77"), Some("Internal"));
    assert_eq!(zone("192.168.20.77"), Some("IoT"));
    assert_eq!(zone("192.168.30.77"), None);

    let custom: Vec<_> = layout.rules.iter().filter(|rule| rule.custom).collect();
    assert_eq!(custom.len(), 250);
    assert_eq!((custom[0].index, custom[249].index), (10_000, 10_249));
    assert_eq!(custom[0].from, "IoT");
    assert_eq!(custom[0].to, "External");
    assert!(custom[0].logs);
}

async fn export(state: State) -> Value {
    let simulator = Simulator::start("secret-key", state).await;
    let firewall = UniFi::new(config(&simulator.url())).unwrap();
    let export = firewall.export().await.unwrap();
    assert!(simulator.received().iter().all(|r| r.method == "GET"));
    assert!(!export.to_string().contains("secret"), "{export}");
    export
}

#[tokio::test]
async fn exports_the_rules_of_the_gateway_itself_too() {
    let mut state = State::home();
    state.log_all("IoT", "External");
    state.add_policy("Cameras", "BLOCK", "IoT", "External", false);
    state.add_list("Trusted", &["192.0.2.1"]);
    state.vpn_servers = Some(vec![json!({
        "id": "1", "type": "WIREGUARD", "name": "Phone", "enabled": true,
        "privateKey": "secret", "new": { "password": "secret" },
    })]);
    let ports = json!({
        "zoneId": state.zone("External"),
        "trafficFilter": { "type": "PORT", "portFilter": { "items": [] } },
    });
    state.edit_policy("Cameras", "destination", ports.clone());
    state.edit_policy("Cameras", "futureKey", "secret".into());
    let export = export(state).await;

    let policies = export["policies"].as_array().unwrap();
    let between: Vec<_> = policies
        .iter()
        .filter(|policy| policy["from"] == "IoT" && policy["to"] == "External")
        .collect();
    assert_eq!(between[0]["name"], "Cameras");
    assert_eq!(between[0]["destination"], ports);
    assert_eq!(between[0]["loggingEnabled"], false);
    assert_eq!(between[1]["name"], "Allow All Traffic");
    assert_eq!(between[1]["metadata"]["origin"], "SYSTEM_DEFINED");
    assert_eq!(between[1]["loggingEnabled"], true);

    let network = &export["networks"][0];
    assert_eq!(network["ipv4Configuration"]["hostIpAddress"], "192.168.1.1");
    assert_eq!(network["hasIpv6"], false);
    let list = &export["trafficMatchingLists"][0];
    assert_eq!(list["items"][0]["value"], "192.0.2.1");
    assert_eq!(export["vpnServers"][0]["name"], "Phone");
    assert_eq!(export["notRead"], json!({}));
}

#[tokio::test]
async fn an_export_says_what_it_could_not_read() {
    let mut state = State::home();
    state.vpn_servers = None;
    let export = export(state).await;
    assert!(export["notRead"]["vpnServers"].is_string());
    assert!(export.get("vpnServers").is_none());
    assert_eq!(export["aclRules"], json!([]));
}

#[tokio::test]
async fn needs_the_zone_based_firewall() {
    let mut state = State::home();
    state.zone_based = false;
    let error = read(state, |_| {}).await.unwrap_err();
    assert!(matches!(error, UniFiError::NotZoneBased), "{error}");
}

#[tokio::test]
async fn explains_a_wrong_key_and_site() {
    let error = read(State::home(), |config| config.key = "other".into()).await;
    assert!(matches!(error, Err(UniFiError::Unauthorized)));
    let error = read(State::home(), |config| config.site = Some("Office".into())).await;
    assert!(matches!(error, Err(UniFiError::UnknownSite { .. })));
    read(State::home(), |config| config.site = Some("Default".into()))
        .await
        .unwrap();
}

#[test]
fn never_sends_the_key_unencrypted() {
    let error = UniFi::new(config("http://192.168.1.1")).unwrap_err();
    assert!(matches!(error, UniFiError::NotEncrypted));
    let client = UniFi::new(config("http://127.0.0.1:1")).unwrap();
    assert!(!format!("{client:?}").contains("secret-key"));
}

/// Like the one that a gateway makes itself, on a server that answers nothing.
async fn https_server() -> (String, Fingerprint) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let made = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
    let certificate = made.cert.der().clone();
    let fingerprint = Fingerprint::of(&certificate);
    let key = made.signing_key.serialize_der().try_into().unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut stream) = acceptor.accept(stream).await {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                let answer = b"HTTP/1.1 418 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                let _ = stream.write_all(answer).await;
                let _ = stream.shutdown().await;
            }
        }
    });
    (url, fingerprint)
}

#[tokio::test]
async fn only_trusts_the_certificate_with_the_fingerprint() {
    let (url, fingerprint) = https_server().await;
    let connect = |fingerprint| {
        let config = UniFiConfig {
            fingerprint,
            ..config(&url)
        };
        async move {
            let error = UniFi::new(config).unwrap().layout().await.unwrap_err();
            let mut text = error.to_string();
            let mut source = error.source();
            while let Some(error) = source {
                text.push_str(&format!(": {error}"));
                source = error.source();
            }
            text
        }
    };
    // It got past the certificate.
    let text = connect(Some(fingerprint)).await;
    assert!(text.contains("418"), "{text}");
    // Both errors say which certificate the server has.
    for wrong in [None, Some(Fingerprint::of(b"other"))] {
        let text = connect(wrong).await;
        assert!(text.contains(&fingerprint.to_string()), "{text}");
    }
}
