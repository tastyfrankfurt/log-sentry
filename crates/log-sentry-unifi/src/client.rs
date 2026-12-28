use std::{collections::HashMap, time::Duration};

use log_sentry_control::{Action, Firewall, FirewallFuture, Layout, Rule, Zone};
use log_sentry_detection::Network;
use reqwest::{StatusCode, Url, header::HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use sentry_core::http::{self, HttpError, RetryPolicy, read_json, shorten};
use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::{
    Fingerprint,
    api::{self, ErrorBody, Page},
    tls,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(30);
/// The most that UniFi allows.
const PAGE_SIZE: usize = 200;
/// Stops a server that never ends a list.
const MAX_PAGES: usize = 100;
const DEFAULT_SITE: &str = "default";
const SYSTEM_DEFINED: &str = "SYSTEM_DEFINED";
const USER_DEFINED: &str = "USER_DEFINED";
/// What UniFi calls the internet.
const INTERNET: &str = "External";
const NOT_ZONE_BASED: &str = "api.firewall.zone-based-firewall-not-configured";

#[derive(Debug, Error)]
pub enum UniFiError {
    #[error("cannot connect to the UniFi gateway")]
    Http(#[from] HttpError),
    #[error("cannot set up a secure connection: {0}")]
    Tls(#[from] rustls::Error),
    #[error("the UniFi API key has characters that a key cannot have")]
    InvalidKey,
    #[error("use https for the UniFi gateway, because the API key gives access to it")]
    NotEncrypted,
    #[error("the UniFi gateway did not accept the API key")]
    Unauthorized,
    #[error(
        "the zone-based firewall is off, and log-sentry needs it. Turn it on in UniFi under \
         Settings, in the firewall's section"
    )]
    NotZoneBased,
    #[error("the UniFi gateway does not know {0}. log-sentry needs UniFi Network 10.1 or later")]
    NotFound(String),
    #[error("the UniFi gateway returned {status}: {message}")]
    Status { status: StatusCode, message: String },
    #[error("the UniFi gateway has no site called {wanted}, its sites are: {found}")]
    UnknownSite { wanted: String, found: String },
    #[error("the UniFi gateway has no zone called {INTERNET}")]
    NoInternetZone,
    #[error("the UniFi gateway sent a list that does not end")]
    EndlessList,
}

impl UniFiError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => error.is_retryable(),
            Self::Status { status, .. } => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UniFiConfig {
    /// The gateway's own address, such as `https://192.168.1.1`.
    pub url: String,
    pub key: SecretString,
    /// Of the gateway's certificate. Not needed if the system trusts it.
    pub fingerprint: Option<Fingerprint>,
    /// The name of the site, if there is more than one.
    pub site: Option<String>,
    pub retry: RetryPolicy,
}

/// A UniFi gateway. It has no way to send anything but a GET, so it cannot
/// change the gateway.
#[derive(Debug, Clone)]
pub struct UniFi {
    http: reqwest::Client,
    base: Url,
    key: HeaderValue,
    site: Option<String>,
    retry: RetryPolicy,
}

impl UniFi {
    pub fn new(config: UniFiConfig) -> Result<Self, UniFiError> {
        let base = http::parse_base_url(&config.url)?;
        let mut builder = http::builder(CONNECT_TIMEOUT).timeout(TIMEOUT);
        if base.scheme() == "https" {
            builder = builder.tls_backend_preconfigured(tls::client_config(config.fingerprint)?);
        } else if !is_this_computer(&base) {
            return Err(UniFiError::NotEncrypted);
        }
        let mut key = HeaderValue::from_str(config.key.expose_secret().trim())
            .map_err(|_| UniFiError::InvalidKey)?;
        // Keeps it out of debug output.
        key.set_sensitive(true);
        Ok(Self {
            http: builder.build().map_err(HttpError::from)?,
            base,
            key,
            site: config.site,
            retry: config.retry,
        })
    }

    async fn read_layout(&self) -> Result<Layout, UniFiError> {
        let info: api::Info = self.get(&["info"], None).await?;
        let site = self.site().await?;
        let at = |path: &[&'static str]| -> Vec<String> {
            let start = ["sites", site.as_str()];
            start
                .iter()
                .chain(path)
                .map(|&part| part.to_owned())
                .collect()
        };
        // First, because it says whether the zone-based firewall is on.
        let zones: Vec<api::Zone> = self.list(&at(&["firewall", "zones"])).await?;
        let policies: Vec<api::Policy> = self.list(&at(&["firewall", "policies"])).await?;
        let mut networks = HashMap::new();
        for network in self.list::<api::NetworkId>(&at(&["networks"])).await? {
            let mut path = at(&["networks"]);
            path.push(network.id.clone());
            let details: api::Network = self.get(&path, None).await?;
            networks.insert(network.id, subnets(&details));
        }
        layout(info.application_version, &zones, &policies, &networks)
    }

    /// The id of the chosen site, or of the only or default one.
    async fn site(&self) -> Result<String, UniFiError> {
        let sites: Vec<api::Site> = self.list(&["sites"]).await?;
        let wanted = self.site.as_deref();
        let found = match (wanted, sites.as_slice()) {
            (None, [only]) => Some(only),
            _ => {
                let wanted = wanted.unwrap_or(DEFAULT_SITE);
                sites
                    .iter()
                    .find(|site| site.internal_reference == wanted || site.name == wanted)
            }
        };
        if let Some(site) = found {
            return Ok(site.id.clone());
        }
        let names: Vec<&str> = sites.iter().map(|site| site.name.as_str()).collect();
        Err(UniFiError::UnknownSite {
            wanted: wanted.unwrap_or(DEFAULT_SITE).to_owned(),
            found: names.join(", "),
        })
    }

    async fn list<T: DeserializeOwned>(
        &self,
        path: &[impl AsRef<str>],
    ) -> Result<Vec<T>, UniFiError> {
        let mut all = Vec::new();
        for _ in 0..MAX_PAGES {
            let page: Page<T> = self.get(path, Some(all.len())).await?;
            let empty = page.data.is_empty();
            all.extend(page.data);
            if empty || all.len() >= page.total_count {
                return Ok(all);
            }
        }
        Err(UniFiError::EndlessList)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &[impl AsRef<str>],
        offset: Option<usize>,
    ) -> Result<T, UniFiError> {
        let mut url = self.base.clone();
        // Adding the parts as segments escapes them, so they cannot change the
        // path.
        url.path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .pop_if_empty()
            .extend(["proxy", "network", "integration", "v1"])
            .extend(path);
        if let Some(offset) = offset {
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string())
                .append_pair("limit", &PAGE_SIZE.to_string());
        }
        self.retry
            .run("read from UniFi", UniFiError::is_retryable, || async {
                let request = self
                    .http
                    .get(url.clone())
                    .header("X-API-KEY", self.key.clone());
                let response = request.send().await.map_err(HttpError::from)?;
                let status = response.status();
                if status.is_success() {
                    return Ok(read_json(response).await?);
                }
                let text = response.text().await.unwrap_or_default();
                let body = serde_json::from_str(&text).unwrap_or(ErrorBody {
                    message: text,
                    ..ErrorBody::default()
                });
                Err(match status {
                    _ if body.code == NOT_ZONE_BASED => UniFiError::NotZoneBased,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => UniFiError::Unauthorized,
                    StatusCode::NOT_FOUND => UniFiError::NotFound(url.path().to_owned()),
                    _ => UniFiError::Status {
                        status,
                        message: shorten(&body.message),
                    },
                })
            })
            .await
    }
}

impl Firewall for UniFi {
    fn name(&self) -> &'static str {
        "unifi"
    }

    fn layout(&self) -> FirewallFuture<'_, Layout> {
        Box::pin(async { Ok(self.read_layout().await?) })
    }
}

fn is_this_computer(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn subnets(network: &api::Network) -> Vec<Network> {
    let mut found = Vec::new();
    if let Some(v4) = &network.ipv4_configuration {
        found.extend(v4.host_ip_address.zip(v4.prefix_length));
        for subnet in &v4.additional_host_ip_subnets {
            let parts = subnet.split_once('/');
            found.extend(
                parts.and_then(|(address, bits)| Some((address.parse().ok()?, bits.parse().ok()?))),
            );
        }
    }
    if let Some(v6) = &network.ipv6_configuration {
        found.extend(v6.host_ip_address.zip(v6.prefix_length));
    }
    found
        .into_iter()
        .filter_map(|(address, bits)| Network::around(address, bits))
        .collect()
}

fn layout(
    version: String,
    zones: &[api::Zone],
    policies: &[api::Policy],
    networks: &HashMap<String, Vec<Network>>,
) -> Result<Layout, UniFiError> {
    let internet = zones
        .iter()
        .find(|zone| zone.name == INTERNET && zone.metadata.origin == SYSTEM_DEFINED)
        .ok_or(UniFiError::NoInternetZone)?;
    let names: HashMap<&str, &str> = zones
        .iter()
        .map(|zone| (zone.id.as_str(), zone.name.as_str()))
        .collect();
    let name = |id: &str| names.get(id).copied().unwrap_or(id).to_owned();
    Ok(Layout {
        version,
        internet: internet.name.clone(),
        zones: zones
            .iter()
            .filter(|zone| zone.id != internet.id)
            .map(|zone| Zone {
                name: zone.name.clone(),
                networks: zone
                    .network_ids
                    .iter()
                    .filter_map(|id| networks.get(id))
                    .flatten()
                    .copied()
                    .collect(),
            })
            .collect(),
        rules: policies
            .iter()
            .map(|policy| Rule {
                index: policy.index,
                name: policy.name.clone(),
                from: name(&policy.source.zone_id),
                to: name(&policy.destination.zone_id),
                custom: policy.metadata.origin == USER_DEFINED,
                action: if policy.action.kind == "ALLOW" {
                    Action::Allow
                } else {
                    Action::Block
                },
                enabled: policy.enabled,
                logs: policy.logging_enabled,
            })
            .collect(),
    })
}
