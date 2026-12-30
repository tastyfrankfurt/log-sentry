//! The parts of UniFi's answers that are used. Unknown fields are ignored, so a
//! new version can add some.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub total_count: usize,
    pub data: Vec<T>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    pub application_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    pub id: String,
    /// `default` for the first site.
    pub internal_reference: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct Metadata {
    pub origin: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Zone {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub network_ids: Vec<String>,
    pub metadata: Metadata,
}

#[derive(Debug, Deserialize)]
pub struct NetworkId {
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Network {
    pub ipv4_configuration: Option<Ipv4>,
    pub ipv6_configuration: Option<Ipv6>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv4 {
    pub host_ip_address: Option<IpAddr>,
    pub prefix_length: Option<u8>,
    /// Such as `192.168.5.1/24`.
    #[serde(default)]
    pub additional_host_ip_subnets: Vec<String>,
}

/// The internet provider can change the other kind of prefix at any time, and
/// UniFi does not say what it is.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv6 {
    pub host_ip_address: Option<IpAddr>,
    pub prefix_length: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub index: i64,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub action: PolicyAction,
    pub source: End,
    pub destination: End,
    #[serde(default)]
    pub logging_enabled: bool,
    pub metadata: Metadata,
}

#[derive(Debug, Deserialize)]
pub struct PolicyAction {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct End {
    pub zone_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ErrorBody {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct ListId {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct MatchingList {
    #[serde(default)]
    pub items: Vec<Item>,
}

#[derive(Debug, Deserialize)]
pub struct Item {
    /// A range has other fields, but log-sentry never makes one.
    pub value: Option<serde_json::Value>,
}

impl Item {
    pub fn network(&self) -> Option<log_sentry_detection::Network> {
        log_sentry_detection::Network::parse(self.value.as_ref()?.as_str()?)
    }
}

/// The custom rules between two zones, in the order in which they are checked.
#[derive(Debug, Serialize, Deserialize)]
pub struct Ordering {
    #[serde(rename = "orderedFirewallPolicyIds")]
    pub ids: Ids,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ids {
    #[serde(rename = "beforeSystemDefined", default)]
    pub before: Vec<String>,
    #[serde(rename = "afterSystemDefined", default)]
    pub after: Vec<String>,
}
