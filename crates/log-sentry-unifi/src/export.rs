//! Writes down how the firewall is set up, for a person or a model to check.
//!
//! Only the fields that are named here get into the export. A gateway also has
//! Wi-Fi passwords and VPN keys, and a new version of its API could add more.

use std::{cmp::Reverse, collections::HashMap};

use serde_json::{Map, Value, json};
use tracing::warn;

use crate::{UniFi, UniFiError, api};

const ZONE: &[&str] = &["id", "name", "networkIds", "metadata"];
const NETWORK: &[&str] = &[
    "id",
    "name",
    "enabled",
    "management",
    "vlanId",
    "zoneId",
    "isolationEnabled",
    "internetAccessEnabled",
    "mdnsForwardingEnabled",
    "metadata",
];
const IPV4: &[&str] = &["hostIpAddress", "prefixLength", "additionalHostIpSubnets"];
const POLICY: &[&str] = &[
    "id",
    "index",
    "name",
    "description",
    "enabled",
    "action",
    "source",
    "destination",
    "ipProtocolScope",
    "connectionStateFilter",
    "ipsecFilter",
    "schedule",
    "loggingEnabled",
    "reportFlowEnabled",
    "metadata",
];
const LIST: &[&str] = &["id", "type", "name", "items"];
const ACL_RULE: &[&str] = &[
    "id",
    "index",
    "type",
    "name",
    "description",
    "enabled",
    "action",
    "sourceFilter",
    "destinationFilter",
    "protocolFilter",
    "enforcingDeviceFilter",
    "metadata",
];
/// A VPN has keys, so only what a policy needs to point to it.
const VPN: &[&str] = &["id", "type", "name", "enabled", "metadata"];

impl UniFi {
    pub(crate) async fn read_export(&self) -> Result<Value, UniFiError> {
        let info: api::Info = self.get(&["info"], None).await?;
        let site = self.site().await?;
        let at = |path: &[&str]| -> Vec<String> {
            let start = ["sites", site.as_str()];
            let parts = start.iter().chain(path);
            parts.map(|&part| part.to_owned()).collect()
        };
        // First, because it says whether the zone-based firewall is on.
        let zones: Vec<Value> = self.list(&at(&["firewall", "zones"])).await?;
        let policies: Vec<Value> = self.list(&at(&["firewall", "policies"])).await?;

        let mut networks = Vec::new();
        for network in self.list::<api::NetworkId>(&at(&["networks"])).await? {
            let details: Value = self.get(&at(&["networks", &network.id]), None).await?;
            networks.push(export_network(&details));
        }
        let mut lists = Vec::new();
        let path = "traffic-matching-lists";
        for list in self.list::<api::ListId>(&at(&[path])).await? {
            let details: Value = self.get(&at(&[path, &list.id]), None).await?;
            lists.push(pick(&details, LIST));
        }

        let mut export = json!({
            "firewall": "unifi",
            "version": info.application_version,
            "zones": pick_all(&zones, ZONE),
            "networks": networks,
            "policies": export_policies(&policies, &zones),
            "trafficMatchingLists": lists,
        });
        // The policies make sense without these, and not every version has them.
        let mut not_read = Map::new();
        for (name, path, fields) in [
            ("vpnServers", &["vpn", "servers"][..], VPN),
            ("siteToSiteVpns", &["vpn", "site-to-site-tunnels"], VPN),
            ("aclRules", &["acl-rules"], ACL_RULE),
        ] {
            match self.list::<Value>(&at(path)).await {
                Ok(all) => export[name] = pick_all(&all, fields).into(),
                Err(
                    error @ (UniFiError::NotFound(_)
                    | UniFiError::Unauthorized
                    | UniFiError::Status { .. }),
                ) => {
                    warn!("the export has no {name}: {error}");
                    not_read.insert(name.to_owned(), error.to_string().into());
                }
                Err(error) => return Err(error),
            }
        }
        // So that a part that is missing does not look like one that is empty.
        export["notRead"] = not_read.into();
        Ok(export)
    }
}

/// The fields with these names, if they have a value.
fn pick(from: &Value, fields: &[&str]) -> Value {
    fields
        .iter()
        .filter_map(|&field| Some((field.to_owned(), from.get(field)?.clone())))
        .filter(|(_, value)| !value.is_null())
        .collect::<Map<_, _>>()
        .into()
}

fn pick_all(from: &[Value], fields: &[&str]) -> Vec<Value> {
    from.iter().map(|value| pick(value, fields)).collect()
}

fn export_network(details: &Value) -> Value {
    let mut network = pick(details, NETWORK);
    if let Some(v4) = details.get("ipv4Configuration") {
        network["ipv4Configuration"] = pick(v4, IPV4);
    }
    // The address itself can be a public one, and is not needed.
    let v6 = details.get("ipv6Configuration");
    network["hasIpv6"] = v6.is_some_and(|v6| !v6.is_null()).into();
    network
}

/// Grouped by the two zones, in the order in which the gateway checks them, and
/// with the names of the zones.
fn export_policies(policies: &[Value], zones: &[Value]) -> Vec<Value> {
    let names: HashMap<&str, &str> = zones
        .iter()
        .filter_map(|zone| Some((zone["id"].as_str()?, zone["name"].as_str()?)))
        .collect();
    let zone = |policy: &Value, side: &str| {
        let id = policy[side]["zoneId"].as_str().unwrap_or_default();
        names.get(id).copied().unwrap_or(id).to_owned()
    };
    let mut all: Vec<(String, String, Value)> = policies
        .iter()
        .map(|policy| {
            let (from, to) = (zone(policy, "source"), zone(policy, "destination"));
            let mut picked = pick(policy, POLICY);
            picked["from"] = from.clone().into();
            picked["to"] = to.clone().into();
            (from, to, picked)
        })
        .collect();
    all.sort_by(|a, b| {
        // One without a number goes last.
        let index = |policy: &Value| {
            let index = policy["index"].as_i64();
            (Reverse(index.is_some()), index)
        };
        (&a.0, &a.1, index(&a.2)).cmp(&(&b.0, &b.1, index(&b.2)))
    });
    all.into_iter().map(|(.., policy)| policy).collect()
}
