use std::net::IpAddr;

use serde::Deserialize;

use crate::{Config, Direction, Layout, Safe, safe::Resolved};

/// A connection with an address on a list, as it is stored in `sigma_alerts`.
#[derive(Debug, Clone, Deserialize)]
pub struct Connection {
    pub first_seen: i64,
    pub last_seen: i64,
    /// The address at home.
    pub device: String,
    /// The address on the list.
    pub target: String,
    /// The ids of the lists, with commas in between.
    pub lists: String,
    pub direction: Direction,
    /// `allowed` or `denied`.
    pub action: String,
    #[serde(default)]
    pub dst_port: serde_json::Value,
    pub matches: u64,
}

/// What would happen to a connection, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    WouldBlock,
    /// A rule blocked it, of the user or of log-sentry.
    AlreadyBlocked,
    /// It is on the safe list, with the entry.
    Safe(String),
    ListNotChosen,
    DirectionOff,
    ZoneOff,
    /// The device is in none of the networks of the firewall.
    UnknownZone,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WouldBlock => "would_block",
            Self::AlreadyBlocked => "already_blocked",
            Self::Safe(_) => "safe",
            Self::ListNotChosen => "list_not_chosen",
            Self::DirectionOff => "direction_off",
            Self::ZoneOff => "zone_off",
            Self::UnknownZone => "unknown_zone",
        }
    }
}

/// Decides about one connection. Also returns the name of the device's zone.
/// `resolved` has the addresses of the names on the safe lists.
pub fn decide<'a>(
    config: &Config,
    layout: &'a Layout,
    resolved: &Resolved,
    connection: &Connection,
) -> (Option<&'a str>, Decision) {
    let device: Option<IpAddr> = connection.device.parse().ok();
    let target: Option<IpAddr> = connection.target.parse().ok();
    let Some(zone) = device.and_then(|device| layout.zone_of(device)) else {
        return (None, Decision::UnknownZone);
    };
    let name = Some(zone.name.as_str());
    let Some(settings) = config.zones.get(&zone.name) else {
        return (name, Decision::ZoneOff);
    };
    if !settings.directions.contains(&connection.direction) {
        return (name, Decision::DirectionOff);
    }
    if !connection
        .lists
        .split(',')
        .any(|list| config.lists.contains(list))
    {
        return (name, Decision::ListNotChosen);
    }
    let addresses = [device, target];
    let safe = settings.safe.iter().chain(&config.safe).find(|safe| {
        addresses.iter().flatten().any(|address| match safe {
            Safe::Network(_) => safe.contains(*address),
            Safe::Domain(name) => resolved
                .get(name)
                .is_some_and(|addresses| addresses.contains(address)),
        })
    });
    let decision = match safe {
        Some(Safe::Network(network)) => Decision::Safe(network.to_string()),
        Some(Safe::Domain(name)) => Decision::Safe(name.clone()),
        None if connection.action == "denied" => Decision::AlreadyBlocked,
        None => Decision::WouldBlock,
    };
    (name, decision)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use log_sentry_detection::Network;

    use super::*;
    use crate::Zone;

    #[test]
    fn decides_for_each_reason() {
        let config = Config::parse(
            "lists: [firehol]\nsafe: [203.0.113.0/28, good.example]\nzones:\n  Internal: \
             {safe: [192.168.1.9]}\n  IoT: {directions: [outgoing]}",
        )
        .unwrap();
        let zone = |name: &str, network: &str| Zone {
            name: name.into(),
            networks: vec![Network::parse(network).unwrap()],
        };
        let layout = Layout {
            zones: vec![
                zone("Internal", "192.168.0.0/16"),
                zone("IoT", "192.168.20.0/24"),
                zone("Guest", "192.168.30.0/24"),
            ],
            ..Layout::default()
        };
        let resolved = BTreeMap::from([(
            "good.example".to_owned(),
            BTreeSet::from(["198.51.100.7".parse().unwrap()]),
        )]);
        let safe = |entry: &str| Decision::Safe(entry.into());
        for (device, target, direction, lists, action, expected) in [
            (
                "192.168.1.2",
                "198.51.100.1",
                "outgoing",
                "dshield,firehol",
                "allowed",
                Decision::WouldBlock,
            ),
            (
                "192.168.1.2",
                "198.51.100.1",
                "incoming",
                "firehol",
                "allowed",
                Decision::WouldBlock,
            ),
            (
                "192.168.1.2",
                "198.51.100.1",
                "outgoing",
                "firehol",
                "denied",
                Decision::AlreadyBlocked,
            ),
            (
                "192.168.1.2",
                "198.51.100.1",
                "outgoing",
                "cins",
                "allowed",
                Decision::ListNotChosen,
            ),
            (
                "192.168.1.2",
                "203.0.113.5",
                "outgoing",
                "firehol",
                "allowed",
                safe("203.0.113.0/28"),
            ),
            (
                "192.168.1.2",
                "198.51.100.7",
                "outgoing",
                "firehol",
                "allowed",
                safe("good.example"),
            ),
            (
                "192.168.1.9",
                "198.51.100.1",
                "outgoing",
                "firehol",
                "allowed",
                safe("192.168.1.9/32"),
            ),
            (
                "192.168.20.2",
                "198.51.100.1",
                "incoming",
                "firehol",
                "allowed",
                Decision::DirectionOff,
            ),
            (
                "192.168.30.2",
                "198.51.100.1",
                "outgoing",
                "firehol",
                "allowed",
                Decision::ZoneOff,
            ),
            (
                "10.0.0.2",
                "198.51.100.1",
                "outgoing",
                "firehol",
                "allowed",
                Decision::UnknownZone,
            ),
        ] {
            let connection = serde_json::from_value(serde_json::json!({
                "first_seen": 1, "last_seen": 2, "device": device, "target": target,
                "lists": lists, "direction": direction, "action": action, "matches": 1,
            }))
            .unwrap();
            let (_, decision) = decide(&config, &layout, &resolved, &connection);
            assert_eq!(decision, expected, "{device} {target} {direction} {lists}");
        }
    }
}
