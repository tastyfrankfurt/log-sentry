//! Works out the address lists and rules that a firewall should have.

use std::collections::{BTreeMap, BTreeSet};

use log_sentry_detection::Network;

use crate::{Config, Direction, Layout, Position, Safe, ZoneConfig, safe::Resolved};

/// Marks everything that log-sentry adds, so that a person can see it and
/// log-sentry can find it again.
pub const NAME_PREFIX: &str = "log-sentry: ";
const BAD: &str = "bad addresses";
const SAFE: &str = "safe devices";

/// Whether log-sentry gives its address lists names like this one.
pub fn is_own_list(name: &str) -> bool {
    name.strip_prefix(NAME_PREFIX)
        .is_some_and(|rest| rest.starts_with(BAD) || rest.starts_with(SAFE))
}

/// What log-sentry should have on a firewall. Nothing else of it may be there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wanted {
    pub lists: Vec<AddressList>,
    /// In the order in which they should be checked.
    pub rules: Vec<BlockRule>,
    /// Whether lists that are already there should get the current addresses.
    /// Each change makes the firewall load its settings again.
    pub refresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressList {
    pub name: String,
    pub family: Family,
    /// Never empty, without overlaps, and in order.
    pub networks: Vec<Network>,
}

/// Blocks new connections between a zone and listed addresses on the internet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRule {
    pub name: String,
    pub zone: String,
    pub direction: Direction,
    pub family: Family,
    /// The name of the list with the addresses on the internet.
    pub blocked: String,
    /// The name of the list with devices that the rule leaves alone.
    pub except: Option<String>,
    pub position: Position,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    const ALL: [Self; 2] = [Self::V4, Self::V6];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    fn of(network: Network) -> Self {
        if network.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }
}

/// Everything that is safe comes out of the lists of blocked addresses. A rule
/// that allows it would instead let it pass the user's own block rules too.
///
/// `listed` has the addresses on the chosen lists.
pub fn wanted(config: &Config, layout: &Layout, resolved: &Resolved, listed: &[Network]) -> Wanted {
    let mut wanted = Wanted::default();
    let everywhere = networks(&config.safe, resolved);
    // The home's own addresses are never on the internet, whatever a list says.
    let home = layout.zones.iter().flat_map(|zone| &zone.networks).copied();
    let shared = remove(listed, everywhere.iter().copied().chain(home));

    for family in Family::ALL {
        let of_family = |networks: &[Network]| -> Vec<Network> {
            let networks = networks.iter().copied();
            networks.filter(|&n| Family::of(n) == family).collect()
        };
        for (name, zone) in &config.zones {
            let own = networks(&zone.safe, resolved);
            let mut blocked = AddressList {
                name: format!("{NAME_PREFIX}{BAD} {}", family.as_str()),
                family,
                networks: of_family(&shared),
            };
            let without_own = of_family(&remove(&shared, own.iter().copied()));
            // Zones only get a list of their own if they need one.
            if without_own != blocked.networks {
                blocked.name = format!("{} for {name}", blocked.name);
                blocked.networks = without_own;
            }
            if blocked.networks.is_empty() {
                continue;
            }
            let except = devices(layout, name, zone, config, resolved);
            let except = Some(AddressList {
                name: format!("{NAME_PREFIX}{SAFE} {} for {name}", family.as_str()),
                family,
                networks: of_family(&except),
            })
            .filter(|list| !list.networks.is_empty());

            for &direction in &zone.directions {
                wanted.rules.push(BlockRule {
                    name: format!(
                        "{NAME_PREFIX}block {name} {} {}",
                        direction.as_str(),
                        family.as_str()
                    ),
                    zone: name.clone(),
                    direction,
                    family,
                    blocked: blocked.name.clone(),
                    except: except.as_ref().map(|list| list.name.clone()),
                    position: zone.position.unwrap_or(config.position),
                });
            }
            for list in [Some(blocked), except].into_iter().flatten() {
                if !zone.directions.is_empty() && !wanted.lists.contains(&list) {
                    wanted.lists.push(list);
                }
            }
        }
    }
    wanted
}

/// The safe entries that make a difference. If one is new, a list has to change
/// at once and not with the next refresh.
pub fn safe_in_use(
    config: &Config,
    resolved: &Resolved,
    listed: &[Network],
) -> BTreeMap<String, BTreeSet<Network>> {
    let zones = config
        .zones
        .iter()
        .map(|(name, zone)| (name.clone(), &zone.safe));
    let everywhere = (String::new(), &config.safe);
    zones
        .chain([everywhere])
        .map(|(name, safe)| {
            let mut used = networks(safe, resolved);
            used.retain(|safe| {
                let mut listed = listed.iter();
                listed.any(|listed| listed.includes(*safe) || safe.includes(*listed))
            });
            (name, used.into_iter().collect())
        })
        .collect()
}

/// The devices of a zone that are safe. The addresses of a name change often,
/// so they only count if they are in the zone.
fn devices(
    layout: &Layout,
    name: &str,
    zone: &ZoneConfig,
    config: &Config,
    resolved: &Resolved,
) -> Vec<Network> {
    let local = layout.zone(name).map(|zone| zone.networks.as_slice());
    let safe = zone.safe.iter().chain(&config.safe);
    Network::merge(safe.flat_map(|safe| {
        let names = matches!(safe, Safe::Domain(_));
        networks(std::slice::from_ref(safe), resolved)
            .into_iter()
            .filter(move |network| {
                let mut local = local.unwrap_or_default().iter();
                !names || local.any(|local| local.includes(*network))
            })
    }))
}

fn networks(safe: &[Safe], resolved: &Resolved) -> Vec<Network> {
    let mut found = Vec::new();
    for safe in safe {
        match safe {
            Safe::Network(network) => found.push(*network),
            Safe::Domain(name) => {
                let addresses = resolved.get(name).into_iter().flatten();
                found.extend(addresses.filter_map(|&address| {
                    Network::around(address, if address.is_ipv4() { 32 } else { 128 })
                }));
            }
        }
    }
    found
}

fn remove(from: &[Network], safe: impl IntoIterator<Item = Network>) -> Vec<Network> {
    let mut left = Network::merge(from.iter().copied());
    for safe in Network::merge(safe) {
        left = left
            .into_iter()
            .flat_map(|network| network.without(safe))
            .collect();
    }
    Network::merge(left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Zone;

    fn network(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    fn layout() -> Layout {
        let zone = |name: &str, networks: &[&str]| Zone {
            name: name.into(),
            networks: networks.iter().map(|text| network(text)).collect(),
        };
        Layout {
            internet: "External".into(),
            zones: vec![
                zone("Internal", &["192.168.1.0/24", "2001:db8:1::/64"]),
                zone("IoT", &["192.168.20.0/24"]),
            ],
            ..Layout::default()
        }
    }

    fn build(zones: &str, safe: &str, listed: &[&str], resolved: &Resolved) -> Wanted {
        let text = format!("mode: block\nlists: [firehol]\nsafe: [{safe}]\nzones: {zones}");
        let config = Config::parse(&text).unwrap();
        let listed: Vec<Network> = listed.iter().map(|text| network(text)).collect();
        wanted(&config, &layout(), resolved, &listed)
    }

    fn blocks(wanted: &Wanted, list: &str, address: &str) -> bool {
        let list = wanted.lists.iter().find(|found| found.name == list);
        let address = address.parse().unwrap();
        list.unwrap().networks.iter().any(|n| n.contains(address))
    }

    const V4: &str = "log-sentry: bad addresses IPv4";

    #[test]
    fn makes_few_rules_that_share_a_list() {
        let listed = ["203.0.113.0/24", "198.51.100.7", "2001:db8:bad::/48"];
        let wanted = build(
            "{Internal: {}, IoT: {directions: [outgoing]}}",
            "",
            &listed,
            &Resolved::new(),
        );
        let lists: Vec<&str> = wanted.lists.iter().map(|list| list.name.as_str()).collect();
        assert_eq!(lists, [V4, "log-sentry: bad addresses IPv6"]);
        let rules: Vec<&str> = wanted.rules.iter().map(|rule| rule.name.as_str()).collect();
        assert_eq!(
            rules,
            [
                "log-sentry: block Internal outgoing IPv4",
                "log-sentry: block Internal incoming IPv4",
                "log-sentry: block IoT outgoing IPv4",
                "log-sentry: block Internal outgoing IPv6",
                "log-sentry: block Internal incoming IPv6",
                "log-sentry: block IoT outgoing IPv6",
            ]
        );
        assert!(wanted.rules.iter().all(|rule| rule.except.is_none()));
    }

    #[test]
    fn the_safe_lists_always_win() {
        let resolved = Resolved::from([(
            "good.example".into(),
            ["198.51.100.7", "192.168.20.9"]
                .map(|text| text.parse().unwrap())
                .into(),
        )]);
        let wanted = build(
            "{Internal: {safe: [203.0.113.8]}, IoT: {}}",
            "good.example, 192.168.1.9",
            &["203.0.113.0/24", "198.51.100.0/24", "192.0.0.0/8"],
            &resolved,
        );
        let own = "log-sentry: bad addresses IPv4 for Internal";
        for (list, address, blocked) in [
            (V4, "203.0.113.8", true),
            (own, "203.0.113.8", false),
            (own, "203.0.113.9", true),
            (V4, "198.51.100.7", false),
            (own, "198.51.100.7", false),
            (V4, "198.51.100.8", true),
            // A list can be wrong about the home's own addresses.
            (V4, "192.168.20.5", false),
            (own, "192.168.1.5", false),
        ] {
            assert_eq!(blocks(&wanted, list, address), blocked, "{list} {address}");
        }
        let devices = |zone: &str| {
            let name = format!("log-sentry: safe devices IPv4 for {zone}");
            let list = wanted.lists.iter().find(|list| list.name == name).unwrap();
            let networks = list.networks.iter().map(ToString::to_string);
            networks.collect::<Vec<_>>()
        };
        // An address of a name only counts as a device in its own zone.
        assert_eq!(devices("Internal"), ["192.168.1.9/32", "203.0.113.8/32"]);
        assert_eq!(devices("IoT"), ["192.168.1.9/32", "192.168.20.9/32"]);
        let rule = &wanted.rules[0];
        assert_eq!(rule.blocked, own);
        assert!(
            rule.except
                .as_ref()
                .is_some_and(|name| name.ends_with("Internal"))
        );
    }

    #[test]
    fn nothing_is_left_if_all_of_it_is_safe() {
        let wanted = build(
            "{Internal: {}}",
            "203.0.113.0/24",
            &["203.0.113.9"],
            &Resolved::new(),
        );
        assert_eq!(wanted, Wanted::default());
    }

    #[test]
    fn only_safe_entries_that_matter_change_a_list_at_once() {
        let config = Config::parse(
            "lists: [firehol]\nsafe: [198.51.100.7, 203.0.113.1]\nzones: {IoT: {safe: [a.example]}}",
        )
        .unwrap();
        let resolved =
            Resolved::from([("a.example".into(), ["203.0.113.2".parse().unwrap()].into())]);
        let used = safe_in_use(&config, &resolved, &[network("203.0.113.0/24")]);
        assert_eq!(used[""], [network("203.0.113.1")].into());
        assert_eq!(used["IoT"], [network("203.0.113.2")].into());
    }
}
