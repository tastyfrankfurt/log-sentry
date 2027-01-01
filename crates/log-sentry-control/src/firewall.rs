use std::{error::Error, net::IpAddr, pin::Pin};

use log_sentry_detection::Network;
use serde_json::Value;

use crate::Wanted;

pub type FirewallError = Box<dyn Error + Send + Sync>;
pub type FirewallFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, FirewallError>> + Send + 'a>>;

/// One kind of firewall. This can only read, so audit mode cannot change anything
/// by mistake.
pub trait Firewall: Send + Sync {
    /// Names it in the results, such as `unifi`.
    fn name(&self) -> &'static str;

    fn layout(&self) -> FirewallFuture<'_, Layout>;

    /// Everything that decides what the firewall allows and logs, in its own
    /// terms, for someone to check. It must never have a password or a key.
    fn export(&self) -> FirewallFuture<'_, Value>;
}

/// A firewall that log-sentry may change. Only blocking uses it.
pub trait Enforcer: Firewall {
    /// The most entries that one address list can have.
    fn max_entries(&self) -> usize;

    /// Makes what log-sentry has on the firewall match `wanted`, and never
    /// touches anything else. Adds what is missing before it removes the rest.
    /// With `dry_run`, it only reads.
    fn apply<'a>(&'a self, wanted: &'a Wanted, dry_run: bool) -> FirewallFuture<'a, Applied>;
}

/// What was changed, or would be, for a person to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    pub changes: Vec<String>,
    /// What the firewall does not let log-sentry do, or the user turned off.
    pub warnings: Vec<String>,
}

/// How a firewall is set up at the moment.
#[derive(Debug, Clone, Default)]
pub struct Layout {
    /// The version of its software.
    pub version: String,
    /// The home's zones, without the internet.
    pub zones: Vec<Zone>,
    /// The name of the zone that is the internet.
    pub internet: String,
    /// Only the rules between the internet and another zone matter.
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    pub name: String,
    /// Empty if the firewall does not say which addresses are in it.
    pub networks: Vec<Network>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The number that the firewall shows. Lower ones are checked first.
    pub index: i64,
    pub name: String,
    /// The names of the zones.
    pub from: String,
    pub to: String,
    /// Made by the user, not by the firewall itself or by log-sentry.
    pub custom: bool,
    /// Made by log-sentry.
    pub managed: bool,
    pub action: Action,
    pub enabled: bool,
    pub logs: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    /// Also if the sender is told.
    Block,
}

impl Layout {
    pub fn zone(&self, name: &str) -> Option<&Zone> {
        self.zones.iter().find(|zone| zone.name == name)
    }

    /// The zone of the smallest network that the address is in.
    pub fn zone_of(&self, address: IpAddr) -> Option<&Zone> {
        self.zones
            .iter()
            .flat_map(|zone| zone.networks.iter().map(move |network| (zone, network)))
            .filter(|(_, network)| network.contains(address))
            .max_by_key(|(_, network)| network.bits())
            .map(|(zone, _)| zone)
    }
}
