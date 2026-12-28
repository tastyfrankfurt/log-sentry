use std::{error::Error, net::IpAddr, pin::Pin};

use log_sentry_detection::Network;

pub type FirewallError = Box<dyn Error + Send + Sync>;
pub type FirewallFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, FirewallError>> + Send + 'a>>;

/// One kind of firewall. It can only be read, so audit mode cannot change
/// anything by mistake.
pub trait Firewall: Send + Sync {
    /// Names it in the results, such as `unifi`.
    fn name(&self) -> &'static str;

    fn layout(&self) -> FirewallFuture<'_, Layout>;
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
    /// Made by the user, not by the firewall itself.
    pub custom: bool,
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
