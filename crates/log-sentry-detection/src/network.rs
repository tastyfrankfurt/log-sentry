use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// Addresses that are never on the internet. Some lists have them, because they
/// are meant for the outside of a router. Here they would match home devices.
const LOCAL: [(IpAddr, u8); 15] = [
    (v4(0, 0), 8),
    (v4(10, 0), 8),
    (v4(100, 64), 10),
    (v4(127, 0), 8),
    (v4(169, 254), 16),
    (v4(172, 16), 12),
    // Only for documentation. "sentry-cli replay" sends its DNS packets there.
    (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24),
    (v4(192, 168), 16),
    (v4(224, 0), 3),
    (v6(0), 8),
    (v6(0x0064), 16),
    (v6(0xfc00), 7),
    (v6(0xfe80), 10),
    (v6(0xfec0), 10),
    (v6(0xff00), 8),
];

const fn v4(a: u8, b: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, 0, 0))
}

const fn v6(first: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0))
}

/// A range of addresses, such as `203.0.113.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// The first address.
    pub(crate) address: IpAddr,
    pub(crate) bits: u8,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

impl Network {
    /// Reads `203.0.113.0/24`, or a single address. Refuses networks that are
    /// not written with their first address.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address.parse().ok()?, bits.parse().ok()?),
            None => {
                let address: IpAddr = text.parse().ok()?;
                (address, if address.is_ipv4() { 32 } else { 128 })
            }
        };
        (start(address, bits)? == address).then_some(Self { address, bits })
    }

    /// The network with `bits` that an address is in.
    pub fn around(address: IpAddr, bits: u8) -> Option<Self> {
        Some(Self {
            address: start(address, bits)?,
            bits,
        })
    }

    pub fn contains(self, address: IpAddr) -> bool {
        start(address, self.bits) == Some(self.address)
    }

    /// The length of the part that all its addresses share.
    pub fn bits(self) -> u8 {
        self.bits
    }

    /// Whether any part of it can be inside a home network.
    pub(crate) fn is_local(self) -> bool {
        LOCAL.iter().any(|&(address, bits)| {
            let shared = bits.min(self.bits);
            address.is_ipv4() == self.address.is_ipv4()
                && start(address, shared) == start(self.address, shared)
        })
    }

    /// A mistake with a network this large would match nearly everything.
    pub(crate) fn is_too_large(self) -> bool {
        self.bits < if self.address.is_ipv4() { 8 } else { 16 }
    }
}

/// The first address of the network with `bits` that `address` is in.
fn start(address: IpAddr, bits: u8) -> Option<IpAddr> {
    let bits = u32::from(bits);
    match address {
        IpAddr::V4(address) => {
            let host = 32_u32.checked_sub(bits)?;
            let mask = u32::MAX.checked_shl(host).unwrap_or(0);
            Some(Ipv4Addr::from(u32::from(address) & mask).into())
        }
        IpAddr::V6(address) => {
            let host = 128_u32.checked_sub(bits)?;
            let mask = u128::MAX.checked_shl(host).unwrap_or(0);
            Some(Ipv6Addr::from(u128::from(address) & mask).into())
        }
    }
}

/// Networks with a note about each. A search takes one step for each network
/// size, so it stays fast with hundreds of thousands of networks.
#[derive(Debug, Default)]
pub(crate) struct Networks(BTreeMap<u8, HashMap<IpAddr, String>>);

impl Networks {
    pub(crate) fn insert(&mut self, network: Network, note: String) {
        self.0
            .entry(network.bits)
            .or_default()
            .insert(network.address, note);
    }

    /// The smallest network that the address is in.
    pub(crate) fn find(&self, address: IpAddr) -> Option<(Network, &str)> {
        self.0.iter().rev().find_map(|(&bits, networks)| {
            let first = start(address, bits)?;
            let note = networks.get(&first)?;
            let network = Network {
                address: first,
                bits,
            };
            Some((network, note.as_str()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_smallest_network() {
        let mut networks = Networks::default();
        for text in ["203.0.112.0/22", "203.0.113.9", "2001:db8::/32"] {
            networks.insert(Network::parse(text).unwrap(), text.to_owned());
        }
        for (address, expected) in [
            ("203.0.112.0", Some("203.0.112.0/22")),
            ("203.0.115.255", Some("203.0.112.0/22")),
            ("203.0.113.9", Some("203.0.113.9")),
            ("203.0.116.0", None),
            ("2001:db8:1::1", Some("2001:db8::/32")),
            ("2001:db9::1", None),
            ("::", None),
        ] {
            let found = networks.find(address.parse().unwrap());
            assert_eq!(found.map(|(_, note)| note), expected, "{address}");
        }
    }

    #[test]
    fn knows_networks_that_touch_a_home_network() {
        for (text, local) in [
            ("192.168.0.0/16", true),
            ("192.168.1.5", true),
            // Starts outside, but has 192.168.0.0/16 in it.
            ("192.0.0.0/8", true),
            ("100.64.0.0/10", true),
            ("0.0.0.0/0", true),
            ("224.0.0.0/3", true),
            ("fd00::/8", true),
            ("::1", true),
            ("192.169.0.0/16", false),
            ("203.0.113.0/24", false),
            ("2a00::/16", false),
        ] {
            assert_eq!(Network::parse(text).unwrap().is_local(), local, "{text}");
        }
    }

    #[test]
    fn refuses_what_is_not_a_network() {
        for text in ["", "x", "203.0.113.5/24", "203.0.113.0/33", "203.0.113.0/"] {
            assert_eq!(Network::parse(text), None, "{text}");
        }
    }
}
