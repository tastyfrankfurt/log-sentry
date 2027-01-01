//! Lists of known bad addresses and names from the internet.
//!
//! Whatever a list says, it never matches a home device, and what it matches
//! is really on it.
#![no_main]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use log_sentry_detection::{Format, List, Network, known_lists};

static LISTS: LazyLock<Vec<List>> = LazyLock::new(|| {
    let mut lists = known_lists();
    // The form that only the user's own lists can have.
    let hosts = lists
        .iter()
        .find(|list| list.format == Format::Domains)
        .map(|list| List {
            format: Format::Hosts,
            ..list.clone()
        });
    lists.extend(hosts);
    lists
});

#[derive(Debug, Arbitrary)]
struct Input {
    list: u8,
    lines: Vec<Line>,
    /// Whether Spamhaus's last line is there.
    complete: bool,
    /// Looked up next to those that are on the list.
    address: IpAddr,
    name: String,
}

#[derive(Debug, Arbitrary)]
enum Line {
    /// Written with its first address, as the lists do.
    Network(IpAddr, u8),
    Address(IpAddr),
    Name(String),
    Raw(String),
}

impl Line {
    fn network(&self) -> Option<Network> {
        match *self {
            Self::Network(address, bits) => Network::around(address, bits % 129),
            Self::Address(address) => Network::parse(&address.to_string()),
            Self::Name(_) | Self::Raw(_) => None,
        }
    }

    fn text(&self, format: Format) -> String {
        let network = self.network().map(|network| network.to_string());
        match (self, network) {
            (Self::Name(text) | Self::Raw(text), _) => text.clone(),
            (_, None) => String::new(),
            (_, Some(text)) => match format {
                Format::Spamhaus => format!(r#"{{"cidr":"{text}","sblid":"SBL1"}}"#),
                Format::Dshield => {
                    let (first, bits) = text.split_once('/').unwrap_or((&text, ""));
                    format!("{first}\t{first}\t{bits}")
                }
                Format::Addresses | Format::Domains | Format::Hosts => text,
            },
        }
    }
}

/// Written without the code under test.
fn is_home(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_home_v4(v4),
        IpAddr::V6(v6) => is_home_v6(v6),
    }
}

fn is_home_v4(address: Ipv4Addr) -> bool {
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_unspecified()
        || address.is_broadcast()
}

fn is_home_v6(address: Ipv6Addr) -> bool {
    address.is_unique_local()
        || address.is_unicast_link_local()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_unspecified()
}

fuzz_target!(|input: Input| {
    let list = &LISTS[usize::from(input.list) % LISTS.len()];
    let mut text: String = input
        .lines
        .iter()
        .map(|line| line.text(list.format) + "\n")
        .collect();
    if input.complete && list.format == Format::Spamhaus {
        text.push_str("{\"type\":\"metadata\",\"timestamp\":5}\n");
    }
    let Ok(index) = list.index(&[text.clone()]) else {
        return;
    };

    let addresses = input.lines.iter().filter_map(|line| match line {
        Line::Network(address, _) | Line::Address(address) => Some(*address),
        Line::Name(_) | Line::Raw(_) => None,
    });
    let home = [
        IpAddr::from([192, 168, 1, 20]),
        IpAddr::from([10, 0, 0, 1]),
        IpAddr::from([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
    ];
    for address in addresses.chain(home).chain([input.address]) {
        let Some(found) = index.find_address(address) else {
            continue;
        };
        assert!(!is_home(address), "{address} matches {found}");
        // Spamhaus's has a note after the network.
        let network = found.split(' ').next().and_then(Network::parse);
        assert!(
            network.is_some_and(|network| network.contains(address)),
            "{address} is not in {found}"
        );
    }

    let names = input.lines.iter().filter_map(|line| match line {
        Line::Name(name) | Line::Raw(name) => Some(name.as_str()),
        Line::Network(..) | Line::Address(_) => None,
    });
    for name in names.chain([input.name.as_str()]) {
        for name in [name.to_owned(), format!("www.{name}")] {
            let Some(found) = index.find_name(&name) else {
                continue;
            };
            assert!(
                name == found || name.ends_with(&format!(".{found}")),
                "{name} is not under {found}"
            );
            assert!(found.contains('.'), "{found} is a whole top level domain");
            assert!(
                text.to_ascii_lowercase().contains(found),
                "{found} is not on the list"
            );
        }
    }
});
