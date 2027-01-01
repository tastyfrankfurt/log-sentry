//! The public lists of known bad addresses and names, and how to read them.

use std::{collections::HashSet, net::IpAddr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Level,
    network::{Network, Networks},
};

const MAX_ENTRIES: usize = 1_000_000;
const MAX_TEXT: usize = 300;
const HTTPS: u16 = 443;
/// How many lines in a hundred may be unreadable. A page with an error message
/// has more than that.
const MAX_UNREADABLE_PERCENT: usize = 1;

#[derive(Debug, Error)]
#[error("the list is not valid: {0}")]
pub struct ListError(&'static str);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Spamhaus's JSON lines. The last one describes the file.
    Spamhaus,
    /// One address or network on each line.
    Addresses,
    /// Columns with a tab in between: first address, last address and bits.
    Dshield,
    /// One domain on each line, which stands for its subdomains too.
    Domains,
    /// The form of a hosts file: an address that leads nowhere, then names. They
    /// don't stand for their subdomains. The address can be left out.
    Hosts,
}

/// A list that someone publishes.
#[derive(Debug, Clone)]
pub struct List {
    /// The name in the settings.
    pub id: String,
    /// Marks its matches in OpenObserve.
    pub rule_id: String,
    pub title: String,
    /// The publisher. Some licences require that it is named.
    pub author: String,
    pub about: String,
    pub home_page: String,
    pub files: Vec<String>,
    pub format: Format,
    /// For a connection that the firewall allowed, or a name lookup.
    pub level: Level,
    /// If set, only connections from the home network to this port count.
    /// Otherwise the addresses would match in ways that mean nothing.
    pub port: Option<u16>,
}

/// Every list that log-sentry knows. If an address is on more than one, the
/// match is named after the first, so the most reliable and specific come first.
pub fn known_lists() -> Vec<List> {
    let list = |id: &str,
                rule_id: &str,
                title: &str,
                author: &str,
                level,
                format,
                home_page: &str,
                about: &str,
                files: &[&str]| List {
        id: id.into(),
        rule_id: rule_id.into(),
        title: title.into(),
        author: author.into(),
        about: about.into(),
        home_page: home_page.into(),
        files: files.iter().map(|&file| file.to_owned()).collect(),
        format,
        level,
        port: None,
    };
    vec![
        list(
            "spamhaus",
            "spamhaus_drop",
            "Spamhaus DROP list",
            "The Spamhaus Project",
            Level::High,
            Format::Spamhaus,
            "https://www.spamhaus.org/drop/",
            "The DROP list has networks that were stolen or that criminals run for malware, spam \
             and attacks. Normal services are hardly ever on it.",
            &[
                "https://www.spamhaus.org/drop/drop_v4.json",
                "https://www.spamhaus.org/drop/drop_v6.json",
            ],
        ),
        list(
            "dshield",
            "dshield_block",
            "DShield block list",
            "SANS Technology Institute, Internet Storm Center",
            Level::Medium,
            Format::Dshield,
            "https://www.dshield.org/feeds_doc.html",
            "The 20 networks that attacked the most targets in the last three days. Each has 256 \
             addresses, and not all of them have to be bad.",
            &["https://feeds.dshield.org/block.txt"],
        ),
        list(
            "cins",
            "cins_army",
            "CINS Army list",
            "Sentinel IPS",
            Level::Medium,
            Format::Addresses,
            "https://cinsscore.com/",
            "Addresses that recently scanned or attacked other networks. Many are infected \
             devices or scanners, and an address can change hands.",
            &["https://cinsscore.com/list/ci-badguys.txt"],
        ),
        list(
            "emerging-threats",
            "emerging_threats_block",
            "Emerging Threats block list",
            "Proofpoint Emerging Threats",
            Level::High,
            Format::Addresses,
            "https://rules.emergingthreats.net/",
            "A bundle of other lists of networks and servers that criminals use, such as those \
             of Spamhaus and DShield.",
            &["https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"],
        ),
        list(
            "firehol",
            "firehol_level1",
            "FireHOL level 1 list",
            "FireHOL",
            Level::High,
            Format::Addresses,
            "https://iplists.firehol.org/?ipset=firehol_level1",
            "A bundle of lists with few false alarms, such as those of Spamhaus and DShield. It \
             also has addresses that nobody should be using.",
            &[
                "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            ],
        ),
        list(
            "hagezi",
            "hagezi_threats",
            "HaGeZi threat intelligence list",
            "HaGeZi",
            Level::Medium,
            Format::Domains,
            "https://github.com/hagezi/dns-blocklists",
            "Domains used for malware, scams, phishing and spam. The Pi-hole may have blocked the \
             lookup.",
            &[
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
            ],
        ),
        list(
            "hagezi-dns",
            "hagezi_encrypted_dns",
            "HaGeZi encrypted DNS list",
            "HaGeZi",
            Level::Low,
            Format::Domains,
            "https://github.com/hagezi/dns-blocklists",
            "Servers for DNS over HTTPS and similar. A device that uses one skips the Pi-hole. \
             Many browsers and phones do that by themselves. The Pi-hole may have blocked the \
             lookup.",
            &[
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",
            ],
        ),
        List {
            // The same servers also answer normal DNS, for resolvers too.
            port: Some(HTTPS),
            ..list(
                "hagezi-dns-addresses",
                "hagezi_encrypted_dns_addresses",
                "HaGeZi encrypted DNS address list",
                "HaGeZi",
                Level::Low,
                Format::Addresses,
                "https://github.com/hagezi/dns-blocklists",
                "Addresses of servers for DNS over HTTPS. A device that uses one skips the \
                 Pi-hole. Many browsers and phones do that by themselves. Some addresses also \
                 have other websites.",
                &["https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt"],
            )
        },
    ]
}

impl List {
    pub(crate) fn has_names(&self) -> bool {
        matches!(self.format, Format::Domains | Format::Hosts)
    }

    /// What its entries depend on. If this changes, the old ones are of no use.
    pub(crate) fn source(&self) -> String {
        format!("{:?} {}", self.format, self.files.join(" "))
    }

    /// Reads the files into a form that can be searched. This is what happens to
    /// a download, without the parts that need a network or a disk.
    pub fn index(&self, files: &[String]) -> Result<Index, ListError> {
        Ok(Index::new(self, self.parse(files)?))
    }

    /// Reads the files. One with an unexpected form is refused as a whole.
    pub(crate) fn parse(&self, files: &[String]) -> Result<Entries, ListError> {
        let mut entries = Entries::default();
        for text in files {
            match self.format {
                Format::Spamhaus => spamhaus(text, &mut entries)?,
                Format::Addresses => lines(text, &mut entries, |line| network(line, ""))?,
                Format::Dshield => lines(text, &mut entries, |line| {
                    let mut columns = line.split('\t').map(str::trim);
                    let (first, _, bits) = (columns.next()?, columns.next()?, columns.next()?);
                    // The line with the names of the columns.
                    if first == "Start" {
                        return Some(Line::Skipped);
                    }
                    network(&format!("{first}/{bits}"), "")
                })?,
                Format::Domains => lines(text, &mut entries, domain)?,
                Format::Hosts => lines(text, &mut entries, hosts)?,
            }
        }
        if entries.items.is_empty() {
            return Err(ListError("it is empty"));
        }
        Ok(entries)
    }
}

/// What is kept of a list between two downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entries {
    /// A network or domain, with a note that can be empty.
    pub(crate) items: Vec<(String, String)>,
    /// Entries that were left out because they can match home devices.
    pub(crate) local: usize,
}

impl Entries {
    fn add(&mut self, line: Line) -> Result<(), ListError> {
        match line {
            Line::Entry(name, note) => self.push(name, note)?,
            Line::Names(names) => {
                for name in names {
                    self.push(name, String::new())?;
                }
            }
            Line::Local => self.local += 1,
            Line::Skipped => {}
        }
        Ok(())
    }

    fn push(&mut self, name: String, note: String) -> Result<(), ListError> {
        if self.items.len() >= MAX_ENTRIES {
            return Err(ListError("it has too many entries"));
        }
        self.items.push((name, note));
        Ok(())
    }
}

enum Line {
    Entry(String, String),
    Names(Vec<String>),
    Local,
    Skipped,
}

fn lines(
    text: &str,
    entries: &mut Entries,
    parse: impl Fn(&str) -> Option<Line>,
) -> Result<(), ListError> {
    let (mut all, mut unreadable) = (0_usize, 0_usize);
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        all += 1;
        match parse(line) {
            Some(line) => entries.add(line)?,
            None => unreadable += 1,
        }
    }
    if unreadable * 100 > all * MAX_UNREADABLE_PERCENT {
        return Err(ListError("it has too many lines that cannot be read"));
    }
    Ok(())
}

fn network(text: &str, note: &str) -> Option<Line> {
    let network = Network::parse(text)?;
    if network.is_local() {
        return Some(Line::Local);
    }
    (!network.is_too_large()).then(|| Line::Entry(text.to_owned(), note.to_owned()))
}

fn domain(text: &str) -> Option<Line> {
    Some(Line::Entry(domain_name(text)?, String::new()))
}

fn hosts(text: &str) -> Option<Line> {
    let mut words = text.split_whitespace().peekable();
    // Without the zone in an address such as fe80::1%lo0.
    let first = words.peek()?.split('%').next()?;
    if let Ok(address) = first.parse::<IpAddr>() {
        // Names that lead to a real address are not a block list.
        if !Network::around(address, if address.is_ipv4() { 32 } else { 128 })?.is_local() {
            return None;
        }
        words.next();
    }
    let mut names = Vec::new();
    for word in words {
        // Such as localhost, or 0.0.0.0 itself, which some lists start with.
        if !word.contains('.') && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || word.parse::<IpAddr>().is_ok()
        {
            continue;
        }
        names.push(domain_name(word)?);
    }
    Some(if names.is_empty() {
        Line::Skipped
    } else {
        Line::Names(names)
    })
}

fn domain_name(text: &str) -> Option<String> {
    let name = text.trim_end_matches('.').to_ascii_lowercase();
    let valid = (1..=253).contains(&name.len())
        // A whole top level domain would match far too much.
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| !label.is_empty())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    valid.then_some(name)
}

/// Everything here has to be right, because Spamhaus only lists whole networks
/// that it checked, and a file without its last line is not complete.
fn spamhaus(text: &str, entries: &mut Entries) -> Result<(), ListError> {
    #[derive(Deserialize)]
    struct Row {
        cidr: Option<String>,
        sblid: Option<String>,
        timestamp: Option<i64>,
    }
    let before = entries.items.len();
    let mut complete = false;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if complete {
            return Err(ListError("there is more after the end"));
        }
        let row: Row =
            serde_json::from_str(line).map_err(|_| ListError("it has a line that is not JSON"))?;
        if let Some(cidr) = row.cidr {
            let id = row.sblid.unwrap_or_default();
            match network(&cidr, &id) {
                Some(line @ Line::Entry(..)) if id.bytes().all(|b| b.is_ascii_alphanumeric()) => {
                    entries.add(line)?;
                }
                _ => return Err(ListError("it has a network that cannot be right")),
            }
        } else if row.timestamp.is_some() {
            complete = true;
        }
    }
    if !complete || entries.items.len() == before {
        return Err(ListError("it is not complete"));
    }
    Ok(())
}

/// A list in the form that it is searched in.
#[derive(Debug)]
pub struct Index(Kind);

#[derive(Debug)]
enum Kind {
    Networks(Networks),
    /// With the names under them.
    Domains(HashSet<String>),
    /// Only these names.
    Hosts(HashSet<String>),
}

impl Index {
    pub(crate) fn new(list: &List, entries: Entries) -> Self {
        if list.has_names() {
            let names = entries.items.into_iter().map(|(name, _)| name).collect();
            return Self(match list.format {
                Format::Hosts => Kind::Hosts(names),
                _ => Kind::Domains(names),
            });
        }
        let mut networks = Networks::default();
        for (text, note) in entries.items {
            // Checked again, because the file could have been changed.
            if let Some(network) = Network::parse(&text).filter(|network| !network.is_local()) {
                networks.insert(network, shorten(&note));
            }
        }
        Self(Kind::Networks(networks))
    }

    /// The entry that an address belongs to, as text for a person.
    pub fn find_address(&self, address: IpAddr) -> Option<String> {
        let Kind::Networks(networks) = &self.0 else {
            return None;
        };
        let (network, note) = networks.find(address)?;
        let text = format!("{}/{} {note}", network.address, network.bits);
        Some(text.trim_end().to_owned())
    }

    /// The listed domain that a name is, or is under.
    pub fn find_name<'a>(&self, name: &'a str) -> Option<&'a str> {
        let names = match &self.0 {
            Kind::Domains(names) => names,
            Kind::Hosts(names) => return names.contains(name).then_some(name),
            Kind::Networks(_) => return None,
        };
        let mut rest = name;
        loop {
            if names.contains(rest) {
                return Some(rest);
            }
            rest = rest.split_once('.')?.1;
        }
    }
}

fn shorten(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MAX_TEXT)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: &str =
        r#"{"type":"metadata","timestamp":5,"size":1,"records":1,"copyright":"(c) S"}"#;

    fn list(id: &str) -> List {
        known_lists()
            .into_iter()
            .find(|list| list.id == id)
            .unwrap()
    }

    fn parse(id: &str, text: &str) -> Result<Entries, ListError> {
        list(id).parse(&[text.to_owned()])
    }

    fn row(cidr: &str) -> String {
        format!(r#"{{"cidr":"{cidr}","sblid":"SBL1","rir":"x"}}"#)
    }

    #[test]
    fn every_list_has_its_own_names() {
        let lists = known_lists();
        let ids: HashSet<_> = lists.iter().map(|list| &list.id).collect();
        let rules: HashSet<_> = lists.iter().map(|list| &list.rule_id).collect();
        assert_eq!((ids.len(), rules.len()), (lists.len(), lists.len()));
    }

    #[test]
    fn refuses_a_spamhaus_list_that_cannot_be_right() {
        let good = format!("{}\n{END}", row("203.0.113.0/24"));
        assert_eq!(parse("spamhaus", &good).unwrap().items.len(), 1);
        for text in [
            String::new(),
            END.to_owned(),
            row("203.0.113.0/24"),
            format!("{END}\n{}", row("203.0.113.0/24")),
            format!("<html>\n{END}"),
            format!("{}\n{END}", row("0.0.0.0/0")),
            format!("{}\n{END}", row("192.168.0.0/16")),
            format!("{}\n{END}", row("203.0.113.5/24")),
            format!("{}\n{END}", row("203.0.113.0/33")),
        ] {
            assert!(parse("spamhaus", &text).is_err(), "{text}");
        }
    }

    #[test]
    fn leaves_home_networks_out_of_firehol() {
        let text = "# FireHOL\n0.0.0.0/8\n10.0.0.0/8\r\n192.168.0.0/16\n203.0.113.0/24\n\
                    198.51.100.7\n224.0.0.0/3\n192.0.2.0/24\n";
        let entries = parse("firehol", text).unwrap();
        assert_eq!((entries.items.len(), entries.local), (2, 5));
        let index = Index::new(&list("firehol"), entries);
        let find = |address: &str| index.find_address(address.parse().unwrap());
        assert_eq!(find("192.168.1.5"), None);
        assert_eq!(find("203.0.113.9").as_deref(), Some("203.0.113.0/24"));
        assert_eq!(find("198.51.100.7").as_deref(), Some("198.51.100.7/32"));
    }

    #[test]
    fn reads_the_columns_of_dshield() {
        let text = "#\n# DShield.org Recommended Block List\n\
                    Start\tEnd\tNetmask\tAttacks\tName\tCountry\temail\n\
                    203.0.113.0\t203.0.113.255\t24\t3120\tEXAMPLE\tAU\tabuse@example.com\n";
        let entries = parse("dshield", text).unwrap();
        assert_eq!(entries.items, [("203.0.113.0/24".into(), String::new())]);
    }

    #[test]
    fn finds_a_name_under_a_listed_domain() {
        let entries = parse("hagezi", "# Title\nEvil.example\nlogin.bank.test\n").unwrap();
        let index = Index::new(&list("hagezi"), entries);
        assert_eq!(index.find_name("a.b.evil.example"), Some("evil.example"));
        assert_eq!(index.find_name("login.bank.test"), Some("login.bank.test"));
        for name in ["bank.test", "notevil.example", "example", ""] {
            assert_eq!(index.find_name(name), None, "{name}");
        }
    }

    #[test]
    fn reads_a_hosts_file() {
        let hosts = List {
            format: Format::Hosts,
            ..list("hagezi")
        };
        let parse = |text: &str| hosts.parse(&[text.to_owned()]);
        let text = "127.0.0.1 localhost\n::1 ip6-localhost\nfe80::1%lo0 localhost\n\
                    255.255.255.255\tbroadcasthost\n0.0.0.0 0.0.0.0\n! note\n; note\n\
                    0.0.0.0 Evil.example www.evil.example # both\nbank.test\n";
        let entries = parse(text).unwrap();
        assert_eq!(entries.items.len(), 3);
        let index = Index::new(&hosts, entries);
        for name in ["evil.example", "www.evil.example", "bank.test"] {
            assert_eq!(index.find_name(name), Some(name));
        }
        // Only the names themselves.
        for name in ["a.evil.example", "login.bank.test", "example", "localhost"] {
            assert_eq!(index.find_name(name), None, "{name}");
        }

        for text in [
            "127.0.0.1 localhost\n",
            "<html>\n<body>Not found</body>\n",
            "203.0.113.5 printer.example\n",
            "||evil.example^\n",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn refuses_a_page_that_is_not_a_list() {
        for id in ["dshield", "cins", "hagezi"] {
            for text in ["", "# only a comment\n", "<html>\n<body>Not found</body>\n"] {
                assert!(parse(id, text).is_err(), "{id} {text}");
            }
        }
        // A whole top level domain.
        assert!(parse("hagezi", "com\n").is_err());
    }
}
