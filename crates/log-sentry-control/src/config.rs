use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use log_sentry_detection::{Format, Network, known_lists};
use serde::{Deserialize, Deserializer, de};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read the control settings in {path}")]
    Read { path: PathBuf, source: io::Error },
    #[error("the control settings are not valid: {0}")]
    Parse(#[from] yaml_serde::Error),
    #[error("the control settings are not valid: {0}")]
    Invalid(String),
}

/// What the user wants, from a YAML file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    /// The ids of the lists that would block.
    pub lists: BTreeSet<String>,
    #[serde(default)]
    pub position: Position,
    /// By the name of the zone. Other zones are left alone.
    pub zones: BTreeMap<String, ZoneConfig>,
    /// Never blocked, in any zone.
    #[serde(default)]
    pub safe: Vec<Safe>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Records what would be blocked, and has no rules on the firewall.
    #[default]
    Audit,
    /// Also blocks.
    Block,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    #[serde(default = "both")]
    pub directions: BTreeSet<Direction>,
    /// Instead of the one for all zones.
    pub position: Option<Position>,
    #[serde(default)]
    pub safe: Vec<Safe>,
}

fn both() -> BTreeSet<Direction> {
    [Direction::Outgoing, Direction::Incoming].into()
}

/// Seen from the home network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outgoing => "outgoing",
            Self::Incoming => "incoming",
        }
    }
}

/// Where the rules of log-sentry go among the user's own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Position {
    /// Before all of them.
    #[default]
    Before,
    /// After all of them, but before those of the firewall itself.
    After,
    /// Just before the first of them that has this number or a higher one.
    At(i64),
}

impl<'de> Deserialize<'de> for Position {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Text {
            Number(i64),
            Word(String),
        }
        match Text::deserialize(deserializer) {
            Ok(Text::Number(id)) if id >= 0 => Ok(Self::At(id)),
            Ok(Text::Word(word)) if word == "before" => Ok(Self::Before),
            Ok(Text::Word(word)) if word == "after" => Ok(Self::After),
            _ => Err(de::Error::custom(
                "a position is \"before\", \"after\" or the ID of a rule, such as 10005",
            )),
        }
    }
}

/// Something that must never be blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Safe {
    Network(Network),
    /// Only this name, not the names under it.
    Domain(String),
}

impl Safe {
    pub fn contains(&self, address: IpAddr) -> bool {
        matches!(self, Self::Network(network) if network.contains(address))
    }

    fn parse(text: &str) -> Option<Self> {
        if let Some(network) = Network::parse(text) {
            return Some(Self::Network(network));
        }
        let name = text.trim_end_matches('.').to_ascii_lowercase();
        let label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        // The last part of a name is never a number, so this finds mistakes
        // in addresses.
        let last = name.rsplit('.').next().unwrap_or_default();
        let number = last.bytes().all(|byte| byte.is_ascii_digit());
        (name.len() <= 253 && !number && name.contains('.') && name.split('.').all(label))
            .then_some(Self::Domain(name))
    }
}

impl<'de> Deserialize<'de> for Safe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(text.trim()).ok_or_else(|| {
            de::Error::custom(format!(
                "\"{text}\" is not an address, a network such as 192.0.2.0/24, or a full domain \
                 name without a wildcard"
            ))
        })
    }
}

impl Config {
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = yaml_serde::from_str(text)?;
        config.check().map_err(ConfigError::Invalid)?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        let known = known_lists();
        for id in &self.lists {
            match known.iter().find(|list| list.id == *id) {
                None => {
                    let ids: Vec<&str> = known
                        .iter()
                        .filter(|list| list.format != Format::Domains)
                        .map(|list| list.id.as_str())
                        .collect();
                    let ids = ids.join(", ");
                    return Err(format!(
                        "there is no list called {id}, the names are: {ids}"
                    ));
                }
                Some(list) if list.format == Format::Domains => {
                    return Err(format!(
                        "the list {id} has domains. Block those in Pi-hole, because a firewall \
                         only sees addresses"
                    ));
                }
                Some(list) if list.port.is_some() && self.mode == Mode::Block => {
                    return Err(format!(
                        "the list {id} is only about one port, and log-sentry can only block an \
                         address on all ports. Use it in audit mode only"
                    ));
                }
                Some(_) => {}
            }
        }
        if self.lists.is_empty() {
            return Err("choose at least one list".into());
        }
        if self.zones.is_empty() {
            return Err("choose at least one zone".into());
        }
        Ok(())
    }

    /// The names that must never be blocked, in all zones together.
    pub fn safe_domains(&self) -> BTreeSet<&str> {
        let zones = self.zones.values().flat_map(|zone| &zone.safe);
        self.safe
            .iter()
            .chain(zones)
            .filter_map(|safe| match safe {
                Safe::Domain(name) => Some(name.as_str()),
                Safe::Network(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn reads_the_example() {
        let config = Config::parse(include_str!("../../../control.example.yaml")).unwrap();
        assert_eq!(config.mode, Mode::Audit);
        assert_eq!(config.position, Position::Before);
        assert!(config.zones.contains_key("Internal"));
    }

    #[test]
    fn reads_every_setting() {
        let config = Config::parse(
            "lists: [firehol]\nposition: 10005\nsafe: [Example.com]\nzones:\n  IoT:\n    \
             directions: [outgoing]\n    position: after\n    safe: [192.0.2.0/24, '2001:db8::1']",
        )
        .unwrap();
        assert_eq!(config.position, Position::At(10_005));
        assert_eq!(config.safe, [Safe::Domain("example.com".into())]);
        let zone = &config.zones["IoT"];
        assert_eq!(zone.position, Some(Position::After));
        assert_eq!(zone.directions, [Direction::Outgoing].into());
        assert!(zone.safe[0].contains("192.0.2.9".parse().unwrap()));
    }

    #[test]
    fn explains_mistakes() {
        let zones = "zones: {Internal: {}}";
        for (text, expected) in [
            (
                "mode: block\nlists: [hagezi-dns-addresses]",
                "audit mode only",
            ),
            ("lists: [fire]", "no list called fire"),
            ("lists: [hagezi]", "Pi-hole"),
            ("lists: []", "at least one list"),
            ("lists: [firehol]\nposition: first", "a position is"),
            ("lists: [firehol]\nsafe: ['*.example.com']", "wildcard"),
            ("lists: [firehol]\nsafe: [192.0.2.300]", "not an address"),
            ("lists: [firehol]\nsafe: [192.0.2.1/24]", "not an address"),
            ("lists: [firehol]\nsave: []", "unknown field"),
        ] {
            let error = error(&format!("{text}\n{zones}"));
            assert!(error.contains(expected), "{text}: {error}");
        }
        assert!(error("lists: [firehol]\nzones: {}").contains("at least one zone"));
    }
}
