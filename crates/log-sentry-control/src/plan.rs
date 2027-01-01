use crate::{Action, Config, Direction, Layout, Position, Rule};

/// Where a rule of log-sentry would go, for one zone and direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place<'a> {
    pub zone: &'a str,
    pub direction: Direction,
    /// The user's own rules that are checked before it, in order.
    pub before: Vec<&'a Rule>,
    /// The user's own rules that are checked after it, in order.
    pub after: Vec<&'a Rule>,
    /// Whether the firewall logs any connection that it allows here. Without
    /// that, nothing can be found.
    pub logs_allowed: bool,
}

impl<'a> Place<'a> {
    /// The rules that let connections through before log-sentry's rule could
    /// block them.
    pub fn bypasses(&self) -> impl Iterator<Item = &'a Rule> {
        let allows = |rule: &&Rule| rule.enabled && rule.action == Action::Allow;
        self.before.iter().copied().filter(allows)
    }
}

/// Where the rules would go. Zones that the firewall does not have are left out.
pub fn plan<'a>(config: &'a Config, layout: &'a Layout) -> Vec<Place<'a>> {
    let mut places = Vec::new();
    for (name, zone) in &config.zones {
        if layout.zone(name).is_none() {
            continue;
        }
        for &direction in &zone.directions {
            let pair = match direction {
                Direction::Outgoing => (name.as_str(), layout.internet.as_str()),
                Direction::Incoming => (layout.internet.as_str(), name.as_str()),
            };
            let rules = || {
                layout
                    .rules
                    .iter()
                    .filter(move |rule| (rule.from.as_str(), rule.to.as_str()) == pair)
            };
            let mut custom: Vec<&Rule> = rules().filter(|rule| rule.custom).collect();
            custom.sort_by_key(|rule| rule.index);
            let at = match zone.position.unwrap_or(config.position) {
                Position::Before => 0,
                Position::After => custom.len(),
                Position::At(id) => custom.partition_point(|rule| {
                    // As if the rules of log-sentry were not there.
                    let own = rules().filter(|own| own.managed && own.index < rule.index);
                    rule.index - i64::try_from(own.count()).unwrap_or(0) < id
                }),
            };
            let after = custom.split_off(at);
            places.push(Place {
                zone: name,
                direction,
                before: custom,
                after,
                logs_allowed: rules()
                    .any(|rule| rule.enabled && rule.logs && rule.action == Action::Allow),
            });
        }
    }
    places
}

/// The zones in the settings that the firewall does not have.
pub fn unknown_zones<'a>(config: &'a Config, layout: &Layout) -> Vec<&'a str> {
    let names = config.zones.keys().map(String::as_str);
    names.filter(|name| layout.zone(name).is_none()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Zone;

    #[test]
    fn a_starting_id_does_not_count_the_rules_of_log_sentry() {
        let config =
            Config::parse("lists: [firehol]\nposition: 10001\nzones: {Internal: {}}").unwrap();
        let rule = |index, managed: bool| Rule {
            index,
            name: index.to_string(),
            from: "Internal".into(),
            to: "External".into(),
            custom: !managed,
            managed,
            action: Action::Allow,
            enabled: true,
            logs: false,
        };
        let layout = Layout {
            internet: "External".into(),
            zones: vec![Zone {
                name: "Internal".into(),
                networks: vec![],
            }],
            rules: vec![rule(10_000, false), rule(10_001, true), rule(10_002, false)],
            ..Layout::default()
        };
        let places = plan(&config, &layout);
        assert_eq!(places[0].before, [&layout.rules[0]]);
        assert_eq!(places[0].after, [&layout.rules[2]]);
    }

    #[test]
    fn finds_the_place_among_the_custom_rules() {
        let rule = |index, custom, action| Rule {
            index,
            name: index.to_string(),
            from: "Internal".into(),
            to: "External".into(),
            custom,
            managed: false,
            action,
            enabled: true,
            logs: index == 30_000,
        };
        let layout = Layout {
            internet: "External".into(),
            zones: vec![Zone {
                name: "Internal".into(),
                networks: vec![],
            }],
            rules: vec![
                rule(30_000, false, Action::Allow),
                rule(10_002, true, Action::Block),
                rule(10_000, true, Action::Allow),
            ],
            ..Layout::default()
        };
        for (position, before, bypasses) in [
            ("before", vec![], 0),
            ("after", vec![10_000, 10_002], 1),
            ("10000", vec![], 0),
            ("10001", vec![10_000], 1),
            ("10002", vec![10_000], 1),
            ("20000", vec![10_000, 10_002], 1),
        ] {
            let config = Config::parse(&format!(
                "lists: [firehol]\nposition: {position}\nzones: {{Internal: {{}}, Other: {{}}}}"
            ))
            .unwrap();
            assert_eq!(unknown_zones(&config, &layout), ["Other"]);
            let places = plan(&config, &layout);
            assert_eq!(places.len(), 2);
            let outgoing = &places[0];
            let found: Vec<i64> = outgoing.before.iter().map(|rule| rule.index).collect();
            assert_eq!(found, before, "{position}");
            assert_eq!(outgoing.before.len() + outgoing.after.len(), 2);
            assert_eq!(outgoing.bypasses().count(), bypasses, "{position}");
            assert!(outgoing.logs_allowed);
            assert!(!places[1].logs_allowed);
        }
    }
}
