use std::net::Ipv4Addr;

use log_sentry_detection::{Activity, Counted, Origin, ReplayLogs, Rule, RuleStatus, Trigger};

use crate::dns::record_type;

/// The most lookups or connections for one rule.
const MAX_TIMES: u64 = 1200;
/// How far to go over the limit of a rule, in case a few get lost.
const EXTRA_PERCENT: u64 = 5;
const EXTRA: u64 = 3;
/// Reserved for documentation, so nothing answers there. See RFC 5737. The
/// lists of known bad addresses leave its network out.
const NOWHERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
/// Nothing usually listens on these ports.
const FIRST_PORT: u16 = 47_001;

/// What the traffic may do besides lookups.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// An address that the firewall blocks for this computer.
    pub blocked: Option<Ipv4Addr>,
    /// Whether to send DNS to an address on the internet where nothing is.
    pub outside: bool,
    /// Test only these rules, by id. All of them if empty.
    pub only: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Look up a name this many times, within a minute if more than once.
    Lookups {
        name: String,
        record: String,
        number: u16,
        times: u64,
        stays_local: bool,
    },
    /// Try to connect to each address and port.
    Connections { targets: Vec<(Ipv4Addr, u16)> },
    /// Send DNS lookups to an address where nothing is, within a minute.
    OutsideDns { target: Ipv4Addr, times: u64 },
    /// Nothing is sent, for this reason.
    Skip(String),
    /// Nothing is sent, because the rule cannot react.
    Broken(String),
}

impl Step {
    /// How many packets it sends that can end up in a log.
    pub fn times(&self) -> u64 {
        match self {
            Self::Lookups { times, .. } | Self::OutsideDns { times, .. } => *times,
            Self::Connections { targets } => u64::try_from(targets.len()).unwrap_or(u64::MAX),
            Self::Skip(_) | Self::Broken(_) => 0,
        }
    }
}

/// A rule and how to test it.
#[derive(Debug, Clone)]
pub struct Test {
    pub rule: Rule,
    pub step: Step,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub tests: Vec<Test>,
}

impl Plan {
    pub(crate) fn new(
        module: &dyn ReplayLogs,
        rules: Vec<(Rule, RuleStatus)>,
        options: &Options,
    ) -> Self {
        let tests = rules
            .into_iter()
            .filter(|(rule, _)| options.only.is_empty() || options.only.contains(&rule.id))
            .map(|(rule, status)| Test {
                step: step(module, &rule, status, options),
                rule,
            })
            .collect();
        Self { tests }
    }

    pub fn times(&self) -> u64 {
        self.tests.iter().map(|test| test.step.times()).sum()
    }
}

fn step(module: &dyn ReplayLogs, rule: &Rule, status: RuleStatus, options: &Options) -> Step {
    if module.schedules(rule) {
        let store = module.name();
        match status {
            RuleStatus::Running => {}
            RuleStatus::TurnedOff => {
                return Step::Skip(format!("its pipeline is turned off in {store}"));
            }
            RuleStatus::Missing => {
                return Step::Broken(format!("its pipeline is not in {store}"));
            }
            RuleStatus::Different => {
                return Step::Broken(format!(
                    "its pipeline in {store} is not the one that log-sentry installed"
                ));
            }
        }
    }
    if rule.origin != Origin::Sigma {
        return Step::Skip(
            "Microsoft's rules run once an hour or a day, and most need traffic from the \
             internet. See what they stored with --past"
                .into(),
        );
    }
    module
        .trigger(rule)
        .and_then(|trigger| from_trigger(trigger, options))
        .unwrap_or_else(Step::Skip)
}

fn from_trigger(trigger: Trigger, options: &Options) -> Result<Step, String> {
    let times = trigger.count.map_or(1, |count| {
        count.more_than + EXTRA + count.more_than * EXTRA_PERCENT / 100
    });
    if times > MAX_TIMES {
        return Err(format!("it would need {times} log lines"));
    }
    let counted = trigger.count.map(|count| count.what);
    let stays_local = trigger.activity.stays_local();
    match trigger.activity {
        Activity::Lookup { name, record } => {
            if counted.is_some_and(|what| what != Counted::Times) {
                return Err("it counts something that cannot be tested".into());
            }
            let number = record_type(&record)
                .ok_or_else(|| format!("it looks for the record type {record}"))?;
            Ok(Step::Lookups {
                name,
                record,
                number,
                times,
                stays_local,
            })
        }
        Activity::Connection {
            source: Some(_), ..
        }
        | Activity::Connection {
            target: Some(_), ..
        } => Err("it would need contact with a criminal's server".into()),
        Activity::Connection {
            port,
            blocked: true,
            ..
        } => {
            let Some(address) = options.blocked else {
                return Err(
                    "it needs connections that your firewall blocks, see --blocked-address".into(),
                );
            };
            connections(address, port, counted, times)
        }
        Activity::Connection { port: Some(53), .. } => {
            if !options.outside {
                return Err(format!(
                    "it would add {times} firewall log lines, see --outside-dns"
                ));
            }
            Ok(Step::OutsideDns {
                target: NOWHERE,
                times,
            })
        }
        Activity::Connection { .. } => Err("there is no harmless traffic for it".into()),
    }
}

/// Different ports or addresses, if the rule counts those.
fn connections(
    address: Ipv4Addr,
    port: Option<u16>,
    counted: Option<Counted>,
    times: u64,
) -> Result<Step, String> {
    let too_many = || format!("it would need {times} different targets");
    let number = u8::try_from(times).map_err(|_| too_many())?;
    let port_of = |index: u8| FIRST_PORT + u16::from(index);
    let [a, b, c, last] = address.octets();
    let targets = match counted {
        Some(Counted::Targets) => {
            // The addresses after it, and from the start of its network again.
            // The first and the last address of a network are special.
            let others = (last..=254).chain(1..last).take(number.into());
            let port = port.unwrap_or(FIRST_PORT);
            others
                .map(|last| (Ipv4Addr::new(a, b, c, last), port))
                .collect::<Vec<_>>()
        }
        Some(Counted::Ports) if port.is_some() => return Err("it cannot match".into()),
        _ => (0..number)
            .map(|index| (address, port.unwrap_or_else(|| port_of(index))))
            .collect(),
    };
    if targets.len() < usize::from(number) {
        return Err(too_many());
    }
    Ok(Step::Connections { targets })
}

#[cfg(test)]
mod tests {
    use log_sentry_detection::Count;

    use super::*;

    fn counting(activity: Activity, what: Counted, more_than: u64) -> Trigger {
        Trigger {
            activity,
            count: Some(Count {
                what,
                more_than,
                minutes: 1,
            }),
        }
    }

    fn connection(port: Option<u16>, blocked: bool) -> Activity {
        Activity::Connection {
            source: None,
            target: None,
            port,
            blocked,
        }
    }

    #[test]
    fn sends_a_little_more_than_the_limit() {
        let lookup = Activity::Lookup {
            name: "a.test".into(),
            record: "A".into(),
        };
        let step = from_trigger(
            counting(lookup.clone(), Counted::Times, 1000),
            &Options::default(),
        );
        assert_eq!(step.unwrap().times(), 1053);
        let step = from_trigger(counting(lookup, Counted::Times, 5000), &Options::default());
        assert!(step.is_err());
    }

    #[test]
    fn never_contacts_an_address_from_a_rule() {
        let options = Options {
            blocked: Some(Ipv4Addr::new(10, 0, 0, 1)),
            outside: true,
            only: Vec::new(),
        };
        for (source, target) in [(Some("203.0.113.9"), None), (None, Some("203.0.113.9"))] {
            let activity = Activity::Connection {
                source: source.map(Into::into),
                target: target.map(Into::into),
                port: None,
                blocked: false,
            };
            let trigger = Trigger {
                activity,
                count: None,
            };
            assert!(from_trigger(trigger, &options).is_err());
        }
    }

    #[test]
    fn firewall_tests_need_a_setting() {
        let blocked = counting(connection(None, true), Counted::Targets, 10);
        let outside = counting(connection(Some(53), false), Counted::Times, 1000);
        for trigger in [&blocked, &outside] {
            assert!(from_trigger(trigger.clone(), &Options::default()).is_err());
        }
        let options = Options {
            blocked: Some(Ipv4Addr::new(10, 0, 0, 250)),
            outside: true,
            only: Vec::new(),
        };
        let Step::Connections { targets } = from_trigger(blocked, &options).unwrap() else {
            panic!("no connections");
        };
        let last: Vec<u8> = targets.iter().map(|(ip, _)| ip.octets()[3]).collect();
        assert_eq!(last, [250, 251, 252, 253, 254, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(from_trigger(outside, &options).unwrap().times(), 1053);

        let ports = counting(connection(None, true), Counted::Ports, 10);
        let Step::Connections { targets } = from_trigger(ports, &options).unwrap() else {
            panic!("no connections");
        };
        assert_eq!((targets.len(), targets[10].1), (13, 47_011));
    }
}
