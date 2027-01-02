//! Works out which activity an installed rule should react to.
//!
//! It reads the SQL that OpenObserve runs, not the original rule, so that a
//! test covers what is really installed.

use std::collections::BTreeMap;

use log_sentry_detection::{Activity, Count, Counted, Origin, Rule, Trigger};

use crate::sigma::{ANSWER_END, LOOKUP_ENDS, Stream};

/// Names under `.test` are never on the internet.
const TEST_NAME: &str = "log-sentry-replay.test";
/// The most ways to match a rule that are looked at.
const MAX_WAYS: usize = 2000;
const MAX_DEPTH: usize = 50;
const MINUTE: u32 = 60 * 1_000_000;

/// Finds activity that matches a Sigma rule, or says why there is none.
pub fn trigger(rule: &Rule) -> Result<Trigger, String> {
    if rule.origin != Origin::Sigma {
        return Err("only the search of a Sigma rule can be read".into());
    }
    if rule.search.contains(ANSWER_END) {
        return Err("needs a DNS server that gives a harmful answer".into());
    }
    let Search {
        stream,
        condition,
        rest: parser,
    } = read(&rule.search)?;
    let count = parser.count(rule)?;

    let ways = ways(&condition)?;
    let mut found: Vec<Activity> = ways
        .iter()
        .filter_map(|way| values(way, stream))
        .filter(|values| condition.matches(values))
        .filter_map(|values| activity(stream, &values))
        .collect();
    // A lookup that stays at home is better than one that goes out.
    found.sort_by_key(|activity| !activity.stays_local());
    let activity = found
        .into_iter()
        .next()
        .ok_or("no activity was found that it matches")?;
    Ok(Trigger { activity, count })
}

/// The search of a Sigma rule, taken apart.
pub(crate) struct Search {
    pub(crate) stream: Stream,
    pub(crate) condition: Condition,
    rest: Parser,
}

impl Search {
    /// Whether the rule only looks at single lookups, and does not count them.
    pub(crate) fn is_about_one_lookup(&self) -> bool {
        let rest = self.rest.tokens.get(self.rest.position..);
        self.stream == Stream::Pihole
            && tokens("GROUP BY client, domain, qtype").is_ok_and(|end| rest == Some(&end))
    }
}

/// Reads the condition of a Sigma rule from its search.
pub(crate) fn read(search: &str) -> Result<Search, String> {
    let firewall = format!("FROM {} AND ", Stream::Unifi.source());
    let (stream, rest) = LOOKUP_ENDS
        .into_iter()
        .map(|end| (Stream::Pihole, end))
        .chain([(Stream::Unifi, firewall.as_str())])
        .find_map(|(stream, end)| {
            let (_, rest) = search.split_once(end)?;
            Some((stream, rest))
        })
        .ok_or("its search has an unknown form")?;
    let mut parser = Parser {
        tokens: tokens(rest)?,
        position: 0,
    };
    let condition = parser.primary(0)?;
    Ok(Search {
        stream,
        condition,
        rest: parser,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    Word(String),
    Text(String),
    Symbol(char),
}

pub(crate) fn tokens(sql: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut characters = sql.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\'' {
            // In a string such as E'a\\b', a backslash is written twice.
            let escaped = tokens.last() == Some(&Token::Word("E".into()));
            if escaped {
                tokens.pop();
            }
            let mut text = String::new();
            loop {
                match characters.next() {
                    Some('\'') if characters.next_if_eq(&'\'').is_some() => text.push('\''),
                    Some('\'') => break,
                    Some('\\') if escaped => match characters.next() {
                        Some('\\') => text.push('\\'),
                        _ => return Err("its search has text that cannot be read".into()),
                    },
                    Some(other) => text.push(other),
                    None => return Err("its search is not complete".into()),
                }
            }
            tokens.push(Token::Text(text));
        } else if is_word(character) {
            let mut word = String::from(character);
            while let Some(next) = characters.next_if(|next| is_word(*next)) {
                word.push(next);
            }
            tokens.push(Token::Word(word));
        } else if !character.is_whitespace() {
            tokens.push(Token::Symbol(character));
        }
    }
    Ok(tokens)
}

fn is_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// A condition on one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Condition {
    All(Vec<Self>),
    Any(Vec<Self>),
    Not(Box<Self>),
    Like { column: String, pattern: String },
    Equals { column: String, value: String },
}

type Values = BTreeMap<String, String>;

impl Condition {
    fn matches(&self, values: &Values) -> bool {
        match self {
            Self::All(parts) => parts.iter().all(|part| part.matches(values)),
            Self::Any(parts) => parts.iter().any(|part| part.matches(values)),
            Self::Not(part) => !part.matches(values),
            Self::Like { column, pattern } => values
                .get(column)
                .is_some_and(|value| like(&pieces(pattern), &value.to_lowercase())),
            Self::Equals { column, value } => values.get(column) == Some(value),
        }
    }
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.position).cloned();
        self.position += 1;
        token
    }

    /// Takes the next word if it is this one.
    fn word(&mut self, expected: &str) -> bool {
        let found = matches!(self.tokens.get(self.position),
            Some(Token::Word(word)) if word.eq_ignore_ascii_case(expected));
        self.position += usize::from(found);
        found
    }

    fn symbol(&mut self, expected: char) -> bool {
        let found = self.tokens.get(self.position) == Some(&Token::Symbol(expected));
        self.position += usize::from(found);
        found
    }

    fn any(&mut self, depth: usize) -> Result<Condition, String> {
        let mut parts = vec![self.all(depth)?];
        while self.word("OR") {
            parts.push(self.all(depth)?);
        }
        Ok(match parts.pop() {
            Some(only) if parts.is_empty() => only,
            last => {
                parts.extend(last);
                Condition::Any(parts)
            }
        })
    }

    fn all(&mut self, depth: usize) -> Result<Condition, String> {
        let mut parts = vec![self.primary(depth)?];
        while self.word("AND") {
            parts.push(self.primary(depth)?);
        }
        Ok(match parts.pop() {
            Some(only) if parts.is_empty() => only,
            last => {
                parts.extend(last);
                Condition::All(parts)
            }
        })
    }

    fn primary(&mut self, depth: usize) -> Result<Condition, String> {
        let unknown = || "its search has a condition that cannot be read".to_owned();
        if depth > MAX_DEPTH {
            return Err(unknown());
        }
        let condition = if self.word("NOT") {
            Condition::Not(Box::new(self.primary(depth + 1)?))
        } else if self.symbol('(') {
            let inner = self.any(depth + 1)?;
            if !self.symbol(')') {
                return Err(unknown());
            }
            inner
        } else {
            let Some(Token::Word(column)) = self.next() else {
                return Err(unknown());
            };
            if self.word("ILIKE") {
                match self.next() {
                    Some(Token::Text(pattern)) => Condition::Like { column, pattern },
                    _ => return Err(unknown()),
                }
            } else if self.symbol('=') {
                match self.next() {
                    Some(Token::Text(value) | Token::Word(value)) => {
                        Condition::Equals { column, value }
                    }
                    _ => return Err(unknown()),
                }
            } else {
                return Err(unknown());
            }
        };
        if self.word("IS") {
            if self.word("NOT") && self.word("TRUE") {
                return Ok(Condition::Not(Box::new(condition)));
            }
            return Err(unknown());
        }
        Ok(condition)
    }

    /// Reads what follows the condition: the groups, and the limit of a rule
    /// that counts.
    fn count(&self, rule: &Rule) -> Result<Option<Count>, String> {
        let rest = self.tokens.get(self.position..).unwrap_or_default();
        let limit = rest.windows(3).find_map(|part| match part {
            [Token::Word(name), Token::Symbol('>'), Token::Word(number)] if name == "counted" => {
                number.parse().ok()
            }
            _ => None,
        });
        let Some(more_than) = limit else {
            return Ok(None);
        };
        // A short time is counted in parts, see `counting_sql`.
        let part = rest.windows(3).find_map(|part| match part {
            [Token::Word(name), Token::Symbol('/'), Token::Word(length)]
                if name == "_timestamp" =>
            {
                length.parse::<u32>().ok()
            }
            _ => None,
        });
        let counts = |what: &str| rule.search.contains(&format!("{what} AS counted"));
        let what = if counts("count(*)") {
            Counted::Times
        } else if counts("count(DISTINCT dst_ip)") {
            Counted::Targets
        } else if counts("count(DISTINCT dst_port)") {
            Counted::Ports
        } else {
            return Err("it counts something that cannot be tested".into());
        };
        Ok(Some(Count {
            what,
            more_than,
            minutes: part.map_or(rule.period_minutes, |length| length / MINUTE),
        }))
    }
}

/// The patterns that a value has to match, by column.
type Way = BTreeMap<String, Vec<String>>;

/// The different ways to match a condition.
fn ways(condition: &Condition) -> Result<Vec<Way>, String> {
    let found = match condition {
        // Whether it really does not match is checked at the end.
        Condition::Not(_) => vec![Way::new()],
        Condition::Like { column, pattern } => {
            vec![Way::from([(column.clone(), vec![pattern.clone()])])]
        }
        Condition::Equals { column, value } => {
            let exact = value
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            vec![Way::from([(column.clone(), vec![exact])])]
        }
        Condition::Any(parts) => {
            let mut all = Vec::new();
            for part in parts {
                all.extend(ways(part)?);
            }
            all
        }
        Condition::All(parts) => {
            let mut all = vec![Way::new()];
            for part in parts {
                let more = ways(part)?;
                if all.len() * more.len() > MAX_WAYS {
                    return Err("there are too many ways to match it".into());
                }
                all = all
                    .iter()
                    .flat_map(|left| {
                        more.iter().map(|right| {
                            let mut both = left.clone();
                            for (column, patterns) in right {
                                let known = both.entry(column.clone()).or_default();
                                known.extend(patterns.iter().cloned());
                            }
                            both
                        })
                    })
                    .collect();
            }
            all
        }
    };
    if found.len() > MAX_WAYS {
        return Err("there are too many ways to match it".into());
    }
    Ok(found)
}

/// Makes a value for each column. It can be wrong if the patterns conflict, so
/// it has to be checked.
fn values(way: &Way, stream: Stream) -> Option<Values> {
    let mut values = Values::new();
    for (column, patterns) in way {
        let value = if column == "domain" {
            name(patterns)?
        } else {
            let text = |pattern: &String| {
                pieces(pattern)
                    .into_iter()
                    .filter_map(|piece| match piece {
                        Piece::Is(character) => Some(character),
                        Piece::One | Piece::Many => None,
                    })
                    .collect::<String>()
            };
            patterns.first().map(text)?
        };
        values.insert(column.clone(), value);
    }
    if stream == Stream::Pihole {
        values
            .entry("domain".into())
            .or_insert_with(|| TEST_NAME.into());
        let record = values.entry("qtype".into()).or_insert_with(|| "A".into());
        *record = record.to_ascii_uppercase();
    }
    Some(values)
}

/// A domain name for the patterns, under `.test` if they allow it.
fn name(patterns: &[String]) -> Option<String> {
    let mut parts: Vec<(u8, bool, String)> = Vec::new();
    for pattern in patterns {
        let pieces = pieces(pattern);
        let open_start = pieces.first() == Some(&Piece::Many);
        let open_end = pieces.last() == Some(&Piece::Many);
        let text: String = pieces
            .iter()
            .filter_map(|piece| match piece {
                Piece::Is(character) => Some(*character),
                Piece::One => Some('x'),
                Piece::Many => None,
            })
            .collect();
        let place = match (open_start, open_end) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        };
        parts.push((place, open_end, text));
    }
    parts.sort_by_key(|(place, ..)| *place);
    let open_end = parts.iter().all(|(_, open_end, _)| *open_end);
    let mut name: String = parts.into_iter().map(|(_, _, text)| text).collect();
    if name.starts_with('.') || name.starts_with('=') {
        name.insert_str(0, "log-sentry-replay");
    }
    if open_end {
        if !name.is_empty() && !name.ends_with('.') {
            name.push('.');
        }
        name.push_str(TEST_NAME);
    }
    let name = name.to_ascii_lowercase();
    let valid = name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len()) && label.bytes().all(|byte| byte.is_ascii_graphic())
        });
    valid.then_some(name)
}

fn activity(stream: Stream, values: &Values) -> Option<Activity> {
    Some(match stream {
        Stream::Pihole => Activity::Lookup {
            name: values.get("domain")?.clone(),
            record: values.get("qtype")?.clone(),
        },
        Stream::Unifi => Activity::Connection {
            source: values.get("src_ip").cloned(),
            target: values.get("dst_ip").cloned(),
            port: match values.get("dst_port") {
                Some(port) => Some(port.parse().ok()?),
                None => None,
            },
            blocked: values
                .get("action")
                .is_some_and(|action| action.eq_ignore_ascii_case("denied")),
        },
    })
}

/// A part of a `LIKE` pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Piece {
    Is(char),
    One,
    Many,
}

pub(crate) fn pieces(pattern: &str) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut characters = pattern.chars();
    while let Some(character) = characters.next() {
        pieces.push(match character {
            '%' => Piece::Many,
            '_' => Piece::One,
            '\\' => Piece::Is(characters.next().unwrap_or('\\')),
            other => Piece::Is(other),
        });
    }
    pieces
}

/// Whether `text`, in lower case, matches the pattern in any case.
fn like(pattern: &[Piece], text: &str) -> bool {
    // Holds whether the pattern so far matches the first n characters.
    let text: Vec<char> = text.chars().collect();
    let mut reached = vec![false; text.len() + 1];
    if let Some(first) = reached.first_mut() {
        *first = true;
    }
    for piece in pattern {
        let mut next = vec![false; reached.len()];
        let mut before = false;
        for (index, slot) in next.iter_mut().enumerate() {
            let here = reached.get(index).copied().unwrap_or(false);
            let previous = index
                .checked_sub(1)
                .and_then(|index| Some((*reached.get(index)?, *text.get(index)?)));
            *slot = match piece {
                Piece::Many => before || here,
                Piece::One => previous.is_some_and(|(reached, _)| reached),
                Piece::Is(wanted) => previous.is_some_and(|(reached, character)| {
                    reached && wanted.to_lowercase().eq(std::iter::once(character))
                }),
            };
            before = *slot;
        }
        reached = next;
    }
    reached.last() == Some(&true)
}

#[cfg(test)]
mod tests {
    use log_sentry_detection::{Archive, Level, RuleFile, convert};

    use super::*;
    use crate::SqlConverter;

    /// Converts a made-up rule and works out what triggers it.
    fn of(category: &str, detection: &str) -> Result<Trigger, String> {
        let text = format!(
            "title: A rule AND ('x')\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n\
             logsource:\n    category: {category}\ndetection:\n{detection}\nlevel: high\n"
        );
        let files = vec![RuleFile {
            path: "rules/a.yml".into(),
            text,
        }];
        let archive = Archive {
            commit: String::new(),
            files,
        };
        let conversion = convert(&archive, &SqlConverter::new().unwrap());
        let rule = conversion.rules.first();
        trigger(rule.unwrap_or_else(|| panic!("{:?}", conversion.skipped)))
    }

    fn lookup(selection: &str) -> String {
        let text = format!("    a:\n        {selection}\n    condition: a");
        match of("dns", &text).unwrap().activity {
            Activity::Lookup { name, .. } => name,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn makes_a_name_that_stays_at_home_if_it_can() {
        for (selection, expected) in [
            ("query: Evil.example", "evil.example"),
            ("query: [evil.example, evil.test]", "evil.test"),
            (
                "query|contains: evil.example",
                "evil.example.log-sentry-replay.test",
            ),
            (
                "query|endswith: .evil.example",
                "log-sentry-replay.evil.example",
            ),
            (
                "query|endswith: [.evil.example, .onion]",
                "log-sentry-replay.onion",
            ),
            (
                "query|startswith: aaa.stage.",
                "aaa.stage.log-sentry-replay.test",
            ),
            (
                "query|contains: '==.'",
                "log-sentry-replay==.log-sentry-replay.test",
            ),
            (
                "query|contains|all: [One, two]",
                "onetwo.log-sentry-replay.test",
            ),
            ("query|contains: a_b%c", "a_b%c.log-sentry-replay.test"),
        ] {
            assert_eq!(lookup(selection), expected, "{selection}");
        }
    }

    #[test]
    fn respects_exceptions() {
        let text = "    a:\n        query: [evil.test, other.example]\n    \
                    b:\n        query|contains: evil\n    condition: a and not b";
        assert_eq!(
            of("dns", text).unwrap().activity,
            Activity::Lookup {
                name: "other.example".into(),
                record: "A".into()
            }
        );
        let text = "    a:\n        query: evil.test\n    \
                    b:\n        query|contains: evil\n    condition: a and not b";
        assert!(of("dns", text).is_err());
    }

    #[test]
    fn reads_what_a_rule_counts() {
        let text = "    a:\n        record_type: 'NULL'\n    timeframe: 1m\n    \
                    condition: a | count() by src_ip > 50";
        assert_eq!(
            of("dns", text).unwrap(),
            Trigger {
                activity: Activity::Lookup {
                    name: TEST_NAME.into(),
                    record: "NULL".into()
                },
                count: Some(Count {
                    what: Counted::Times,
                    more_than: 50,
                    minutes: 1
                }),
            }
        );
        let text = "    a:\n        action: denied\n    timeframe: 24h\n    \
                    condition: a | count(dst_port) by src_ip > 10";
        assert_eq!(
            of("firewall", text).unwrap(),
            Trigger {
                activity: Activity::Connection {
                    source: None,
                    target: None,
                    port: None,
                    blocked: true
                },
                count: Some(Count {
                    what: Counted::Ports,
                    more_than: 10,
                    minutes: 1440
                }),
            }
        );
    }

    #[test]
    fn reads_the_address_of_a_connection() {
        let text = "    a:\n        dst_ip: 203.0.113.9\n    condition: a";
        assert_eq!(
            of("firewall", text).unwrap().activity,
            Activity::Connection {
                source: None,
                target: Some("203.0.113.9".into()),
                port: None,
                blocked: false
            }
        );
    }

    /// A test of the rule is a lookup in Pi-hole, whichever logs it reads.
    #[test]
    fn reads_a_rule_that_also_looks_at_unbound() {
        let search = |converter: &SqlConverter| {
            let text = "title: T\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n\
                        author: A\nlevel: high\nlogsource:\n    category: dns\ndetection:\n    \
                        a:\n        query|endswith: '.bad.example'\n    condition: a\n";
            let archive = Archive {
                commit: "c".into(),
                files: vec![RuleFile {
                    path: "rules/1.yml".into(),
                    text: text.into(),
                }],
            };
            convert(&archive, converter).rules.remove(0)
        };
        let converter = SqlConverter::new().unwrap();
        let alone = search(&converter);
        let both = search(&converter.with_unbound(&["192.168.1.2".parse().unwrap()]));
        assert!(!alone.search.contains("unbound"));
        assert!(
            both.search
                .contains("client NOT IN ('127.0.0.1', '::1', '192.168.1.2')")
        );
        assert_eq!(trigger(&both).unwrap(), trigger(&alone).unwrap());
    }

    #[test]
    fn does_not_test_a_rule_about_answers() {
        let text = "    a:\n        record_type: TXT\n        answer|contains: x\n    condition: a";
        let error = of("dns", text).unwrap_err();
        assert!(error.contains("harmful answer"), "{error}");
    }

    #[test]
    fn refuses_a_search_it_cannot_read() {
        let mut rule = Rule {
            id: String::new(),
            title: String::new(),
            level: Level::High,
            search: String::new(),
            period_minutes: 15,
            look_back_minutes: None,
            origin: Origin::Sigma,
        };
        for condition in [
            "",
            "(",
            "((domain ILIKE 'a)",
            "(domain ~ 'a')",
            "(domain ILIKE E'\\n')",
            &"(".repeat(10_000),
        ] {
            rule.search = format!("SELECT 1 FROM {} AND {condition}", Stream::Pihole.source());
            assert!(trigger(&rule).is_err(), "{condition}");
        }
    }
}
