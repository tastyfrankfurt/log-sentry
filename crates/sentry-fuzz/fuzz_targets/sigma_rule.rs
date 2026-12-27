//! Sigma rules from the internet, turned into SQL.
//!
//! Whatever a rule says, its text has to stay inside string literals. What is
//! left of the SQL without them can only be made of words that log-sentry and
//! the converter use themselves.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sentry_rules::{Archive, RuleFile, convert};
use serde_json::{Map, Value, json};

const WORDS: &str = "select max min _timestamp as first_seen client device domain target qtype \
    detail count matches rule_id rule_title rule_level rule_author rule_about rule_url source_stream from \
    where action and or not group by coalesce src_ip split_part message dst_ip cast dst_port \
    varchar log_type pihole unifi ilike like is null true false in e case when then else end try_cast as \
    bigint distinct counted sum last_seen";

#[derive(Debug, Arbitrary)]
struct Input {
    title: String,
    author: Option<String>,
    path: String,
    firewall: bool,
    items: Vec<Item>,
    not: bool,
    count: Option<Count>,
    /// A whole file, instead of one built from the fields above.
    raw: Option<String>,
}

/// The end of a condition in the older format that counts matches.
#[derive(Debug, Arbitrary)]
struct Count {
    field: Option<u8>,
    by: u8,
    more_than: u64,
    minutes: u16,
    /// Text in place of the limit.
    raw: Option<String>,
}

#[derive(Debug, Arbitrary)]
struct Item {
    field: u8,
    modifier: Modifier,
    values: Vec<Text>,
}

#[derive(Debug, Arbitrary)]
enum Text {
    Literal(String),
    Number(i64),
    Null,
}

#[derive(Debug, Arbitrary)]
enum Modifier {
    None,
    Contains,
    All,
    StartsWith,
    EndsWith,
    Cased,
    Gt,
    Exists,
}

impl Input {
    fn file(&self) -> String {
        if let Some(raw) = &self.raw {
            return raw.clone();
        }
        let fields: &[&str] = if self.firewall {
            &["src_ip", "dst_ip", "dst_port"]
        } else {
            &["query", "record_type", "src_ip"]
        };
        let selection: Map<String, Value> = self
            .items
            .iter()
            .map(|item| {
                let field = fields[usize::from(item.field) % fields.len()];
                let modifier = match item.modifier {
                    Modifier::None => "",
                    Modifier::Contains => "|contains",
                    Modifier::All => "|contains|all",
                    Modifier::StartsWith => "|startswith",
                    Modifier::EndsWith => "|endswith",
                    Modifier::Cased => "|cased",
                    Modifier::Gt => "|gt",
                    Modifier::Exists => "|exists",
                };
                let values: Vec<Value> = item
                    .values
                    .iter()
                    .map(|value| match value {
                        Text::Literal(text) => json!(text),
                        Text::Number(number) => json!(number),
                        Text::Null => Value::Null,
                    })
                    .collect();
                (format!("{field}{modifier}"), values.into())
            })
            .collect();
        let condition = if self.not {
            "not selection"
        } else {
            "selection"
        };
        let (count, minutes) = self.count.as_ref().map_or_else(Default::default, |count| {
            let name = |field: u8| fields[usize::from(field) % fields.len()];
            let limit = count
                .raw
                .clone()
                .unwrap_or_else(|| count.more_than.to_string());
            let field = count.field.map(name).unwrap_or_default();
            let by = name(count.by);
            (
                format!(" | count({field}) by {by} > {limit}"),
                count.minutes,
            )
        });
        // JSON is also valid YAML, but the condition needs a line of its own.
        format!(
            "title: {}\nid: 00000000-0000-4000-8000-000000000001\nauthor: {}\nlevel: high\n\
             logsource: {}\ndetection:\n  selection: {}\n  timeframe: {minutes}m\n  \
             condition: {condition}{count}\n",
            json!(self.title),
            json!(self.author),
            json!({ "category": if self.firewall { "firewall" } else { "dns" } }),
            json!(selection),
        )
    }
}

/// The SQL without its string literals, or `None` if one does not end.
fn without_literals(sql: &str) -> Option<String> {
    let mut rest = String::new();
    let mut characters = sql.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\'' {
            rest.push(character);
            continue;
        }
        // Only a literal that starts with E has escapes with a backslash.
        let escapes = rest.ends_with('E');
        loop {
            match characters.next()? {
                '\\' if escapes => {
                    characters.next()?;
                }
                '\'' if characters.peek() == Some(&'\'') => {
                    characters.next();
                }
                '\'' => break,
                _ => {}
            }
        }
        rest.push(' ');
    }
    Some(rest)
}

fuzz_target!(|input: Input| {
    let archive = Archive {
        commit: String::new(),
        files: vec![RuleFile {
            path: input.path.clone(),
            text: input.file(),
        }],
    };
    let conversion = convert(&archive).expect("the field names are valid");
    for rule in conversion.rules {
        let rest = without_literals(&rule.sql).expect("every literal ends");
        assert!(
            !rest.contains("--") && !rest.contains("/*"),
            "a comment in {rest}"
        );
        for word in rest.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            let known = word.is_empty()
                || word.bytes().all(|byte| byte.is_ascii_digit())
                || WORDS
                    .split_whitespace()
                    .any(|item| item.eq_ignore_ascii_case(word));
            assert!(known, "{word} in {rest}");
        }
        assert!(
            rest.chars()
                .all(|c| c.is_alphanumeric() || " _(),.*=<>\"-/|".contains(c)),
            "{rest}"
        );
    }
});
