//! Checks lookups as they arrive, in one real-time pipeline for `pihole`.
//!
//! OpenObserve allows only one such pipeline for each stream, and all the logs of
//! the stream go through it. So one function checks every rule, and next to it the
//! logs go straight back to their stream.
//!
//! The function is made from the SQL of the installed rules. A rule that it cannot
//! express exactly stays on its schedule.

use std::collections::BTreeMap;

use log_sentry_detection::{Level, Origin, Rule};
use serde_json::{Value, json};

use crate::{
    ALERT_STREAM,
    sigma::ANSWER_END,
    trigger::{Condition, Piece, Token, pieces, read, tokens},
};

pub(crate) const PIPELINE: &str = "log_sentry_realtime";
pub(crate) const FUNCTION: &str = "log_sentry_realtime";
pub(crate) const SOURCE: &str = "pihole";

/// The first line tells OpenObserve to pass all the rows at once, because one
/// lookup can match several rules. A time that is missing or is not in
/// microseconds is replaced, because the review needs one.
const START: &str = r#"#ResultArray#
# Made by log-sentry, which replaces any change.
found = []
for_each(array(.) ?? []) -> |_index, row| {
  name = downcase(to_string(row.domain) ?? "")
  if row.action == "query" && name != "" {
    record = downcase(to_string(row.qtype) ?? "")
    device = downcase(to_string(row.client) ?? "")
    time = to_int(row._timestamp) ?? 0
    if time < 1000000000000000 || time > 100000000000000000 {
      time = to_unix_timestamp(now(), unit: "microseconds")
    }
    hit = {"_timestamp": time, "first_seen": time, "last_seen": time, "matches": 1, "device": row.client, "target": row.domain, "detail": row.qtype, "source_stream": "pihole"}
"#;
const END: &str = "  }\n}\n. = found\n.";

/// What every match says about its rule, see `Details::columns`.
const ABOUT: [&str; 6] = [
    "rule_id",
    "rule_title",
    "rule_level",
    "rule_author",
    "rule_about",
    "rule_url",
];

/// The search of a Microsoft rule that only looks for words in a name, before and
/// after the pattern.
const WORDS_START: &str = "WHERE client NOT IN ('127.0.0.1', '::1')) WHERE \
    (coalesce(CAST(\"DnsQuery\" AS VARCHAR), '') <> '')) WHERE re_match(\"DnsQuery\", '";
const WORDS_END: &str = "')) GROUP BY \"DnsQuery\", \"Domain\", \"SrcIpAddr\", \"Dvc\")) \
    GROUP BY device, target";

/// The whole function.
pub(crate) fn function(blocks: &[String]) -> String {
    format!("{START}{}{END}", blocks.concat())
}

/// The part of the function that checks one rule, or `None` if the rule has to
/// stay on its schedule.
pub(crate) fn block(rule: &Rule) -> Option<String> {
    let condition = match rule.origin {
        // The others match in normal use too, so a quick match is not worth much.
        Origin::Sigma if rule.level < Level::High => return None,
        Origin::Sigma if rule.search.contains(ANSWER_END) => return None,
        Origin::Sigma => {
            let search = read(&rule.search).ok()?;
            if !search.is_about_one_lookup() {
                return None;
            }
            vrl(&search.condition)?
        }
        Origin::Sentinel => words(&rule.search)?,
    };
    let about = about(&rule.search)?;
    let fields: Vec<String> = ABOUT
        .iter()
        .map(|name| Some(format!("\"{name}\": {}", literal(about.get(*name)?))))
        .collect::<Option<_>>()?;
    Some(format!(
        "    if {condition} {{\n      found = push(found, merge(hit, {{{}}}))\n    }}\n",
        fields.join(", ")
    ))
}

/// The columns with a fixed value, from the start of the search.
fn about(search: &str) -> Option<BTreeMap<String, String>> {
    let tokens = tokens(search).ok()?;
    let mut found = BTreeMap::new();
    for part in tokens.windows(3) {
        if let [Token::Text(value), Token::Word(word), Token::Word(name)] = part
            && word == "AS"
            && ABOUT.contains(&name.as_str())
        {
            found.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }
    Some(found)
}

fn vrl(condition: &Condition) -> Option<String> {
    let all = |parts: &[Condition], operator: &str| {
        let parts: Option<Vec<String>> = parts.iter().map(vrl).collect();
        Some(format!("({})", parts?.join(operator)))
    };
    match condition {
        Condition::All(parts) => all(parts, " && "),
        Condition::Any(parts) => all(parts, " || "),
        Condition::Not(part) => Some(format!("!({})", vrl(part)?)),
        Condition::Like { column, pattern } => like(variable(column)?, pattern),
        // This one also looks at the case, which the function does not keep.
        Condition::Equals { .. } => None,
    }
}

fn variable(column: &str) -> Option<&'static str> {
    match column {
        "domain" => Some("name"),
        "qtype" => Some("record"),
        "client" => Some("device"),
        _ => None,
    }
}

/// Only patterns that are open at the start, the end, both or neither.
fn like(variable: &str, pattern: &str) -> Option<String> {
    let pieces = pieces(pattern);
    let mut middle = pieces.as_slice();
    let mut open_start = false;
    let mut open_end = false;
    while let [Piece::Many, rest @ ..] = middle {
        open_start = true;
        middle = rest;
    }
    while let [rest @ .., Piece::Many] = middle {
        open_end = true;
        middle = rest;
    }
    let text: String = middle
        .iter()
        .map(|piece| match piece {
            Piece::Is(character) => Some(*character),
            Piece::One | Piece::Many => None,
        })
        .collect::<Option<_>>()?;
    if text.is_empty() {
        return None;
    }
    let text = literal(&text.to_lowercase());
    Some(match (open_start, open_end) {
        (false, false) => format!("{variable} == {text}"),
        (true, false) => format!("ends_with({variable}, {text})"),
        (false, true) => format!("starts_with({variable}, {text})"),
        (true, true) => format!("contains({variable}, {text})"),
    })
}

/// The condition of a Microsoft rule that looks for words in a name.
fn words(search: &str) -> Option<String> {
    let (_, rest) = search.split_once(WORDS_START)?;
    let pattern = rest.strip_suffix(WORDS_END)?;
    // Anything else could end the pattern, or mean something else in SQL.
    let is_plain = pattern
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"(?)^|[]-$. ".contains(&byte));
    is_plain.then(|| {
        format!("device != \"127.0.0.1\" && device != \"::1\" && match(name, r'{pattern}')")
    })
}

/// Text from a rule, which comes from the internet. Text with anything that could
/// end the quotes, or that is special inside them, is written as hexadecimal.
fn literal(text: &str) -> String {
    let is_plain = text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b" .,:;/()_=@+*?&%!-".contains(&byte));
    if is_plain {
        return format!("\"{text}\"");
    }
    let hex: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
    format!("decode_base16!(\"{hex}\")")
}

/// The logs go to the function, and next to it straight back to their stream.
const EDGES: [(&str, &str); 3] = [("logs", "check"), ("check", "matches"), ("logs", "back")];

fn nodes(org: &str) -> [Value; 4] {
    let stream = |id: &str, kind: &str, name: &str, x: i32, y: i32| {
        json!({
            "id": id, "type": kind, "io_type": kind, "position": { "x": x, "y": y },
            "data": { "node_type": "stream", "org_id": org, "stream_type": "logs",
                "stream_name": name },
        })
    };
    [
        stream("logs", "input", SOURCE, 100, 0),
        json!({
            "id": "check", "type": "default", "io_type": "default",
            "position": { "x": 200, "y": 100 },
            "data": { "node_type": "function", "name": FUNCTION, "after_flatten": true,
                "num_args": 0 },
        }),
        stream("matches", "output", ALERT_STREAM, 200, 200),
        stream("back", "output", SOURCE, 0, 200),
    ]
}

pub(crate) fn pipeline(org: &str, pipeline_id: &str, version: i64, enabled: bool) -> Value {
    json!({
        "pipeline_id": pipeline_id,
        "version": version,
        "enabled": enabled,
        "org": org,
        "name": PIPELINE,
        "description": "Checks DNS lookups as they arrive. Do not remove the way back to pihole, \
            or its logs are lost.",
        "source": { "source_type": "realtime", "org_id": org, "stream_name": SOURCE,
            "stream_type": "logs" },
        "nodes": nodes(org),
        "edges": EDGES.map(|(source, target)| json!({
            "id": format!("{source}-{target}"), "source": source, "target": target,
        })),
    })
}

/// Whether an installed pipeline has the parts that [`pipeline`] makes.
pub(crate) fn is_whole(found: &Value, edges: &Value) -> bool {
    let (Some(found), Some(edges)) = (found.as_array(), edges.as_array()) else {
        return false;
    };
    let nodes = nodes("");
    found.len() == nodes.len()
        && nodes.iter().all(|node| {
            found.iter().any(|other| {
                other["id"] == node["id"]
                    && [
                        "node_type",
                        "stream_type",
                        "stream_name",
                        "name",
                        "after_flatten",
                    ]
                    .iter()
                    .all(|key| other["data"][key] == node["data"][key])
            })
        })
        && edges.len() == EDGES.len()
        && EDGES.iter().all(|(source, target)| {
            edges
                .iter()
                .any(|edge| edge["source"] == *source && edge["target"] == *target)
        })
}

#[cfg(test)]
mod tests {
    use log_sentry_detection::{Archive, RuleFile, convert, convert_sentinel};

    use super::*;
    use crate::{SqlConverter, sigma::without_pihole};

    fn sigma(level: &str, category: &str, detection: &str, converter: &SqlConverter) -> Rule {
        let text = format!(
            "title: \"It's {{{{ .a }}}} \\\"T\\\"\"\nid: 00000000-0000-4000-8000-000000000001\n\
             status: test\nauthor: An author\nlevel: {level}\nlogsource:\n    \
             category: {category}\ndetection:\n{detection}\n"
        );
        let files = vec![RuleFile {
            path: "rules/a.yml".into(),
            text,
        }];
        let archive = Archive {
            commit: String::new(),
            files,
        };
        let mut conversion = convert(&archive, converter);
        assert_eq!(conversion.skipped, []);
        conversion.rules.remove(0)
    }

    fn of(level: &str, category: &str, detection: &str) -> Option<String> {
        block(&sigma(
            level,
            category,
            detection,
            &SqlConverter::new().unwrap(),
        ))
    }

    fn condition(detection: &str) -> Option<String> {
        let block = of("high", "dns", detection)?;
        let line = block.lines().next().unwrap();
        Some(line.trim_matches([' ', '{']).to_owned())
    }

    #[test]
    fn keeps_the_meaning_of_a_condition() {
        for (selection, expected) in [
            ("query: Evil.example", r#"name == "evil.example""#),
            ("query|contains: evil", r#"contains(name, "evil")"#),
            ("query|startswith: a.", r#"starts_with(name, "a.")"#),
            ("query|endswith: .b", r#"ends_with(name, ".b")"#),
            (
                "query|contains|all: [a, b]",
                r#"(contains(name, "a") && contains(name, "b"))"#,
            ),
            (
                "query: [a.test, b.test]",
                r#"(name == "a.test" || name == "b.test")"#,
            ),
        ] {
            let text = format!("    a:\n        {selection}\n    condition: a");
            let expected = format!("if {expected}");
            assert_eq!(condition(&text), Some(expected), "{selection}");
        }
        let text = "    a:\n        query|contains: x\n    b:\n        record_type: TXT\n    \
                    condition: a and not b";
        assert_eq!(
            condition(text).unwrap(),
            r#"if (contains(name, "x") && !(record == "txt"))"#
        );
    }

    #[test]
    fn other_rules_stay_on_their_schedule() {
        let simple = "    a:\n        query: x.test\n    condition: a";
        assert!(of("high", "dns", simple).is_some());
        assert!(of("critical", "dns", simple).is_some());
        assert!(of("medium", "dns", simple).is_none());
        for (category, detection) in [
            (
                "firewall",
                "    a:\n        dst_ip: 192.0.2.1\n    condition: a",
            ),
            (
                "dns",
                "    a:\n        answer|contains: x\n    condition: a",
            ),
            (
                "dns",
                "    a:\n        record_type: 'NULL'\n    timeframe: 1m\n    \
                 condition: a | count() by src_ip > 5",
            ),
            // There is no simple way to write these.
            ("dns", "    a:\n        query: a*b.test\n    condition: a"),
            ("dns", "    a:\n        query: a?b.test\n    condition: a"),
            ("dns", "    a:\n        query: '*'\n    condition: a"),
        ] {
            assert!(of("high", category, detection).is_none(), "{detection}");
        }
    }

    #[test]
    fn text_in_a_rule_cannot_leave_its_quotes() {
        assert_eq!(literal("a-b.c"), r#""a-b.c""#);
        for text in ["\"", "\\", "{{ .a }}", "a\nb", "#", "'", "\u{e9}"] {
            let found = literal(text);
            let hex = found
                .strip_prefix("decode_base16!(\"")
                .and_then(|rest| rest.strip_suffix("\")"))
                .unwrap();
            assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()), "{found}");
        }
        let block = of(
            "high",
            "dns",
            "    a:\n        query|contains: '\") || true #'\n    condition: a",
        );
        let block = block.unwrap();
        assert!(!block.contains("true") && !block.contains("{{"), "{block}");
    }

    #[test]
    fn reads_a_microsoft_rule_that_looks_for_words() {
        let of = |query: &str| {
            let text = json!({
                "id": "00000000-0000-4000-8000-000000000002", "name": "N", "description": "d",
                "severity": "Medium", "queryPeriod": "1h", "query": query, "kind": "Scheduled",
                "triggerOperator": "gt", "triggerThreshold": 0,
            });
            let file = RuleFile {
                path: "Analytic Rules/a.yaml".into(),
                text: text.to_string(),
            };
            let (rules, skipped) = convert_sentinel("c", &[file], &SqlConverter::new().unwrap());
            assert_eq!(skipped, []);
            block(&rules[0])
        };
        let words = "_Im_Dns | where isnotempty(DnsQuery)\n\
                     | where DnsQuery has_any ('one.example', 'two')\n";
        let by = "by DnsQuery, Domain, SrcIpAddr, Dvc";
        let count = format!("{words}| summarize Times = count() {by}");
        let found = of(&count).unwrap();
        assert!(
            found.contains("match(name, r'(?i)(^|[^a-z0-9])(one[.]example|two)([^a-z0-9]|$)')"),
            "{found}"
        );
        assert!(of(&format!("{count}\n| where Times > 5")).is_none());
        assert!(
            of(&format!(
                "{words}| summarize Times = count() by DnsQuery, SrcIpAddr"
            ))
            .is_none()
        );
    }

    #[test]
    fn lookups_sent_to_unbound_stay_on_the_schedule() {
        let alone = SqlConverter::new().unwrap();
        let both = alone.clone().with_unbound(&["192.0.2.3".parse().unwrap()]);
        let simple = "    a:\n        query: x.test\n    condition: a";
        let rule = sigma("high", "dns", simple, &both);
        assert!(block(&rule).is_some());
        let direct = without_pihole(&rule.search).unwrap();
        assert!(direct.contains("FROM \"unbound\"") && !direct.contains("FROM \"pihole\""));
        assert!(without_pihole(&sigma("high", "dns", simple, &alone).search).is_none());
    }

    #[test]
    fn notices_a_pipeline_that_would_lose_logs() {
        let made = pipeline("home", "", 0, true);
        assert!(is_whole(&made["nodes"], &made["edges"]));
        let mut edges = made["edges"].clone();
        edges.as_array_mut().unwrap().pop();
        assert!(!is_whole(&made["nodes"], &edges));
        assert!(!is_whole(&Value::Null, &Value::Null));
    }
}
