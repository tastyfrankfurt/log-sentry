//! Microsoft Sentinel's rules from the internet, turned into SQL.
//!
//! As with Sigma rules, text has to stay inside string literals. Names from a
//! rule end up between double quotes, and can only have letters, digits and
//! underscores.
#![no_main]

use std::net::IpAddr;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use log_sentry_detection::{RuleFile, convert_sentinel};
use log_sentry_openobserve::SqlConverter;
use sentry_fuzz::without_literals;
use serde_json::json;

/// Every word that log-sentry writes itself.
const WORDS: &str = "select from where group by order as and or not in is null like between \
    case when then else end cast try_cast coalesce split_part substr bigint varchar double true \
    false over partition asc desc lead first_value array_agg join left semi anti on one other asked failed union all unnest strpos array_length re_match distinct count sum min inner lower \
    max avg now to_unixtime _timestamp log_type message src_ip dst_ip dst_port action device target detail \
    matches seen began last_seen first_seen client domain qtype rcode rtrim log_type rule_id rule_title rule_level rule_author rule_about \
    rule_url source_stream e";

/// Pieces of a query. Random text would hardly ever be one.
const PIECES: [&str; 96] = [
    "let a = 5;",
    "let b = dynamic(['x', \"y\"]);",
    "_Im_NetworkSession",
    "(eventresult='Failure')",
    "(starttime=ago(2d), endtime=ago(1d))",
    "|",
    "where",
    "extend",
    "project",
    "summarize",
    "by",
    "sort by",
    "serialize",
    "asc",
    "desc",
    ",",
    "(",
    ")",
    "=",
    "==",
    "!=",
    "<",
    ">",
    ">=",
    "and",
    "or",
    "+",
    "-",
    "*",
    "/",
    "in",
    "!in",
    "has_any",
    "a",
    "b",
    "c",
    "5",
    "10",
    "5m",
    "1h",
    "'x'",
    "true",
    "not(",
    "ipv4_is_private(",
    "ipv4_is_in_any_range(",
    "['10.0.0.0/8']",
    "tostring(",
    "toreal(",
    "bin(",
    "next(",
    "count()",
    "dcount(",
    "sum(",
    "make_set(",
    "arg_max(",
    "strcat(",
    "datetime_diff('second',",
    "SrcIpAddr",
    "DstIpAddr",
    "DstPortNumber",
    "TimeGenerated",
    "SrcBytes",
    "_Im_Dns",
    "(responsecodename='NXDOMAIN')",
    "(domain_has_any=dynamic(['x.y']))",
    "join kind=inner (_Im_NetworkSession",
    "join kind=inner (_Im_Dns",
    ") on SrcIpAddr",
    "mv-expand",
    "project-away",
    "split(",
    "'.')[1]",
    "indexof(",
    "substring(",
    "iff(",
    "toint(",
    "isnotempty(",
    "makeset(",
    "SrcIpAddr1",
    "DnsQuery",
    "EventResultDetails",
    "Dvc",
    "has_any ('x')",
    "10min",
    "-1",
    "let f = (s: datetime, e: datetime) { _Im_Dns(starttime=s, endtime=e)",
    "};",
    "f(s=ago(1d), e=now())",
    "f(ago(10d), ago(1d))",
    "join kind=leftanti (f(ago(10d), ago(1d))",
    "join kind=leftanti (_Im_Dns(starttime=ago(10d), endtime=ago(1d))",
    "contains 'x'",
    "!contains '/'",
    "ipv4_is_match('127.0.0.1',",
    "{",
    "}",
];

#[derive(Debug, Arbitrary)]
struct Input {
    name: String,
    description: String,
    commit: String,
    path: String,
    /// Starts with a query that works, so that later stages are reached.
    works: bool,
    /// The same with a query about DNS.
    dns: bool,
    /// Whether there are logs of Unbound.
    unbound: bool,
    pieces: Vec<Piece>,
}

#[derive(Debug, Arbitrary)]
enum Piece {
    Known(u8),
    Quoted(String),
    Name(u16),
    Raw(String),
}

impl Input {
    fn query(&self) -> String {
        let mut query = String::new();
        if self.works {
            query.push_str(if self.dns {
                "_Im_Dns | "
            } else {
                "_Im_NetworkSession | "
            });
        }
        for piece in &self.pieces {
            match piece {
                Piece::Known(index) => query.push_str(PIECES[usize::from(*index) % PIECES.len()]),
                Piece::Quoted(text) => query.push_str(&format!("\"{text}\"")),
                Piece::Name(number) => query.push_str(&format!("n{number}")),
                Piece::Raw(text) => query.push_str(text),
            }
            query.push(' ');
        }
        query
    }
}

fuzz_target!(|input: Input| {
    let query = input.query();
    let file = RuleFile {
        path: input.path.clone(),
        // JSON is also valid YAML.
        text: json!({
            "id": "00000000-0000-4000-8000-000000000001",
            "name": input.name,
            "description": input.description,
            "severity": "High",
            "kind": "Scheduled",
            "queryFrequency": "1h",
            "queryPeriod": "1h",
            "triggerOperator": "gt",
            "triggerThreshold": 0,
            "query": query,
        })
        .to_string(),
    };
    let mut converter = SqlConverter::new().expect("the field names are valid");
    if input.unbound {
        converter = converter
            .with_unbound(&[IpAddr::from([192, 0, 2, 1])])
            .with_unbound_answers();
    }
    let (rules, _) = convert_sentinel(&input.commit, &[file], &converter);
    for rule in rules {
        assert!(rule.search.len() < 2_000_000, "a huge search");
        // Filled in with a number for each run.
        let search = rule.search.replace("{{end}}", "0");
        let rest = without_literals(&search).expect("every literal ends");
        assert!(
            !rest.contains("--") && !rest.contains("/*"),
            "a comment in {rest}"
        );
        // The parts outside the double quotes.
        for part in rest.split('"').step_by(2) {
            for word in part.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                let known = word.is_empty()
                    || word.bytes().all(|byte| byte.is_ascii_digit())
                    || WORDS
                        .split_whitespace()
                        .any(|item| item.eq_ignore_ascii_case(word));
                assert!(known, "{word} in {rest}");
            }
            assert!(
                part.chars()
                    .all(|c| c.is_alphanumeric() || " _(),.*=<>-+/|%".contains(c)),
                "{rest}"
            );
        }
        for name in rest.split('"').skip(1).step_by(2) {
            assert!(
                name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "the name {name}"
            );
        }
    }
});
