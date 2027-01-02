use std::{collections::BTreeMap, net::IpAddr};

use log_sentry_detection::{
    Counting, Details, INTERVAL_MINUTES, RuleConverter, SentinelSearch, SigmaRequest, SigmaSearch,
    kql::{self, Program},
};
use rsigma_convert::{
    backends::postgres::{PostgresBackend, string_literal},
    convert_collection,
};
use rsigma_eval::pipeline::{Pipeline, parse_pipeline};
use rsigma_parser::{Detection, LogSource, SigmaString, SigmaValue};
use serde_json::json;
use thiserror::Error;

use crate::{
    dns::Lookups,
    sql::{Param, render},
};

/// How the fields in Sigma rules are named in each stream. A rule that uses any
/// other field is skipped. Add a field only after checking it in real logs.
const PIHOLE_FIELDS: Fields = &[
    ("query", "domain"),
    ("QueryName", "domain"),
    ("record_type", "qtype"),
    ("qtype_name", "qtype"),
    ("src_ip", "client"),
    (ANSWER, ANSWER),
];
/// What a DNS server answered. Only `sql/answers.sql` has this column.
const ANSWER: &str = "answer";
/// The most characters of an answer that a match shows.
const MAX_ANSWER: usize = 200;
const UNIFI_FIELDS: Fields = &[
    ("src_ip", "src_ip"),
    ("dst_ip", "dst_ip"),
    ("dst_port", "dst_port"),
    ("action", "action"),
];
/// What the `action` of a firewall event can be, see `sql/firewall_events.sql`.
const ACTIONS: [&str; 2] = ["allowed", "denied"];
/// In microseconds, like the times in OpenObserve.
const MINUTE: i64 = 60 * 1_000_000;
const FIREWALL_EVENTS: &str = include_str!("../sql/firewall_events.sql");
/// Where lookups come from if there are logs of Unbound too.
pub(crate) const LOOKUP_STREAMS: &str = "pihole, unbound";
const ANSWERS: &str = include_str!("../sql/answers.sql");
const DIRECT_LOOKUPS: &str = include_str!("../sql/direct_lookups.sql");
/// The part of a search for lookups that comes just before the rule's own
/// condition. The one with a bracket is for lookups from two streams.
pub(crate) const LOOKUP_ENDS: [&str; 2] = [
    "FROM \"pihole\" WHERE action = 'query' AND ",
    ") WHERE action = 'query' AND ",
];

/// The same for a search for answers.
pub(crate) const ANSWER_END: &str = ") WHERE answer IS NOT NULL AND ";

#[derive(Debug, Error)]
pub enum ConvertError {
    #[error("the field names cannot be used: {0}")]
    Fields(String),
}

/// The search in `firewall_events.sql`.
pub(crate) fn firewall_events() -> String {
    one_line(FIREWALL_EVENTS).replace("{{dropped}}", &Param::DroppedPattern.to_string())
}

/// The search in `direct_lookups.sql`. `allowed` has the address of Pi-hole.
pub(crate) fn direct_lookups(allowed: &[IpAddr]) -> String {
    let sql = render(DIRECT_LOOKUPS, &[("allowed", Param::Addresses(allowed))]);
    one_line(&sql)
}

/// The lookups in Pi-hole, together with those sent straight to Unbound.
pub(crate) fn all_lookups(allowed: &[IpAddr]) -> String {
    format!(
        "({}{}) WHERE action = 'query'",
        pihole_part(),
        direct_lookups(allowed)
    )
}

fn pihole_part() -> String {
    format!(
        "SELECT _timestamp, action, client, domain, qtype FROM {} UNION ALL ",
        Stream::Pihole.source()
    )
}

/// The same search with only the lookups sent straight to Unbound, or `None` if
/// it does not look at those.
pub(crate) fn without_pihole(search: &str) -> Option<String> {
    let part = pihole_part();
    search
        .contains(&part)
        .then(|| search.replace(&format!("({part}"), "("))
}

/// A search without its comments and line breaks.
pub(crate) fn one_line(sql: &str) -> String {
    sql.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("--"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The kinds of log that rules are used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Stream {
    Pihole,
    Unifi,
}

impl Stream {
    fn of(source: &LogSource) -> Option<Self> {
        let category = source.category.as_deref();
        let product = source.product.as_deref();
        let service = source.service.as_deref();
        match (category, product, service) {
            // Rules for DNS on Windows also fit if they only use the name.
            (Some("dns"), None, None)
            | (Some("dns_query"), _, None)
            | (None, Some("zeek"), Some("dns")) => Some(Self::Pihole),
            (Some("firewall"), None, None) => Some(Self::Unifi),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pihole => "pihole",
            Self::Unifi => "unifi",
        }
    }

    fn fields(self) -> Fields {
        match self {
            Self::Pihole => PIHOLE_FIELDS,
            Self::Unifi => UNIFI_FIELDS,
        }
    }

    /// The device, what it contacted and a detail.
    fn columns(self) -> [&'static str; 3] {
        match self {
            Self::Pihole => ["client", "domain", "qtype"],
            Self::Unifi => ["src_ip", "dst_ip", "CAST(dst_port AS VARCHAR)"],
        }
    }

    /// The rows that can match at all.
    pub(crate) fn source(self) -> String {
        match self {
            Self::Pihole => "\"pihole\" WHERE action = 'query'".into(),
            Self::Unifi => {
                format!("({}) WHERE action IS NOT NULL", firewall_events())
            }
        }
    }
}

type Fields = &'static [(&'static str, &'static str)];

/// Turns rules into SQL for the streams that log-sentry knows.
///
/// The rules come from the internet. Their text only ever ends up in string
/// literals, and their fields have to be in the lists above.
#[derive(Debug, Clone)]
pub struct SqlConverter {
    streams: [StreamConverter; 2],
    lookups: Lookups,
}

impl SqlConverter {
    pub fn new() -> Result<Self, ConvertError> {
        Ok(Self {
            streams: [
                StreamConverter::new(Stream::Pihole)?,
                StreamConverter::new(Stream::Unifi)?,
            ],
            lookups: Lookups::default(),
        })
    }

    /// Makes the rules for DNS also look at lookups that devices sent straight
    /// to Unbound. Its stream has to exist, or none of these rules would run.
    #[must_use]
    pub fn with_unbound(mut self, allowed: &[IpAddr]) -> Self {
        for converter in &mut self.streams {
            if converter.stream == Stream::Pihole {
                converter.source = all_lookups(allowed);
                converter.label = LOOKUP_STREAMS;
            }
        }
        self.lookups.add_unbound(allowed);
        self
    }

    /// Makes Microsoft's rules also look at how Unbound answered. Its stream has to
    /// have such lines.
    #[must_use]
    pub fn with_unbound_answers(mut self) -> Self {
        self.lookups.add_unbound_answers();
        self
    }
}

impl RuleConverter for SqlConverter {
    fn reads(&self, source: &LogSource) -> bool {
        Stream::of(source).is_some()
    }

    fn sigma(&self, request: &SigmaRequest<'_>) -> Result<SigmaSearch, String> {
        let stream = Stream::of(&request.rule.logsource);
        self.streams
            .iter()
            .find(|converter| Some(converter.stream) == stream)
            .ok_or("is for other logs")?
            .convert(request)
    }

    fn sentinel(
        &self,
        query: &Program,
        counting: kql::Counting,
        details: &Details,
    ) -> Result<SentinelSearch, String> {
        crate::sentinel::convert(query, counting, details, &self.lookups)
    }
}

/// Converts the Sigma rules for one stream.
#[derive(Debug, Clone)]
struct StreamConverter {
    stream: Stream,
    /// The rows that the rules look at, see [`Stream::source`].
    source: String,
    /// Where a match says that it comes from.
    label: &'static str,
    pipeline: Pipeline,
}

impl StreamConverter {
    fn new(stream: Stream) -> Result<Self, ConvertError> {
        let mapping: BTreeMap<_, _> = stream.fields().iter().copied().collect();
        // JSON is also valid YAML. The template leaves only the condition.
        let pipeline = json!({
            "name": stream.name(),
            "transformations": [
                { "type": "field_name_mapping", "mapping": mapping },
                { "type": "set_state", "key": "query_expression_template", "val": "{query}" },
            ],
        });
        let pipeline = parse_pipeline(&pipeline.to_string())
            .map_err(|error| ConvertError::Fields(error.to_string()))?;
        Ok(Self {
            stream,
            source: stream.source(),
            label: stream.name(),
            pipeline,
        })
    }

    fn convert(&self, request: &SigmaRequest<'_>) -> Result<SigmaSearch, String> {
        for detection in request.rule.detection.named.values() {
            self.check_fields(detection)?;
        }

        let output = convert_collection(
            &PostgresBackend::new(),
            request.collection,
            std::slice::from_ref(&self.pipeline),
            "default",
        )
        .map_err(|error| error.to_string())?;
        if let Some((_, error)) = output.errors.first() {
            return Err(error.to_string());
        }
        let conditions: Vec<String> = output
            .queries
            .into_iter()
            .flat_map(|result| result.queries)
            .map(|query| format!("({query})"))
            .collect();
        if conditions.is_empty() {
            return Err("gives no search".into());
        }
        let condition = conditions.join(" OR ");
        let answers = self.stream == Stream::Pihole
            && request
                .rule
                .detection
                .named
                .values()
                .any(|detection| uses(detection, ANSWER));
        // Unbound does not log its answers.
        let label = if answers {
            self.stream.name()
        } else {
            self.label
        };
        let constants = constants(request.details, label);
        let search = match request.counting {
            Some(_) if answers => return Err("counts answers".into()),
            None if answers => answers_sql(&constants, &condition),
            None => self.sql(&constants, &condition),
            Some(counting) => {
                self.counting_sql(&constants, &condition, counting, request.minutes)?
            }
        };
        Ok(SigmaSearch { search, condition })
    }

    /// The column for a field in a rule.
    fn column(&self, field: &str) -> Result<&'static str, String> {
        self.stream
            .fields()
            .iter()
            .find(|(name, _)| *name == field)
            .map(|(_, column)| *column)
            .ok_or_else(|| format!("uses the field {field}"))
    }

    fn check_fields(&self, detection: &Detection) -> Result<(), String> {
        match detection {
            Detection::AllOf(items) => items.iter().try_for_each(|item| match &item.field.name {
                Some(name) if name == "action" => {
                    self.column(name)?;
                    check_action(&item.values)
                }
                Some(name) => self.column(name).map(|_| ()),
                None => Err("searches for words in any field".into()),
            }),
            Detection::AnyOf(parts) => parts.iter().try_for_each(|part| self.check_fields(part)),
            _ => Err("uses a kind of search that is not supported".into()),
        }
    }

    fn sql(&self, constants: &str, condition: &str) -> String {
        let [device, target, detail] = self.stream.columns();
        let source = &self.source;
        format!(
            "SELECT max(_timestamp) AS _timestamp, max(_timestamp) AS last_seen, \
             min(_timestamp) AS first_seen, \
             {device} AS device, {target} AS target, {detail} AS detail, \
             count(*) AS matches, {constants} \
             FROM {source} AND ({condition}) \
             GROUP BY {device}, {target}, {detail}"
        )
    }

    /// One row for each device that goes over the limit. There is no target,
    /// because the rule is about many of them.
    fn counting_sql(
        &self,
        constants: &str,
        condition: &str,
        counting: &Counting,
        minutes: u32,
    ) -> Result<String, String> {
        let [device, ..] = self.stream.columns();
        if self.column(&counting.by)? != device {
            return Err(format!("counts by {}", counting.by));
        }
        let (counted, what) = match &counting.field {
            None => ("count(*)".to_owned(), "matches"),
            Some(field) => {
                let column = self.column(field)?;
                (format!("count(DISTINCT {column})"), column)
            }
        };
        // A short time is counted in parts of one run. A long one is the run.
        let mut groups = device.to_owned();
        if minutes < INTERVAL_MINUTES {
            let length = i64::from(minutes) * MINUTE;
            groups.push_str(&format!(", CAST(_timestamp / {length} AS BIGINT)"));
        }
        let what = string_literal(&format!(" {what} in {minutes} min"));
        let more_than = counting.more_than;
        let source = &self.source;
        Ok(format!(
            "SELECT max(last_seen) AS _timestamp, max(last_seen) AS last_seen, \
             min(first_seen) AS first_seen, \
             device, CAST(NULL AS VARCHAR) AS target, \
             CAST(max(counted) AS VARCHAR) || {what} AS detail, \
             sum(matches) AS matches, {constants} \
             FROM (SELECT {device} AS device, {counted} AS counted, \
             count(*) AS matches, max(_timestamp) AS last_seen, \
             min(_timestamp) AS first_seen \
             FROM {source} AND ({condition}) GROUP BY {groups}) \
             WHERE counted > {more_than} GROUP BY device"
        ))
    }
}

/// One row for each device, name and answer.
fn answers_sql(constants: &str, condition: &str) -> String {
    let source = one_line(ANSWERS);
    // The answer is text from the internet, like the name.
    format!(
        "SELECT _timestamp, last_seen, first_seen, device, target, \
         CASE WHEN count(*) OVER (PARTITION BY target, answer) > 1 \
         THEN qtype || ', several devices asked at that time, answer: ' || answer \
         ELSE qtype || ', answer: ' || answer END AS detail, \
         matches, {constants} \
         FROM (SELECT max(_timestamp) AS _timestamp, max(_timestamp) AS last_seen, \
         min(_timestamp) AS first_seen, client AS device, domain AS target, qtype, \
         substr(answer, 1, {MAX_ANSWER}) AS answer, count(*) AS matches \
         FROM ({source}{ANSWER_END}({condition}) \
         GROUP BY client, domain, qtype, substr(answer, 1, {MAX_ANSWER}))"
    )
}

fn uses(detection: &Detection, field: &str) -> bool {
    match detection {
        Detection::AllOf(items) => items
            .iter()
            .any(|item| item.field.name.as_deref() == Some(field)),
        Detection::AnyOf(parts) => parts.iter().any(|part| uses(part, field)),
        _ => false,
    }
}

/// Any other action would never match, without anyone noticing.
fn check_action(values: &[SigmaValue]) -> Result<(), String> {
    let known = |value: &SigmaValue| {
        ACTIONS
            .iter()
            .any(|action| *value == SigmaValue::String(SigmaString::new(action)))
    };
    if values.iter().all(known) {
        Ok(())
    } else {
        Err("looks for an action that these logs do not have".into())
    }
}

/// What every match says about its rule, as columns with a fixed value.
pub(crate) fn constants(details: &Details, stream: &str) -> String {
    details
        .columns()
        .into_iter()
        .chain([("source_stream", stream)])
        .map(|(name, value)| format!("{} AS {name}", string_literal(value)))
        .collect::<Vec<_>>()
        .join(", ")
}
