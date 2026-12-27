use std::collections::{BTreeMap, BTreeSet};

use rsigma_convert::{
    backends::postgres::{PostgresBackend, string_literal},
    convert_collection,
};
use rsigma_eval::pipeline::{Pipeline, parse_pipeline};
use rsigma_parser::{
    Detection, LogSource, SigmaCollection, SigmaRule, SigmaString, SigmaValue, Status,
    parse_sigma_yaml,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::{
    Archive, INTERVAL_MINUTES, MINUTE, RuleFile,
    counting::{Counting, minutes, period},
};

/// How the fields in Sigma rules are named in each stream. A rule that uses any
/// other field is skipped. Add a field only after checking it in real logs.
const PIHOLE_FIELDS: Fields = &[
    ("query", "domain"),
    ("QueryName", "domain"),
    ("record_type", "qtype"),
    ("qtype_name", "qtype"),
    ("src_ip", "client"),
];
const UNIFI_FIELDS: Fields = &[
    ("src_ip", "src_ip"),
    ("dst_ip", "dst_ip"),
    ("dst_port", "dst_port"),
    ("action", "action"),
];
/// What the `action` of a firewall event can be, see `sql/firewall_events.sql`.
const ACTIONS: [&str; 2] = ["allowed", "denied"];
const FIREWALL_EVENTS: &str = include_str!("../sql/firewall_events.sql");
const REPOSITORY: &str = "https://github.com/SigmaHQ/sigma/blob/master";
const MAX_TEXT: usize = 300;

#[derive(Debug, Error)]
pub enum ConvertError {
    #[error("the field names cannot be used: {0}")]
    Fields(String),
}

/// Sigma's low and informational rules are not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Who publishes a rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Sigma,
    Sentinel,
}

/// A rule as a search. Each row it returns is one device and target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub sql: String,
    /// How much time one run covers. In a pipeline, also how often it runs.
    #[serde(default = "default_minutes")]
    pub period_minutes: u32,
    #[serde(default)]
    pub origin: Origin,
}

impl Rule {
    /// Whether log-sentry has to run it. A pipeline in OpenObserve covers each
    /// period once, so one for a Sigma rule that counts over a day would only
    /// run at midnight.
    pub fn runs_here(&self) -> bool {
        self.origin == Origin::Sigma && self.period_minutes > INTERVAL_MINUTES
    }
}

fn default_minutes() -> u32 {
    INTERVAL_MINUTES
}

/// A rule for these logs that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Conversion {
    pub rules: Vec<Rule>,
    pub skipped: Vec<Skipped>,
}

/// The search in `firewall_events.sql`.
pub(crate) fn firewall_events() -> String {
    one_line(FIREWALL_EVENTS)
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

    fn name(self) -> &'static str {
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

/// Turns every rule that fits the logs into SQL.
///
/// The rules come from the internet. Their text only ever ends up in string
/// literals, and their fields have to be in the lists above.
pub fn convert(archive: &Archive) -> Result<Conversion, ConvertError> {
    let converters = [
        Converter::new(Stream::Pihole)?,
        Converter::new(Stream::Unifi)?,
    ];
    let mut conversion = Conversion::default();
    let mut ids = BTreeSet::new();
    let mut searches = BTreeSet::new();
    for file in &archive.files {
        let counting = Counting::split(&file.text);
        let text = match &counting {
            Ok(Some((text, _))) => text,
            _ => &file.text,
        };
        let collection = match parse_sigma_yaml(text) {
            Ok(collection) if !collection.has_errors() => collection,
            _ => {
                conversion.skipped.push(Skipped {
                    path: file.path.clone(),
                    reason: counting.err().unwrap_or_else(|| "cannot be read".into()),
                });
                continue;
            }
        };
        let Some(converter) = collection
            .rules
            .iter()
            .find_map(|rule| Stream::of(&rule.logsource))
            .and_then(|stream| converters.iter().find(|item| item.stream == stream))
        else {
            continue;
        };
        let result = counting
            .and_then(|found| {
                let counting = found.map(|(_, counting)| counting);
                converter.convert(file, &collection, counting.as_ref())
            })
            .and_then(|(rule, search)| {
                // Sigma has some rules twice, for the network and for Windows.
                if !searches.insert(search) {
                    return Err("does the same as another rule".into());
                }
                if !ids.insert(rule.id.clone()) {
                    return Err("has the same id as another rule".into());
                }
                Ok(rule)
            });
        match result {
            Ok(rule) => conversion.rules.push(rule),
            Err(reason) => conversion.skipped.push(Skipped {
                path: file.path.clone(),
                reason,
            }),
        }
    }
    Ok(conversion)
}

struct Converter {
    stream: Stream,
    pipeline: Pipeline,
}

impl Converter {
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
        Ok(Self { stream, pipeline })
    }

    /// Returns the rule and its bare search condition.
    fn convert(
        &self,
        file: &RuleFile,
        collection: &SigmaCollection,
        counting: Option<&Counting>,
    ) -> Result<(Rule, String), String> {
        let ([rule], []) = (
            collection.rules.as_slice(),
            collection.correlations.as_slice(),
        ) else {
            return Err("combines several rules".into());
        };
        // Sigma calls the rules that count unsupported, because of their format.
        let old = match rule.status {
            Some(Status::Deprecated) => true,
            Some(Status::Unsupported) => counting.is_none(),
            _ => false,
        };
        if old {
            return Err("is no longer supported by Sigma".into());
        }
        let level = match rule.level {
            Some(rsigma_parser::Level::Medium) => Level::Medium,
            Some(rsigma_parser::Level::High) => Level::High,
            Some(rsigma_parser::Level::Critical) => Level::Critical,
            _ => return Err("is below medium level".into()),
        };
        let id = rule
            .id
            .as_deref()
            .filter(|id| is_uuid(id))
            .ok_or("has no valid id")?;
        for detection in rule.detection.named.values() {
            self.check_fields(detection)?;
        }

        let output = convert_collection(
            &PostgresBackend::new(),
            collection,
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
        let constants = constants(rule, id, level, &file.path, self.stream);
        let (sql, period_minutes) = match counting {
            None => (self.sql(&constants, &condition), INTERVAL_MINUTES),
            Some(counting) => {
                let minutes = minutes(rule.detection.timeframe.as_deref())?;
                let sql = self.counting_sql(&constants, &condition, counting, minutes)?;
                (sql, period(minutes))
            }
        };
        Ok((
            Rule {
                id: id.to_ascii_lowercase(),
                title: clean(&rule.title),
                level,
                sql,
                period_minutes,
                origin: Origin::Sigma,
            },
            // Two rules can count the same rows in different ways.
            format!("{condition} {counting:?}"),
        ))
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
        let source = self.stream.source();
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
        let source = self.stream.source();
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

/// The names of the rule and its authors go into every row, because Sigma's
/// licence requires that for messages based on a match.
fn constants(rule: &SigmaRule, id: &str, level: Level, path: &str, stream: Stream) -> String {
    let author = rule.author.as_deref().unwrap_or("unknown");
    [
        ("rule_id", id.to_ascii_lowercase()),
        ("rule_title", clean(&rule.title)),
        ("rule_level", level.as_str().to_owned()),
        ("rule_author", clean(author)),
        ("rule_about", about(rule)),
        ("rule_url", clean(&format!("{REPOSITORY}/{path}"))),
        ("source_stream", stream.name().to_owned()),
    ]
    .map(|(name, value)| format!("{} AS {name}", string_literal(&value)))
    .join(", ")
}

/// What the rule looks for and its known false alarms, for the model.
fn about(rule: &SigmaRule) -> String {
    let mut text = clean(rule.description.as_deref().unwrap_or_default());
    let known: Vec<&str> = rule
        .falsepositives
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.eq_ignore_ascii_case("unknown") && !item.is_empty())
        .collect();
    if !known.is_empty() {
        text.push_str(" Known false alarms: ");
        text.push_str(&clean(&known.join("; ")));
    }
    text
}

/// Removes control characters and limits the length.
pub(crate) fn clean(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TEXT)
        .collect()
}

pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}
