use std::collections::{BTreeMap, BTreeSet};

use rsigma_convert::{
    backends::postgres::{PostgresBackend, string_literal},
    convert_collection,
};
use rsigma_eval::pipeline::{Pipeline, parse_pipeline};
use rsigma_parser::{Detection, LogSource, SigmaCollection, SigmaRule, Status, parse_sigma_yaml};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::{Archive, RuleFile};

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
];
const REPOSITORY: &str = "https://github.com/SigmaHQ/sigma/blob/master";
const MAX_TEXT: usize = 300;

#[derive(Debug, Error)]
pub enum ConvertError {
    #[error("the field names cannot be used: {0}")]
    Fields(String),
}

/// Low and informational rules are not used, so they have no level here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A Sigma rule as a search. Each row it returns is one device and target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub sql: String,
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

/// The kinds of log that rules are used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Stream {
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

    /// The device, what it contacted and a detail, followed by the rows that
    /// can match at all.
    fn columns(self) -> [&'static str; 4] {
        match self {
            Self::Pihole => ["client", "domain", "qtype", "action = 'query'"],
            // src_ip is missing on rows with an empty MAC, such as VPN traffic.
            Self::Unifi => [
                "coalesce(src_ip, split_part(split_part(message, ' SRC=', 2), ' ', 1))",
                "dst_ip",
                "CAST(dst_port AS VARCHAR)",
                "log_type = 'firewall'",
            ],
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
        let collection = match parse_sigma_yaml(&file.text) {
            Ok(collection) if !collection.has_errors() => collection,
            _ => {
                conversion.skipped.push(Skipped {
                    path: file.path.clone(),
                    reason: "cannot be read".into(),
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
        let result = converter
            .convert(file, &collection)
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
    ) -> Result<(Rule, String), String> {
        let ([rule], []) = (
            collection.rules.as_slice(),
            collection.correlations.as_slice(),
        ) else {
            return Err("combines several rules".into());
        };
        if matches!(rule.status, Some(Status::Deprecated | Status::Unsupported)) {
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
        let sql = self.sql(rule, id, level, &file.path, &condition);
        Ok((
            Rule {
                id: id.to_ascii_lowercase(),
                title: clean(&rule.title),
                level,
                sql,
            },
            condition,
        ))
    }

    fn knows(&self, field: &str) -> bool {
        self.stream.fields().iter().any(|(name, _)| *name == field)
    }

    fn check_fields(&self, detection: &Detection) -> Result<(), String> {
        match detection {
            Detection::AllOf(items) => items.iter().try_for_each(|item| match &item.field.name {
                Some(name) if self.knows(name) => Ok(()),
                Some(name) => Err(format!("uses the field {name}")),
                None => Err("searches for words in any field".into()),
            }),
            Detection::AnyOf(parts) => parts.iter().try_for_each(|part| self.check_fields(part)),
            _ => Err("uses a kind of search that is not supported".into()),
        }
    }

    /// The names of the rule and its authors go into every row, because
    /// Sigma's licence requires that for messages based on a match.
    fn sql(&self, rule: &SigmaRule, id: &str, level: Level, path: &str, condition: &str) -> String {
        let [device, target, detail, only] = self.stream.columns();
        let stream = self.stream.name();
        let author = rule.author.as_deref().unwrap_or("unknown");
        let constants = [
            ("rule_id", id.to_ascii_lowercase()),
            ("rule_title", clean(&rule.title)),
            ("rule_level", level.as_str().to_owned()),
            ("rule_author", clean(author)),
            ("rule_about", about(rule)),
            ("rule_url", clean(&format!("{REPOSITORY}/{path}"))),
            ("source_stream", stream.to_owned()),
        ]
        .map(|(name, value)| format!("{} AS {name}", string_literal(&value)))
        .join(", ");
        format!(
            "SELECT max(_timestamp) AS _timestamp, min(_timestamp) AS first_seen, \
             {device} AS device, {target} AS target, {detail} AS detail, \
             count(*) AS matches, {constants} \
             FROM \"{stream}\" WHERE {only} AND ({condition}) \
             GROUP BY {device}, {target}, {detail}"
        )
    }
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
fn clean(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TEXT)
        .collect()
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}
