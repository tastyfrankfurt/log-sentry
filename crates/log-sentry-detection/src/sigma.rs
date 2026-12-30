use std::collections::BTreeSet;

use rsigma_parser::{SigmaCollection, SigmaRule, Status, parse_sigma_yaml};

use crate::{
    Archive, Conversion, Counting, Details, INTERVAL_MINUTES, Level, Origin, Rule, RuleConverter,
    RuleFile, SigmaRequest, Skipped,
    counting::{minutes, period},
    rule::{clean, is_uuid},
};

const REPOSITORY: &str = "https://github.com/SigmaHQ/sigma/blob/master";

/// Turns every rule that fits the logs into a search.
pub fn convert(archive: &Archive, converter: &dyn RuleConverter) -> Conversion {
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
        if !collection
            .rules
            .iter()
            .any(|rule| converter.reads(&rule.logsource))
        {
            continue;
        }
        let result = counting
            .and_then(|found| {
                let counting = found.map(|(_, counting)| counting);
                convert_one(file, &collection, counting.as_ref(), converter)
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
    conversion
}

/// Returns the rule and what it looks for.
fn convert_one(
    file: &RuleFile,
    collection: &SigmaCollection,
    counting: Option<&Counting>,
    converter: &dyn RuleConverter,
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
    let details = Details {
        id: id.to_ascii_lowercase(),
        title: clean(&rule.title),
        level,
        author: clean(rule.author.as_deref().unwrap_or("unknown")),
        about: about(rule),
        url: clean(&format!("{REPOSITORY}/{}", file.path)),
    };
    let minutes = match counting {
        None => INTERVAL_MINUTES,
        Some(_) => minutes(rule.detection.timeframe.as_deref())?,
    };
    let found = converter.sigma(&SigmaRequest {
        collection,
        rule,
        details: &details,
        counting,
        minutes,
    })?;
    Ok((
        Rule {
            id: details.id,
            title: details.title,
            level,
            search: found.search,
            period_minutes: period(minutes),
            look_back_minutes: None,
            origin: Origin::Sigma,
        },
        // Two rules can count the same rows in different ways.
        format!("{} {counting:?}", found.condition),
    ))
}

/// What the rule looks for and its known false alarms.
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
