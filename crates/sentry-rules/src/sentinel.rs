use reqwest::Url;
use rsigma_convert::backends::postgres::string_literal;
use rsigma_parser::Timespan;
use sentry_core::http::{HttpError, RetryPolicy};
use serde::Deserialize;
use tracing::warn;

use crate::{
    Level, MINUTE, Origin, Rule, RuleFile, Skipped,
    convert::{clean, is_uuid},
    download::{DownloadError, download},
    kql,
};

pub const DEFAULT_COMMITS: &str = "https://api.github.com/repos/Azure/Azure-Sentinel/commits";
pub const DEFAULT_FILES: &str = "https://raw.githubusercontent.com/Azure/Azure-Sentinel";
const REPOSITORY: &str = "https://github.com/Azure/Azure-Sentinel/blob";
/// Microsoft's rules for network connections from any firewall.
const FOLDER: [&str; 2] = ["Solutions", "Network Session Essentials"];
/// Lists the rules, so that new ones are found.
const INDEX: [&str; 2] = ["Data", "Solution_NetworkSessionEssentials.json"];
const RULES: &str = "Analytic Rules";
const MAX_RULES: usize = 50;
const MAX_FILE_BYTES: usize = 256 << 10;
/// The longest time that a rule can need.
const MAX_PERIOD: u32 = 2 * 24 * 60;
const HOUR: u32 = 60;
const DAY: u32 = 24 * HOUR;
/// How the daily version of a rule differs from Microsoft's.
const DAILY: &str = "Changed by log-sentry to count over a day and for each destination.";
/// The time of the run. Matches get it because the review reads the newest ones.
const NOW: &str = "CAST(to_unixtime(now()) * 1000000 AS BIGINT)";

/// Where to find Microsoft Sentinel's rules.
///
/// The whole repository is over 1 GB, so this only downloads the files that it
/// needs. All of them come from the same commit.
#[derive(Debug, Clone)]
pub struct Sentinel {
    /// GitHub's list of commits.
    pub commits: String,
    /// The start of a file's address, up to the commit.
    pub files: String,
}

impl Default for Sentinel {
    fn default() -> Self {
        Self {
            commits: DEFAULT_COMMITS.into(),
            files: DEFAULT_FILES.into(),
        }
    }
}

#[derive(Deserialize)]
struct Commit {
    sha: String,
}

#[derive(Deserialize)]
struct Index {
    #[serde(rename = "Analytic Rules")]
    rules: Vec<String>,
}

impl Sentinel {
    pub(crate) async fn download(
        &self,
        retry: &RetryPolicy,
    ) -> Result<(String, Vec<RuleFile>), DownloadError> {
        let commit = self.commit(retry).await?;
        let files = self.files_of(&commit, retry).await?;
        Ok((commit, files))
    }

    /// The newest commit that changed the rules.
    pub(crate) async fn commit(&self, retry: &RetryPolicy) -> Result<String, DownloadError> {
        let mut url = parse(&self.commits)?;
        url.query_pairs_mut()
            .append_pair("sha", "master")
            .append_pair("path", &FOLDER.join("/"))
            .append_pair("per_page", "1");
        let commits: Vec<Commit> = json(&download(url, MAX_FILE_BYTES, retry).await?)?;
        commits
            .into_iter()
            .next()
            .map(|commit| commit.sha)
            .filter(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| invalid("there is no commit"))
    }

    pub(crate) async fn files_of(
        &self,
        commit: &str,
        retry: &RetryPolicy,
    ) -> Result<Vec<RuleFile>, DownloadError> {
        let index: Index = json(&self.file(commit, &INDEX, retry).await?)?;
        if index.rules.len() > MAX_RULES {
            return Err(invalid("there are too many rules"));
        }
        let mut files = Vec::new();
        for path in index.rules {
            let name = path
                .strip_prefix(RULES)
                .and_then(|path| path.strip_prefix('/'))
                .filter(|name| name.ends_with(".yaml") && !name.contains(['/', '\\']))
                .ok_or_else(|| invalid("a rule is not where it should be"))?;
            let bytes = self.file(commit, &[RULES, name], retry).await?;
            files.push(RuleFile {
                path: format!("{}/{path}", FOLDER.join("/")),
                text: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok(files)
    }

    async fn file(
        &self,
        commit: &str,
        path: &[&str],
        retry: &RetryPolicy,
    ) -> Result<Vec<u8>, DownloadError> {
        let mut url = parse(&self.files)?;
        url.path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .pop_if_empty()
            .push(commit)
            .extend(FOLDER)
            .extend(path);
        download(url, MAX_FILE_BYTES, retry).await
    }
}

fn parse(url: &str) -> Result<Url, DownloadError> {
    Ok(Url::parse(url).map_err(|error| HttpError::InvalidUrl(error.to_string()))?)
}

fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, DownloadError> {
    serde_json::from_slice(bytes).map_err(|error| invalid(&error.to_string()))
}

fn invalid(reason: &str) -> DownloadError {
    HttpError::InvalidResponse(reason.to_owned()).into()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    id: String,
    name: String,
    #[serde(default)]
    description: String,
    severity: String,
    kind: String,
    query: String,
    query_period: String,
    trigger_operator: String,
    trigger_threshold: i64,
}

/// Turns the rules that fit UniFi's logs into SQL.
pub fn convert_sentinel(commit: &str, files: &[RuleFile]) -> (Vec<Rule>, Vec<Skipped>) {
    let mut rules: Vec<Rule> = Vec::new();
    let mut skipped = Vec::new();
    for file in files {
        let result = convert(commit, file).and_then(|converted| {
            if rules.iter().any(|known| known.id == converted.0.id) {
                return Err("has the same id as another rule".into());
            }
            Ok(converted)
        });
        match result {
            Ok((rule, daily)) => {
                rules.push(rule);
                rules.extend(daily);
            }
            Err(reason) => skipped.push(Skipped {
                path: file.path.clone(),
                reason,
            }),
        }
    }
    (rules, skipped)
}

/// Converts a rule. One that looks for regular connections also gets a version
/// that counts over a day, because Microsoft's misses slow ones.
fn convert(commit: &str, file: &RuleFile) -> Result<(Rule, Option<Rule>), String> {
    let rule: File = yaml_serde::from_str(&file.text).map_err(|_| "cannot be read".to_owned())?;
    if rule.kind != "Scheduled" || rule.trigger_operator != "gt" || rule.trigger_threshold != 0 {
        return Err("does not alert on every match".into());
    }
    // Microsoft gives a low severity to some checks that Sigma does not have,
    // such as the one for malware that calls home on a schedule.
    let level = match rule.severity.as_str() {
        "Low" => Level::Low,
        "Medium" => Level::Medium,
        "High" => Level::High,
        _ => return Err("is only for information".into()),
    };
    if !is_uuid(&rule.id) {
        return Err("has no valid id".into());
    }
    let period_minutes = minutes(&rule.query_period)?;
    if period_minutes > MAX_PERIOD {
        return Err(format!("needs {} of logs", rule.query_period));
    }
    let query = kql::translate(&rule.query, kql::Counting::AsWritten)?;
    // A rule that counts per hour or less finds the same in an hour of logs as
    // in a day of them.
    let period_minutes = match query.span {
        Some(span) if span <= i64::from(HOUR) * MINUTE => HOUR,
        _ => period_minutes.max(HOUR),
    };
    if period_minutes > DAY {
        return Err(format!("needs {} of logs at once", rule.query_period));
    }
    let title = clean(
        rule.name
            .replace("(ASIM Network Session schema)", "")
            .trim(),
    );
    let about = rule.description.trim_matches(['\'', '\n', ' ']);
    let url = format!("{REPOSITORY}/{commit}/{}", file.path.replace(' ', "%20"));
    let build = |query: &kql::Query, id: String, title: String, about: &str, period_minutes| {
        let constants = [
            ("rule_id", id.clone()),
            ("rule_title", title.clone()),
            ("rule_level", level.as_str().to_owned()),
            ("rule_author", "Microsoft".to_owned()),
            ("rule_about", clean(about)),
            ("rule_url", clean(&url)),
            ("source_stream", "unifi".to_owned()),
        ]
        .map(|(name, value)| format!("{} AS {name}", string_literal(&value)))
        .join(", ");
        Ok::<_, String>(Rule {
            id,
            title,
            level,
            sql: matches_sql(query, &constants)?,
            period_minutes,
            origin: Origin::Sentinel,
        })
    };
    let id = rule.id.to_ascii_lowercase();
    let mut daily = None;
    if query.regular && query.span.is_some() {
        match kql::translate(&rule.query, kql::Counting::PerDay) {
            Ok(query) => {
                daily = Some(build(
                    &query,
                    format!("{id}-daily"),
                    format!("{title}, counted per day"),
                    &format!("{DAILY} {about}"),
                    DAY,
                )?);
            }
            Err(reason) => warn!(rule = id, reason, "a rule cannot count per day"),
        }
    }
    Ok((build(&query, id, title, about, period_minutes)?, daily))
}

/// Gives the results of a rule the same columns as the matches of Sigma rules.
/// The device is the side that is on the home network.
fn matches_sql(query: &kql::Query, constants: &str) -> Result<String, String> {
    if !query.has("SrcIpAddr") {
        return Err("does not say which device it is about".into());
    }
    let other = if query.has("DstIpAddr") {
        "\"DstIpAddr\""
    } else {
        "CAST(NULL AS VARCHAR)"
    };
    let seen = if query.has("TimeGenerated") {
        "\"TimeGenerated\""
    } else {
        NOW
    };
    let detail = query.detail();
    let home = kql::is_private("\"SrcIpAddr\"");
    Ok(format!(
        "SELECT {NOW} AS _timestamp, max(seen) AS last_seen, min(seen) AS first_seen, \
         device, target, max(detail) AS detail, count(*) AS matches, {constants} \
         FROM (SELECT CASE WHEN {home} THEN \"SrcIpAddr\" ELSE {other} END AS device, \
         CASE WHEN {home} THEN {other} ELSE \"SrcIpAddr\" END AS target, \
         {seen} AS seen, {detail} AS detail FROM ({})) \
         GROUP BY device, target",
        query.sql
    ))
}

fn minutes(time: &str) -> Result<u32, String> {
    Timespan::parse(time)
        .ok()
        .and_then(|time| u32::try_from(time.seconds / 60).ok())
        .filter(|minutes| *minutes > 0)
        .ok_or_else(|| format!("runs over {time}, which is not supported"))
}
