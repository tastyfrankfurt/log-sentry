use reqwest::Url;
use rsigma_parser::Timespan;
use sentry_core::http::{HttpError, RetryPolicy};
use serde::Deserialize;
use tracing::warn;

use crate::{
    Details, Level, MINUTE, Origin, Progress, Rule, RuleConverter, RuleFile, Skipped, Step,
    download::{DownloadError, download},
    kql,
    rule::{clean, is_uuid},
};

pub const DEFAULT_COMMITS: &str = "https://api.github.com/repos/Azure/Azure-Sentinel/commits";
pub const DEFAULT_FILES: &str = "https://raw.githubusercontent.com/Azure/Azure-Sentinel";
const REPOSITORY: &str = "https://github.com/Azure/Azure-Sentinel/blob";
/// The folder of Microsoft's rules for network connections from any firewall,
/// and the one for lookups in any DNS server. Each has a file that lists its
/// rules, so that new ones are found.
const FOLDERS: [(&str, &str); 2] = [
    (
        "Network Session Essentials",
        "Solution_NetworkSessionEssentials.json",
    ),
    ("DNS Essentials", "Solution_DNS.json"),
];
const SOLUTIONS: &str = "Solutions";
const RULES: &str = "Analytic Rules";
const MAX_RULES: usize = 50;
const MAX_FILE_BYTES: usize = 256 << 10;
/// The longest time that a rule can need.
const MAX_PERIOD: u32 = 2 * 24 * 60;
const HOUR: u32 = 60;
const DAY: u32 = 24 * HOUR;
/// The most time that a rule can compare with.
const MAX_LOOK_BACK: u32 = 14 * DAY;
/// Microsoft's name for all lookups in DNS. How far back the logs go is only known
/// for these.
const LOOKUPS: &str = "_Im_Dns";
/// The name that both kinds of rule have for the device that did something.
const DEVICE: &str = "SrcIpAddr";
/// The other address of a connection.
const OTHER: &str = "DstIpAddr";
/// What Microsoft adds to the names of its rules.
const SUFFIXES: [&str; 2] = ["(ASIM Network Session schema)", "(ASIM DNS Solution)"];
/// How the daily version of a rule differs from Microsoft's.
const DAILY: &str = "Changed by log-sentry to count over a day and for each destination.";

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
    commit: CommitDetails,
}

#[derive(Deserialize)]
struct CommitDetails {
    committer: Committer,
}

#[derive(Deserialize)]
struct Committer {
    /// In UTC and always in the same form, so the text sorts by time.
    date: String,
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
        progress: &dyn Progress,
    ) -> Result<(String, Vec<RuleFile>), DownloadError> {
        progress.show(Step::DownloadingSentinel { files: 0 });
        let commit = self.commit(retry).await?;
        let files = self.files_of(&commit, retry, progress).await?;
        Ok((commit, files))
    }

    /// The newest commit that changed any of the rules.
    pub(crate) async fn commit(&self, retry: &RetryPolicy) -> Result<String, DownloadError> {
        let mut newest: Option<Commit> = None;
        for (folder, _) in FOLDERS {
            let commit = self.commit_of(folder, retry).await?;
            if newest
                .as_ref()
                .is_none_or(|known| known.commit.committer.date < commit.commit.committer.date)
            {
                newest = Some(commit);
            }
        }
        newest
            .map(|commit| commit.sha)
            .ok_or_else(|| invalid("there is no commit"))
    }

    async fn commit_of(&self, folder: &str, retry: &RetryPolicy) -> Result<Commit, DownloadError> {
        let mut url = parse(&self.commits)?;
        url.query_pairs_mut()
            .append_pair("sha", "master")
            .append_pair("path", &format!("{SOLUTIONS}/{folder}"))
            .append_pair("per_page", "1");
        let commits: Vec<Commit> = json(&download(url, MAX_FILE_BYTES, retry).await?)?;
        commits
            .into_iter()
            .next()
            .filter(|commit| {
                commit.sha.len() == 40 && commit.sha.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .ok_or_else(|| invalid("there is no commit"))
    }

    pub(crate) async fn files_of(
        &self,
        commit: &str,
        retry: &RetryPolicy,
        progress: &dyn Progress,
    ) -> Result<Vec<RuleFile>, DownloadError> {
        let mut files = Vec::new();
        for (folder, index) in FOLDERS {
            let index: Index = json(&self.file(commit, &[folder, "Data", index], retry).await?)?;
            if index.rules.len() > MAX_RULES {
                return Err(invalid("there are too many rules"));
            }
            for path in index.rules {
                let name = path
                    .strip_prefix(RULES)
                    .and_then(|path| path.strip_prefix('/'))
                    .filter(|name| name.ends_with(".yaml") && !name.contains(['/', '\\']))
                    .ok_or_else(|| invalid("a rule is not where it should be"))?;
                let bytes = self.file(commit, &[folder, RULES, name], retry).await?;
                files.push(RuleFile {
                    path: format!("{SOLUTIONS}/{folder}/{path}"),
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                });
                progress.show(Step::DownloadingSentinel { files: files.len() });
            }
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
            .push(SOLUTIONS)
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
    /// Only needed by a rule that looks back.
    #[serde(default)]
    query_frequency: String,
    trigger_operator: String,
    trigger_threshold: i64,
    #[serde(default)]
    entity_mappings: Vec<Entity>,
}

/// What a column of the results is about.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entity {
    entity_type: String,
    field_mappings: Vec<FieldMapping>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FieldMapping {
    column_name: String,
}

impl File {
    /// The column with the address, if the rule gives it a name of its own.
    fn renamed_device(&self) -> Option<&str> {
        let mut columns = self
            .entity_mappings
            .iter()
            .filter(|entity| entity.entity_type == "IP")
            .flat_map(|entity| &entity.field_mappings)
            .map(|field| field.column_name.as_str());
        match (columns.next(), columns.next()) {
            (Some(name), None) if name != DEVICE && name != OTHER => Some(name),
            _ => None,
        }
    }
}

/// Turns the rules that fit the logs into searches.
pub fn convert_sentinel(
    commit: &str,
    files: &[RuleFile],
    converter: &dyn RuleConverter,
) -> (Vec<Rule>, Vec<Skipped>) {
    let mut rules: Vec<Rule> = Vec::new();
    let mut skipped = Vec::new();
    for file in files {
        let result = convert(commit, file, converter).and_then(|converted| {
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
fn convert(
    commit: &str,
    file: &RuleFile,
    converter: &dyn RuleConverter,
) -> Result<(Rule, Option<Rule>), String> {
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
    let program = kql::parse(&rule.query);
    let compares = matches!(&program, Ok(it) if it.compares_times());
    let looks_back = compares && matches!(&program, Ok(it) if it.table == LOOKUPS);
    let longest = if looks_back {
        MAX_LOOK_BACK
    } else {
        MAX_PERIOD
    };
    if period_minutes > longest {
        return Err(format!("needs {} of logs", rule.query_period));
    }
    let title = SUFFIXES
        .iter()
        .fold(rule.name.clone(), |name, suffix| name.replace(suffix, ""));
    let title = clean(&title);
    let about = rule.description.trim_matches(['\'', '\n', ' ']);
    let url = format!("{REPOSITORY}/{commit}/{}", file.path.replace(' ', "%20"));
    let details = Details {
        id: rule.id.to_ascii_lowercase(),
        title,
        level,
        author: "Microsoft".into(),
        about: clean(about),
        url: clean(&url),
    };
    let mut program = program?;
    if compares && !looks_back {
        return Err("compares two different times".into());
    }
    if let Some(name) = rule.renamed_device() {
        program.stages.push(kql::Stage::Extend(vec![kql::Item {
            names: vec![DEVICE.into()],
            value: kql::Expr::Name(name.into()),
        }]));
    }
    let found = converter.sentinel(&program, kql::Counting::AsWritten, &details)?;
    if looks_back {
        let every = minutes(&rule.query_frequency)?.max(HOUR);
        let built = Rule {
            look_back_minutes: Some(period_minutes.max(every)),
            ..build(details, found.search, every)
        };
        return Ok((built, None));
    }
    // A rule that counts per hour or less finds the same in an hour of logs as
    // in a day of them.
    let period_minutes = match found.span {
        Some(span) if span <= i64::from(HOUR) * MINUTE => HOUR,
        _ => period_minutes.max(HOUR),
    };
    if period_minutes > DAY {
        return Err(format!("needs {} of logs at once", rule.query_period));
    }
    let mut daily = None;
    if found.regular && found.span.is_some() {
        let details = Details {
            id: format!("{}-daily", details.id),
            title: format!("{}, counted per day", details.title),
            about: clean(&format!("{DAILY} {about}")),
            ..details.clone()
        };
        match converter.sentinel(&program, kql::Counting::PerDay, &details) {
            Ok(found) => daily = Some(build(details, found.search, DAY)),
            Err(reason) => warn!(rule = details.id, reason, "a rule cannot count per day"),
        }
    }
    Ok((build(details, found.search, period_minutes), daily))
}

fn build(details: Details, search: String, period_minutes: u32) -> Rule {
    Rule {
        id: details.id,
        title: details.title,
        level: details.level,
        search,
        period_minutes,
        look_back_minutes: None,
        origin: Origin::Sentinel,
    }
}

fn minutes(time: &str) -> Result<u32, String> {
    Timespan::parse(time)
        .ok()
        .and_then(|time| u32::try_from(time.seconds / 60).ok())
        .filter(|minutes| *minutes > 0)
        .ok_or_else(|| format!("runs over {time}, which is not supported"))
}
