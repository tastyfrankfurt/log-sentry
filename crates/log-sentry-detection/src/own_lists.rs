//! Lists that the user adds with a YAML file.

use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};

use reqwest::Url;
use serde::Deserialize;
use thiserror::Error;

use crate::{Format, Level, List, known_lists, network::Network};

const MAX_LISTS: usize = 50;
const MAX_NAME: usize = 40;
const MAX_CATEGORY: usize = 60;

#[derive(Debug, Error)]
pub enum OwnListsError {
    #[error("cannot read your own lists in {path}")]
    Read { path: PathBuf, source: io::Error },
    #[error("the file with your own lists is not valid: {0}")]
    Parse(#[from] yaml_serde::Error),
    #[error("the file with your own lists is not valid: {0}")]
    Invalid(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// Nothing if every entry is commented out.
    lists: Option<Vec<Entry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    url: String,
    format: OwnFormat,
    category: String,
    level: Level,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum OwnFormat {
    Addresses,
    Domains,
    Hosts,
}

pub fn read_own_lists(path: &Path) -> Result<Vec<List>, OwnListsError> {
    let text = fs::read_to_string(path).map_err(|source| OwnListsError::Read {
        path: path.to_owned(),
        source,
    })?;
    parse(&text)
}

/// Adds the user's lists to the others. If something is on several lists, the
/// match gets the name and level of the first. So each goes before the first
/// with a lower level, and neither kind can lower the level of the other.
pub fn add_own_lists(lists: &mut Vec<List>, own: Vec<List>) {
    for list in own {
        let place = lists
            .iter()
            .position(|other| other.level < list.level)
            .unwrap_or(lists.len());
        lists.insert(place, list);
    }
}

fn parse(text: &str) -> Result<Vec<List>, OwnListsError> {
    let file: File = yaml_serde::from_str(text)?;
    let entries = file.lists.unwrap_or_default();
    if entries.len() > MAX_LISTS {
        return Err(OwnListsError::Invalid(format!(
            "it has more than {MAX_LISTS} lists"
        )));
    }
    let mut names: HashSet<String> = known_lists().into_iter().map(|list| list.id).collect();
    let mut lists = Vec::new();
    for entry in entries {
        let name = entry.name.clone();
        let list = entry
            .list()
            .map_err(|problem| OwnListsError::Invalid(format!("list \"{name}\": {problem}")))?;
        if !names.insert(name.clone()) {
            return Err(OwnListsError::Invalid(format!(
                "there are two lists called \"{name}\", or log-sentry already has one"
            )));
        }
        lists.push(list);
    }
    Ok(lists)
}

impl Entry {
    fn list(self) -> Result<List, String> {
        let Self {
            name,
            url,
            format,
            category,
            level,
        } = self;
        // It becomes part of a file name.
        if !(1..=MAX_NAME).contains(&name.len())
            || name.starts_with('-')
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "a name has at most {MAX_NAME} lower case letters, digits and hyphens"
            ));
        }
        let category = category.trim().to_owned();
        if !(1..=MAX_CATEGORY).contains(&category.chars().count())
            || category.chars().any(char::is_control)
        {
            return Err(format!(
                "a category is one line of at most {MAX_CATEGORY} characters"
            ));
        }
        let url = address(&url)?;
        // Without the path, because that can hold a personal key.
        let home_page = url.origin().ascii_serialization();
        Ok(List {
            rule_id: format!("own_{}", name.replace('-', "_")),
            title: format!("{name} list ({category})"),
            author: url.host_str().unwrap_or_default().to_owned(),
            about: format!(
                "A list that the owner of this network added. Its category is: {category}. It can \
                 have mistakes. For a domain, the Pi-hole may have blocked the lookup."
            ),
            home_page,
            files: vec![url.into()],
            format: match format {
                OwnFormat::Addresses => Format::Addresses,
                OwnFormat::Domains => Format::Domains,
                OwnFormat::Hosts => Format::Hosts,
            },
            level,
            port: None,
            id: name,
        })
    }
}

fn address(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|error| format!("its url is not valid: {error}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("do not put a user name or password in the url".into());
    }
    let host = url.host_str().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let at_home = Network::parse(host).is_some_and(Network::is_local);
    match url.scheme() {
        "https" => Ok(url),
        "http" if at_home => Ok(url),
        _ => Err(
            "its url has to start with https://. Only an address in your own network, \
                  such as http://192.168.1.5/list.txt, can use http"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, level: &str) -> String {
        format!(
            "  - name: {name}\n    url: https://lists.example.net/key/a.txt\n    \
             format: hosts\n    category: phishing\n    level: {level}\n"
        )
    }

    fn error(text: &str) -> String {
        parse(text).unwrap_err().to_string()
    }

    #[test]
    fn reads_the_example() {
        let text = include_str!("../../../lists.example.yaml");
        assert!(parse(text).unwrap().is_empty());
        // The lists in it are commented out.
        let (_, commented) = text.split_once("\nlists:\n").unwrap();
        let lists = parse(&format!("lists:\n{}", commented.replace('#', ""))).unwrap();
        let formats: Vec<_> = lists.iter().map(|list| list.format).collect();
        assert_eq!(formats, [Format::Addresses, Format::Domains, Format::Hosts]);
    }

    #[test]
    fn keeps_a_key_in_the_url_out_of_matches() {
        let lists = parse(&format!("lists:\n{}", entry("my-list", "critical"))).unwrap();
        let list = &lists[0];
        assert_eq!(list.rule_id, "own_my_list");
        assert_eq!(list.title, "my-list list (phishing)");
        assert_eq!(list.author, "lists.example.net");
        assert_eq!(list.home_page, "https://lists.example.net");
        assert_eq!(list.files, ["https://lists.example.net/key/a.txt"]);
        assert_eq!(list.level, Level::Critical);
    }

    #[test]
    fn explains_mistakes() {
        let good = format!("lists:\n{}", entry("mine", "high"));
        assert!(parse(&good).is_ok());
        for (old, new, expected) in [
            ("mine", "../mine", "lower case"),
            ("mine", "Mine", "lower case"),
            ("mine", "firehol", "already has one"),
            ("https:", "http:", "https://"),
            ("https:", "file:", "https://"),
            ("https://", "https://me:secret@", "password"),
            ("hosts", "csv", "addresses"),
            ("phishing", "''", "category"),
            ("high", "urgent", "critical"),
            ("level: high", "", "level"),
            ("category", "kind", "unknown field"),
        ] {
            let error = error(&good.replacen(old, new, 1));
            assert!(error.contains(expected), "{new}: {error}");
        }
        let twice = format!("lists:\n{0}{0}", entry("mine", "high"));
        assert!(error(&twice).contains("two lists"));
        let home = good.replace("https://lists.example.net", "http://192.168.1.5:8080");
        assert!(parse(&home).is_ok());
    }

    #[test]
    fn no_list_lowers_the_level_of_another() {
        let text = [("low", "low"), ("medium", "medium"), ("high", "high")]
            .map(|(name, level)| entry(name, level))
            .concat();
        let own = parse(&format!("lists:\n{text}")).unwrap();
        let mut lists = known_lists();
        add_own_lists(&mut lists, own);
        let ids: Vec<&str> = lists.iter().map(|list| list.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "spamhaus",
                "high",
                "dshield",
                "cins",
                "emerging-threats",
                "firehol",
                "hagezi",
                "medium",
                "hagezi-dns",
                "hagezi-dns-addresses",
                "low"
            ]
        );
    }
}
