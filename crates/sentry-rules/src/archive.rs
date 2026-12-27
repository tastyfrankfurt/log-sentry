use std::io::{self, Read};

use flate2::read::GzDecoder;
use tar::EntryType;
use thiserror::Error;

/// Folders with rules that are meant for alerting. Sigma advises against
/// alerting on the ones in `rules-threat-hunting`.
///
/// `unsupported/network` has the rules that count matches. Only those are used from it.
const FOLDERS: [&str; 3] = ["rules/", "rules-emerging-threats/", "unsupported/network/"];
/// Stops an archive that unpacks to far more than its own size. The rules
/// unpacked to 52 MB in December 2026.
const MAX_UNPACKED: u64 = 500 << 20;
const MAX_RULE_BYTES: u64 = 256 << 10;
const MAX_HEADER_BYTES: u64 = 4 << 10;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("cannot unpack the rules")]
    Unpack(#[from] io::Error),
    #[error("the archive does not say which commit it was made from")]
    NoCommit,
}

/// A rule file and its path in the Sigma repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFile {
    pub path: String,
    pub text: String,
}

/// The rule files from a GitHub archive of the Sigma repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    pub commit: String,
    pub files: Vec<RuleFile>,
}

impl Archive {
    /// Reads a `.tar.gz` in memory. Nothing is written to disk.
    pub fn read(bytes: &[u8]) -> Result<Self, ArchiveError> {
        let mut archive = tar::Archive::new(GzDecoder::new(bytes).take(MAX_UNPACKED));
        let mut commit = None;
        let mut files = Vec::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            match entry.header().entry_type() {
                // Git puts the commit in a comment at the start.
                EntryType::XGlobalHeader => {
                    let mut text = String::new();
                    entry
                        .by_ref()
                        .take(MAX_HEADER_BYTES)
                        .read_to_string(&mut text)?;
                    commit = commit.or_else(|| find_commit(&text));
                }
                EntryType::Regular if entry.size() <= MAX_RULE_BYTES => {
                    let path = entry.path()?.to_string_lossy().into_owned();
                    // Everything is in one folder, named after the branch.
                    let Some((_, path)) = path.split_once('/') else {
                        continue;
                    };
                    let is_rule = path.ends_with(".yml")
                        && FOLDERS.iter().any(|folder| path.starts_with(folder));
                    if is_rule {
                        let path = path.to_owned();
                        let mut text = String::new();
                        entry.read_to_string(&mut text)?;
                        files.push(RuleFile { path, text });
                    }
                }
                _ => {}
            }
        }
        // The order decides which of two equal rules is kept.
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            commit: commit.ok_or(ArchiveError::NoCommit)?,
            files,
        })
    }
}

fn find_commit(header: &str) -> Option<String> {
    let (_, rest) = header.split_once(" comment=")?;
    let commit = rest.lines().next()?;
    let valid = commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    valid.then(|| commit.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_a_full_commit() {
        let commit = "7e5653f48a85fd2e12f79f2ead7451776e49dce0";
        assert_eq!(
            find_commit(&format!("52 comment={commit}\n")).as_deref(),
            Some(commit)
        );
        assert_eq!(find_commit("20 comment=main\n"), None);
        assert_eq!(find_commit(""), None);
    }
}
