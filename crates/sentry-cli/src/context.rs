use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail, ensure};
use clap::Args;
use tracing::warn;

/// Limits that keep the instructions, the log lines and the answer inside the
/// model's context.
const MAX_RULES: usize = 3000;
const MAX_DEVICE: usize = 1000;
/// Keeps each file short and about one subject.
const MAX_LINES: usize = 150;

/// Folders with rules for one detector. They have the detector's name.
const DETECTORS: [&str; 4] = [
    "failed_lookups",
    "ips_alert",
    "pihole_bypass",
    "sigma_match",
];
const DEVICES: &str = "devices";

#[derive(Args)]
pub struct ContextArgs {
    /// Folder with rules and facts about the network, for the model
    #[arg(long, env = "LOG_SENTRY_CONTEXT", default_value = "context")]
    context: PathBuf,
}

/// What the owner of the network wrote for the model.
pub struct Context {
    /// For every case.
    general: String,
    /// For the cases of one detector.
    detectors: HashMap<&'static str, String>,
    /// For the cases about one device.
    devices: HashMap<IpAddr, String>,
}

impl ContextArgs {
    /// Reads the folder. A problem is an error and never means "no rules",
    /// because the verdicts depend on them.
    pub fn read(&self) -> anyhow::Result<Context> {
        Context::read(&self.context)
            .with_context(|| format!("cannot use the context folder {}", self.context.display()))
    }
}

impl Context {
    fn read(folder: &Path) -> anyhow::Result<Self> {
        let (files, folders) = list(folder)?;
        let general = join(&files)?;
        ensure!(!general.is_empty(), "it has no .md file with rules");
        let mut context = Self {
            general,
            detectors: HashMap::new(),
            devices: HashMap::new(),
        };
        for (name, path) in folders {
            let (files, folders) = list(&path)?;
            ensure!(folders.is_empty(), "{name} cannot have folders in it");
            if name == DEVICES {
                for (name, path) in files {
                    let device = name.parse().with_context(|| {
                        format!("{DEVICES}/{name}.md has to be named after an IP address")
                    })?;
                    let notes = read_text(&path)?;
                    check_size(&format!("{DEVICES}/{name}.md"), &notes, MAX_DEVICE)?;
                    context.devices.insert(device, notes);
                }
            } else if let Some(detector) = DETECTORS.into_iter().find(|known| *known == name) {
                context.detectors.insert(detector, join(&files)?);
            } else {
                // A typing mistake would otherwise leave rules out unseen.
                bail!(
                    "the folder {name} is not {DEVICES} or a detector ({})",
                    DETECTORS.join(", ")
                );
            }
        }
        check_size("the shared rules", &context.for_case("", None), MAX_RULES)?;
        for detector in DETECTORS {
            let label = format!("the shared rules together with {detector}");
            check_size(&label, &context.for_case(detector, None), MAX_RULES)?;
        }
        Ok(context)
    }

    /// Only what applies to one case. The `device` has to come from the
    /// detector and not from a search of the log text, or an attacker could
    /// choose which notes are used.
    pub fn for_case(&self, detector: &str, device: Option<IpAddr>) -> String {
        let mut text = self.general.clone();
        if let Some(rules) = self.detectors.get(detector) {
            text.push('\n');
            text.push_str(rules);
        }
        if let Some((device, notes)) = device.and_then(|device| self.devices.get_key_value(&device))
        {
            text.push_str(&format!("\n\nAbout the device {device}:\n{notes}"));
        }
        text
    }
}

type Entries = Vec<(String, PathBuf)>;

/// The Markdown files, without their extension, and the folders in a folder.
/// Both are sorted by name.
fn list(folder: &Path) -> anyhow::Result<(Entries, Entries)> {
    let (mut files, mut folders) = (Vec::new(), Vec::new());
    for entry in
        fs::read_dir(folder).with_context(|| format!("cannot read {}", folder.display()))?
    {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            folders.push((name.to_owned(), path));
        } else if let Some(name) = name.strip_suffix(".md") {
            files.push((name.to_owned(), path));
        } else {
            warn!(file = %path.display(), "only .md files are used as context");
        }
    }
    files.sort();
    folders.sort();
    Ok((files, folders))
}

fn join(files: &[(String, PathBuf)]) -> anyhow::Result<String> {
    let texts: Vec<_> = files
        .iter()
        .map(|(_, path)| read_text(path))
        .collect::<Result<_, _>>()?;
    Ok(texts.join("\n").trim().to_owned())
}

fn read_text(path: &Path) -> anyhow::Result<String> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .replace("\r\n", "\n");
    let text = text.trim_start_matches('\u{feff}').trim();
    let lines = text.lines().count();
    ensure!(
        lines <= MAX_LINES,
        "{} has {lines} lines, and the limit is {MAX_LINES}",
        path.display()
    );
    let text = without_comments(text)
        .with_context(|| format!("{} has a comment with no end", path.display()))?;
    Ok(text.trim().to_owned())
}

/// Removes `<!-- comments -->`, which say where a rule comes from. The model does
/// not need them. Returns nothing if a comment does not end.
fn without_comments(text: &str) -> Option<String> {
    let mut rest = text;
    let mut kept = String::new();
    while let Some((before, comment)) = rest.split_once("<!--") {
        kept.push_str(before);
        rest = comment.split_once("-->")?.1;
    }
    kept.push_str(rest);
    Some(kept)
}

fn check_size(what: &str, text: &str, limit: usize) -> anyhow::Result<()> {
    let size = text.chars().count();
    ensure!(
        size <= limit,
        "{what} has {size} characters, and the limit is {limit}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(files: &[(&str, &str)]) -> anyhow::Result<Context> {
        let folder = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = folder.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        Context::read(folder.path())
    }

    #[test]
    fn a_case_gets_only_what_applies_to_it() {
        let context = read(&[
            ("b.md", "- second"),
            ("a.md", "\u{feff}- first\r\n- line\r\n"),
            ("notes.txt", "ignored"),
            ("ips_alert/x.md", "- alerts"),
            ("pihole_bypass/x.md", "- resolvers"),
            ("devices/10.0.0.5.md", "A television."),
        ])
        .unwrap();
        let general = "- first\n- line\n- second";
        assert_eq!(context.for_case("other", None), general);
        assert_eq!(
            context.for_case("ips_alert", "10.0.0.5".parse().ok()),
            format!("{general}\n- alerts\n\nAbout the device 10.0.0.5:\nA television.")
        );
        assert_eq!(
            context.for_case("pihole_bypass", "10.0.0.6".parse().ok()),
            format!("{general}\n- resolvers")
        );
    }

    #[test]
    fn mistakes_are_errors() {
        let long = "x".repeat(2000);
        for files in [
            &[][..],
            &[("a.md", " \n")],
            &[("ips_alert/a.md", "- no shared rules")],
            &[("a.md", "- a"), ("ips_alerts/a.md", "- typing mistake")],
            &[("a.md", "- a"), ("ips_alert/deeper/a.md", "- b")],
            &[("a.md", "- a"), ("devices/television.md", "- b")],
            &[("a.md", "- a"), ("devices/10.0.0.5.md", &long)],
            &[("a.md", &long), ("ips_alert/a.md", &long)],
        ] {
            assert!(read(files).is_err(), "{files:?}");
        }
        assert!(Context::read(Path::new("no-such-folder")).is_err());
    }

    #[test]
    fn the_model_does_not_get_comments() {
        let rules = "<!-- from\nsomewhere -->\n- a<!-- b -->\n- c";
        let context = read(&[("a.md", rules)]).unwrap();
        assert_eq!(context.for_case("other", None), "- a\n- c");
        assert!(read(&[("a.md", "- a\n<!-- no end")]).is_err());
        assert!(read(&[("a.md", "<!-- only a comment -->")]).is_err());
    }

    #[test]
    fn a_file_can_have_150_lines() {
        assert!(read(&[("a.md", &"- a\n".repeat(150))]).is_ok());
        assert!(read(&[("a.md", &"- a\n".repeat(151))]).is_err());
    }

    #[test]
    fn the_folder_in_the_repository_is_valid() {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../context");
        assert!(Context::read(Path::new(folder)).is_ok());
    }
}
