use std::{fs, path::PathBuf};

use anyhow::{Context, ensure};
use clap::Args;

/// Keeps the instructions, the log lines and the answer inside the model's
/// context.
const MAX_CHARS: usize = 4000;

#[derive(Args)]
pub struct ContextArgs {
    /// File with rules and facts about the network, for the model
    #[arg(long, env = "LOG_SENTRY_CONTEXT", default_value = "CONTEXT.md")]
    context: PathBuf,
}

impl ContextArgs {
    /// Reads the file. A problem is an error and never means "no rules",
    /// because the verdicts depend on them.
    pub fn read(&self) -> anyhow::Result<String> {
        let path = self.context.display();
        let text = fs::read_to_string(&self.context)
            .with_context(|| format!("cannot read the context file {path}"))?
            .replace("\r\n", "\n");
        let text = text.trim_start_matches('\u{feff}').trim();
        ensure!(!text.is_empty(), "the context file {path} is empty");
        let size = text.chars().count();
        ensure!(
            size <= MAX_CHARS,
            "the context file {path} has {size} characters, and the limit is {MAX_CHARS}"
        );
        Ok(text.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(content: &str) -> anyhow::Result<String> {
        let folder = tempfile::tempdir().unwrap();
        let context = folder.path().join("CONTEXT.md");
        fs::write(&context, content).unwrap();
        ContextArgs { context }.read()
    }

    #[test]
    fn reads_the_text_with_any_line_endings() {
        assert_eq!(read("\u{feff}- a\r\n- b\r\n").unwrap(), "- a\n- b");
    }

    #[test]
    fn a_missing_empty_or_long_file_is_an_error() {
        let context = "no-such-file.md".into();
        assert!(ContextArgs { context }.read().is_err());
        assert!(read(" \n").is_err());
        assert!(read(&"x".repeat(MAX_CHARS + 1)).is_err());
    }

    #[test]
    fn the_file_in_the_repository_is_valid() {
        let context = concat!(env!("CARGO_MANIFEST_DIR"), "/../../CONTEXT.md").into();
        assert!(ContextArgs { context }.read().is_ok());
    }
}
