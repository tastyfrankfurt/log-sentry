use std::{env, fs, path::PathBuf};

use anyhow::Context;
use secrecy::SecretString;

/// Reads a secret from the file that `file_variable` names, or else from
/// `variable`. An empty variable counts as not set.
pub fn read(variable: &str, file_variable: &str) -> anyhow::Result<Option<SecretString>> {
    if let Some(path) = env::var_os(file_variable).filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("cannot read the password file {}", path.display()))?;
        return Ok(Some(text.trim_end_matches(['\r', '\n']).into()));
    }
    Ok(env::var(variable)
        .ok()
        .filter(|text| !text.is_empty())
        .map(Into::into))
}
