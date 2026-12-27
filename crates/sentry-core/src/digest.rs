use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use thiserror::Error;

const FILE_NAME: &str = "model-digests.json";

#[derive(Debug, Error)]
pub enum DigestError {
    #[error("cannot access the digest record at {path}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the digest record at {path} is not valid JSON")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// How a model's current digest compares with the recorded one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestCheck {
    /// Nothing is recorded for this model yet.
    Unrecorded,
    Matches,
    Changed {
        recorded: String,
    },
}

/// Remembers the digest of each model, so that a changed model is noticed.
#[derive(Debug, Clone)]
pub struct DigestStore {
    path: PathBuf,
}

impl DigestStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join(FILE_NAME),
        }
    }

    pub fn check(&self, model: &str, digest: &str) -> Result<DigestCheck, DigestError> {
        Ok(match self.read()?.remove(model) {
            None => DigestCheck::Unrecorded,
            Some(recorded) if recorded == digest => DigestCheck::Matches,
            Some(recorded) => DigestCheck::Changed { recorded },
        })
    }

    /// Records `digest` as the trusted one, replacing any earlier value.
    pub fn record(&self, model: &str, digest: &str) -> Result<(), DigestError> {
        let mut digests = self.read()?;
        digests.insert(model.to_owned(), digest.to_owned());
        let json = serde_json::to_vec_pretty(&digests).map_err(|source| DigestError::Parse {
            path: self.path.clone(),
            source,
        })?;
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|source| self.io(source))?;
        }
        // Write then rename, so a crash cannot leave a half-written record.
        let partial = self.path.with_extension("json.tmp");
        fs::write(&partial, json).map_err(|source| self.io(source))?;
        fs::rename(&partial, &self.path).map_err(|source| self.io(source))
    }

    fn read(&self) -> Result<BTreeMap<String, String>, DigestError> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|source| DigestError::Parse {
                path: self.path.clone(),
                source,
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(source) => Err(self.io(source)),
        }
    }

    fn io(&self, source: io::Error) -> DigestError {
        DigestError::Io {
            path: self.path.clone(),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_compares_digests() {
        let dir = tempfile::tempdir().unwrap();
        let store = DigestStore::new(&dir.path().join("state"));

        assert_eq!(store.check("m", "a").unwrap(), DigestCheck::Unrecorded);
        store.record("m", "a").unwrap();
        store.record("other", "z").unwrap();
        assert_eq!(store.check("m", "a").unwrap(), DigestCheck::Matches);
        assert_eq!(
            store.check("m", "b").unwrap(),
            DigestCheck::Changed {
                recorded: "a".into()
            }
        );
        store.record("m", "b").unwrap();
        assert_eq!(store.check("m", "b").unwrap(), DigestCheck::Matches);
    }

    #[test]
    fn corrupt_record_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(FILE_NAME), "not json").unwrap();
        let store = DigestStore::new(dir.path());
        assert!(matches!(
            store.check("m", "a"),
            Err(DigestError::Parse { .. })
        ));
    }
}
