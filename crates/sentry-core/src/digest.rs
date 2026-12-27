use std::{collections::BTreeMap, path::Path};

use crate::{StateError, StateFile};

const FILE_NAME: &str = "model-digests.json";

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
    file: StateFile<BTreeMap<String, String>>,
}

impl DigestStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    pub fn check(&self, model: &str, digest: &str) -> Result<DigestCheck, StateError> {
        Ok(match self.file.read()?.remove(model) {
            None => DigestCheck::Unrecorded,
            Some(recorded) if recorded == digest => DigestCheck::Matches,
            Some(recorded) => DigestCheck::Changed { recorded },
        })
    }

    /// Records `digest` as the trusted one, replacing any earlier value.
    pub fn record(&self, model: &str, digest: &str) -> Result<(), StateError> {
        let mut digests = self.file.read()?;
        digests.insert(model.to_owned(), digest.to_owned());
        self.file.write(&digests)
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
        std::fs::write(dir.path().join(FILE_NAME), "not json").unwrap();
        let store = DigestStore::new(dir.path());
        assert!(matches!(
            store.check("m", "a"),
            Err(StateError::Parse { .. })
        ));
    }
}
