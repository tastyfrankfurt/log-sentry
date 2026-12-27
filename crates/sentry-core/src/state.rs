use std::{
    fs, io,
    marker::PhantomData,
    path::{Path, PathBuf},
};

use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("cannot access the state file {path}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the state file {path} is not valid")]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// A small JSON file that keeps a value between runs.
#[derive(Debug, Clone)]
pub struct StateFile<T> {
    path: PathBuf,
    value: PhantomData<fn() -> T>,
}

impl<T: Default + Serialize + DeserializeOwned> StateFile<T> {
    pub fn new(state_dir: &Path, name: &str) -> Self {
        Self {
            path: state_dir.join(name),
            value: PhantomData,
        }
    }

    /// Reads the value, or its default if the file does not exist yet.
    pub fn read(&self) -> Result<T, StateError> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|source| self.parse(source)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(T::default()),
            Err(source) => Err(self.io(source)),
        }
    }

    pub fn write(&self, value: &T) -> Result<(), StateError> {
        let json = serde_json::to_vec_pretty(value).map_err(|source| self.parse(source))?;
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|source| self.io(source))?;
        }
        // Write then rename, so a crash cannot leave a half-written file.
        let partial = self.path.with_extension("json.tmp");
        fs::write(&partial, json).map_err(|source| self.io(source))?;
        fs::rename(&partial, &self.path).map_err(|source| self.io(source))
    }

    fn io(&self, source: io::Error) -> StateError {
        StateError::Io {
            path: self.path.clone(),
            source,
        }
    }

    fn parse(&self, source: serde_json::Error) -> StateError {
        StateError::Parse {
            path: self.path.clone(),
            source,
        }
    }
}
