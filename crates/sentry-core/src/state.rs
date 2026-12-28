use std::{
    fs::{self, File, TryLockError},
    io,
    marker::PhantomData,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tracing::info;

/// Between two tries to get a lock.
const LOCK_POLL: Duration = Duration::from_millis(100);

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

/// Keeps other programs from changing a value. It ends when this is dropped,
/// also if the program crashes.
#[derive(Debug)]
pub struct StateLock {
    _file: File,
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

    /// Waits until no other program or task has the lock. Whoever changes the
    /// value has to hold it from the read to the write, or a change that
    /// someone else makes in between is lost. Reading alone does not need it.
    pub async fn lock(&self) -> Result<StateLock, StateError> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|source| self.io(source))?;
        }
        let file =
            File::create(self.path.with_extension("lock")).map_err(|source| self.io(source))?;
        let mut waiting = false;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StateLock { _file: file }),
                Err(TryLockError::WouldBlock) => {
                    if !waiting {
                        info!(path = %self.path.display(), "waiting for another change to finish");
                    }
                    waiting = true;
                    tokio::time::sleep(LOCK_POLL).await;
                }
                Err(TryLockError::Error(source)) => return Err(self.io(source)),
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_one_can_hold_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let [first, second] = [(); 2].map(|()| StateFile::<u32>::new(dir.path(), "x.json"));
        let wait = LOCK_POLL * 3;

        let held = first.lock().await.unwrap();
        assert!(tokio::time::timeout(wait, second.lock()).await.is_err());
        drop(held);
        assert!(tokio::time::timeout(wait, second.lock()).await.is_ok());
    }
}
