use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::{Alert, AlertError, Output, OutputFuture};

const MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Appends each alert to a file as a line of JSON, for a collector such as
/// Vector. A full file is renamed to end in `.1`, replacing the one before.
#[derive(Debug, Clone)]
pub struct FileOutput {
    path: PathBuf,
    max_bytes: u64,
}

impl FileOutput {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            max_bytes: MAX_BYTES,
        }
    }

    fn append(&self, text: &[u8]) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        if fs::metadata(&self.path).is_ok_and(|file| file.len() >= self.max_bytes) {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            fs::rename(&self.path, old)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let length = file.metadata()?.len();
        let result = file.write_all(text).and_then(|()| file.sync_data());
        if result.is_err() {
            // Take back half a line, or the next alert would be joined to it.
            // If this fails too, the first error says more.
            file.set_len(length).ok();
        }
        result
    }
}

impl Output for FileOutput {
    fn name(&self) -> &'static str {
        "file"
    }

    fn send<'a>(&'a self, alerts: &'a [Alert]) -> OutputFuture<'a> {
        Box::pin(async move {
            let mut text = Vec::new();
            for alert in alerts {
                // JSON escapes line breaks, so an alert is always one line.
                serde_json::to_writer(&mut text, alert)?;
                text.push(b'\n');
            }
            self.append(&text).map_err(|source| AlertError::File {
                path: self.path.clone(),
                source,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn starts_a_new_file_when_full() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs/alerts.jsonl");
        let output = FileOutput {
            path: path.clone(),
            max_bytes: 1,
        };
        for time in 1..=3 {
            output.send(&[Alert::test(time)]).await.unwrap();
        }
        let read = |path: &Path| {
            let text = fs::read_to_string(path).unwrap();
            assert_eq!(text.lines().count(), 1);
            serde_json::from_str::<Alert>(&text).unwrap().created_at
        };
        assert_eq!(read(&path), 3);
        assert_eq!(read(&dir.path().join("logs/alerts.jsonl.1")), 2);
    }
}
