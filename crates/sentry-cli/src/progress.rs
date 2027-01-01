use std::{
    fmt,
    io::{self, Write},
    time::Duration,
};

use indicatif::{HumanBytes, MultiProgress, ProgressBar, ProgressStyle};
use log_sentry_detection::{Progress, Step};

/// How often the spinner and the time move, also while a step takes long.
const TICK: Duration = Duration::from_millis(100);

/// Writes log lines to stderr, above the progress bar if there is one.
#[derive(Clone)]
pub struct LogWriter(pub MultiProgress);

impl Write for LogWriter {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.0.suspend(|| io::stderr().write(line))
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stderr().flush()
    }
}

/// Shows on stderr what an update of the rules is doing. Without a terminal it
/// shows nothing.
pub struct UpdateProgress {
    bar: ProgressBar,
    /// For steps of an unknown length.
    spinner: ProgressStyle,
    counted: ProgressStyle,
}

impl UpdateProgress {
    pub fn start(screen: &MultiProgress, message: &'static str) -> anyhow::Result<Self> {
        let spinner = ProgressStyle::with_template("{spinner} {msg} ({elapsed})")?;
        let counted =
            ProgressStyle::with_template("{spinner} {msg} [{bar:30}] {pos}/{len} ({elapsed})")?
                .progress_chars("=> ");
        let bar = screen.add(ProgressBar::new_spinner().with_style(spinner.clone()));
        bar.set_message(message);
        bar.enable_steady_tick(TICK);
        Ok(Self {
            bar,
            spinner,
            counted,
        })
    }

    /// Removes the bar, so that the report can take its place.
    pub fn clear(&self) {
        self.bar.finish_and_clear();
    }

    fn spin(&self, message: String) {
        self.bar.set_style(self.spinner.clone());
        self.bar.set_message(message);
    }
}

/// By hand, because the styles do not have it.
impl fmt::Debug for UpdateProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateProgress").finish_non_exhaustive()
    }
}

impl Progress for UpdateProgress {
    fn show(&self, step: Step) {
        match step {
            Step::DownloadingSigma { bytes } => self.spin(format!(
                "Downloading the Sigma rules, {}",
                HumanBytes(u64::try_from(bytes).unwrap_or(u64::MAX))
            )),
            Step::DownloadingSentinel { files } => {
                self.spin(format!("Downloading Microsoft's rules, {files} files"));
            }
            Step::Trying { done, total } => {
                self.bar
                    .set_length(u64::try_from(total).unwrap_or(u64::MAX));
                self.bar
                    .set_position(u64::try_from(done).unwrap_or(u64::MAX));
                self.bar.set_message("Trying the rules on past logs");
                self.bar.set_style(self.counted.clone());
            }
            Step::Installing => self.spin("Installing the rules".to_owned()),
        }
    }
}
