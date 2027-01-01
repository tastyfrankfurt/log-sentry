use std::fmt::Debug;

/// What an update is doing. Each step replaces the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The size is not known in advance, because GitHub does not send it.
    DownloadingSigma { bytes: usize },
    /// Microsoft's rules are in separate files.
    DownloadingSentinel { files: usize },
    /// Trying the rules on past logs, which takes the longest.
    Trying { done: usize, total: usize },
    /// Changing what the log store runs.
    Installing,
}

/// Is told what an update is doing, to show it to a person who waits. It has to
/// return quickly, because the update waits for it.
pub trait Progress: Debug + Send + Sync {
    fn show(&self, step: Step);
}

/// Shows nothing.
impl Progress for () {
    fn show(&self, _: Step) {}
}
