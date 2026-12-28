//! Reads the part of KQL, Microsoft's query language, that counting rules need.
//! Anything else is an error that names what is missing, because a guess could
//! give a rule that never matches. A detection module turns the result into its
//! own query language.

mod parser;
mod token;

pub use parser::{Expr, Item, Program, Stage, parse};

/// How a rule counts connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counting {
    AsWritten,
    /// Counts over a whole day, and looks at the time between connections with
    /// the same destination. This finds what happens only a few times an hour,
    /// also on a device that does much else.
    PerDay,
}

/// The longest query to read.
const MAX_BYTES: usize = 20_000;
