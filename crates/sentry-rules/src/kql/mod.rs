//! Turns the part of KQL, Microsoft's query language, that counting rules need
//! into SQL. Anything else is an error that names what is missing, because a
//! guess could give a rule that never matches.

mod parser;
mod sql;
mod token;

pub(crate) use sql::{Counting, PRIVATE, Query, is_private, translate};

/// The longest query to read.
const MAX_BYTES: usize = 20_000;
