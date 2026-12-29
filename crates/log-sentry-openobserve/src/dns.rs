//! Lookups in the form that Microsoft's rules for DNS read.

use std::net::IpAddr;

use crate::sigma::{LOOKUP_STREAMS, Stream, all_lookups, one_line};

const SESSIONS: &str = include_str!("../sql/dns_sessions.sql");
const BY_ANSWER: &str = include_str!("../sql/lookups_by_answer.sql");
const PIHOLE_FAILURES: &str = include_str!("../sql/failed_answers.sql");
const UNBOUND_FAILURES: &str = include_str!("../sql/failed_answers_unbound.sql");
/// What Pi-hole logs together with the name.
const PIHOLE_ERRORS: &[&str] = &["NXDOMAIN"];
const UNBOUND_ERRORS: &[&str] = &["NXDOMAIN", "SERVFAIL", "REFUSED"];

/// Where the lookups are, and whether they failed.
#[derive(Debug, Clone, Default)]
pub(crate) struct Lookups {
    /// The resolvers that may ask Unbound, if its lookups are used too.
    unbound: Option<Vec<IpAddr>>,
    /// Whether Unbound also logs how it answered.
    answers: bool,
}

impl Lookups {
    pub(crate) fn add_unbound(&mut self, allowed: &[IpAddr]) {
        self.unbound = Some(allowed.to_vec());
    }

    pub(crate) fn add_unbound_answers(&mut self) {
        self.answers = true;
    }

    pub(crate) fn stream(&self) -> &'static str {
        if self.unbound.is_some() || self.answers {
            LOOKUP_STREAMS
        } else {
            Stream::Pihole.name()
        }
    }

    /// The errors that the logs can show.
    pub(crate) fn errors(&self) -> &'static [&'static str] {
        if self.answers {
            UNBOUND_ERRORS
        } else {
            PIHOLE_ERRORS
        }
    }

    /// The search in `dns_sessions.sql`.
    pub(crate) fn sessions(&self) -> String {
        let lookups = match &self.unbound {
            Some(allowed) => format!("SELECT * FROM {}", all_lookups(allowed)),
            None => format!("SELECT * FROM {}", Stream::Pihole.source()),
        };
        let mut failures = one_line(PIHOLE_FAILURES);
        if self.answers {
            failures = format!("{failures} UNION ALL {}", one_line(UNBOUND_FAILURES));
        }
        let part = |kind: &str, rcode: &str, failures: &str| {
            one_line(BY_ANSWER)
                .replace("{{kind}}", kind)
                .replace("{{rcode}}", &format!("'{rcode}'"))
                .replace("{{failures}}", failures)
                .replace("{{lookups}}", &lookups)
        };
        let mut parts = vec![part("ANTI", "NA", &failures)];
        for rcode in self.errors() {
            let failures = format!("SELECT * FROM ({failures}) WHERE rcode = '{rcode}'");
            parts.push(part("SEMI", rcode, &failures));
        }
        one_line(SESSIONS).replace("{{lookups}}", &parts.join(" UNION ALL "))
    }
}

/// A search that finds a failure if Unbound logs how it answered.
pub(crate) fn unbound_failures() -> String {
    one_line(UNBOUND_FAILURES)
}
