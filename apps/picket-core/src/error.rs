//! Errors shared across core.

use std::fmt;

/// `EX_CONFIG`: what core's files say makes a start impossible, and a restart can't change it: no
/// marker, a missing `core.db`, a database of another schema version than the binary's (never
/// migrated), a provider with an unknown module. The units list it in `RestartPreventExitStatus=` so
/// systemd leaves core stopped. A read or write that failed says nothing of the kind: it is a 1
/// ([`ExitError::failed`]).
pub const EXIT_CONFIG: u8 = 78;

/// `EX_TEMPFAIL`: another picket-core process holds the data directory's lock. Not 78: the
/// other process may stop, so a restart can succeed.
pub const EXIT_IN_USE: u8 = 75;

/// An error that ends the process with a specific exit code and a message for the operator.
#[derive(Debug, Clone)]
pub struct ExitError {
    pub code: u8,
    pub message: String,
}

impl ExitError {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Exit 78 (`EX_CONFIG`).
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(EXIT_CONFIG, message)
    }

    /// Exit 1: a start failure a restart may fix (a file that can't be read or written, a full disk, a
    /// busy database, a bind error, certificate issuance).
    pub fn failed(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }
}

impl fmt::Display for ExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExitError {}

/// Errors from core's services, mapped to UI API statuses by the web module.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    /// A conflict the caller must tell apart from others (`409` with this code instead of
    /// `conflict`; api.md §2 error shape): e.g. `lanca_root_changed`, a rotation asked for from
    /// a LAN CA root another change replaced.
    #[error("{1}")]
    ConflictCode(&'static str, String),
    #[error("{0}")]
    Invalid(String),
    /// A save that would introduce configuration problems (core.md §2).
    #[error("the change was refused: {}", summarize(.0))]
    Validation(Vec<crate::config::validate::Issue>),
    /// A save that puts feeds that read names with their subdomains where that lets more through
    /// ([`crate::feeds::attach`]): `409 subdomains_review`.
    #[error(
        "{} would let the subdomains of its names through; set {} back, or accept them (accept_subdomains) and save again",
        first_feed(.0),
        reaching(.0)
    )]
    SubdomainsReview(Box<crate::feeds::attach::SubdomainsReview>),
    #[error("{0}")]
    Forbidden(String),
    /// Refused for now, for a reason that passes (e.g. the wall clock isn't synchronised yet,
    /// README §2 Clocks): `503`.
    #[error("{0}")]
    Unavailable(String),
    #[error(transparent)]
    Db(#[from] rusqlite::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

fn first_feed(r: &crate::feeds::attach::SubdomainsReview) -> String {
    let first = r.feeds.first().map_or("a feed", |f| f.feed.as_str());
    match r.total {
        0 | 1 => format!("feed {first:?}"),
        n => format!("feed {first:?} (and {} more)", n - 1),
    }
}

fn reaching(r: &crate::feeds::attach::SubdomainsReview) -> String {
    use crate::config::model::ReachOption;
    let options = r.feeds.first().map(|f| &f.options);
    let names = options.into_iter().flatten().map(|o| match o {
        ReachOption::DomainsAs => "domains_as",
        ReachOption::AllAsDns => "all_as_dns",
        ReachOption::ImportantAllAsDns => "important_all_as_dns",
    });
    names.collect::<Vec<_>>().join(" and ")
}

fn summarize(issues: &[crate::config::validate::Issue]) -> String {
    let mut s = String::new();
    for (i, issue) in issues.iter().take(3).enumerate() {
        if i > 0 {
            s.push_str("; ");
        }
        s.push_str(&issue.message);
    }
    if issues.len() > 3 {
        s.push_str(&format!(" (and {} more)", issues.len() - 3));
    }
    s
}

pub type CoreResult<T> = Result<T, CoreError>;
