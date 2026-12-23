//! An edge's diagnostic lines, one page at a time (#418): what core asks an edge for and what the
//! edge answers. The edge reads its log files and its in-memory buffer (`picket_edge::diag_read`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// The most lines a page holds.
pub const PAGE_RECORDS: usize = 200;
/// The most bytes of line text a page holds (at least one line): its JSON stays well inside a
/// session message even when every character needs escaping.
pub const PAGE_BYTES: usize = 128 << 10;
/// The longest line text in a page; a longer line is cut, marked with `…`. Also the longest line
/// core and the edge log ([`capped`]), without the time the edge's log file adds. Picket's own longest lines are lists of ids: every
/// bundle an edge holds (512 ids of at most 64 bytes, about 34 KB) or the feeds a provider's
/// listing added (about 14 KB at the default `feeds.max_per_provider`). Only a core line that
/// names many hundreds of feeds loses the end of its list.
pub const MAX_LINE: usize = 64 << 10;
/// The longest text filter, in characters.
pub const MAX_QUERY_TEXT: usize = 256;

/// How a cut line ends.
const CUT: &str = "…\n";

/// How much of a line is formatted: past [`MAX_LINE`], so that redaction, which comes next, sees
/// whole any secret around the final cut ([`capped`]) and none is left in part.
const MAX_FORMATTED: usize = 2 * MAX_LINE;

/// Writes the line `format` formats to `out`, stopping `format` once the line is over twice
/// [`MAX_LINE`]: it is cut at a character boundary and ends in `…`. For the log's event
/// formatters, so text a dependency logs (a client may have chosen it) is never held whole. The
/// line is then redacted and cut to [`MAX_LINE`] ([`capped`]).
pub fn capped_line(
    out: &mut dyn fmt::Write,
    format: impl FnOnce(&mut CappedWriter<'_>) -> fmt::Result,
) -> fmt::Result {
    let mut w = CappedWriter {
        out,
        room: MAX_FORMATTED - CUT.len(),
        cut: false,
    };
    let formatted = format(&mut w);
    if w.cut { w.out.write_str(CUT) } else { formatted }
}

/// `line`, already redacted, cut to at most [`MAX_LINE`] bytes at a character boundary, ending
/// in `…`.
pub fn capped(mut line: String) -> String {
    if line.len() > MAX_LINE {
        line.truncate(line.floor_char_boundary(MAX_LINE - CUT.len()));
        line.push_str(CUT);
    }
    line
}

/// What [`capped_line`] gives its formatter: an error once the line is cut.
pub struct CappedWriter<'a> {
    out: &'a mut dyn fmt::Write,
    room: usize,
    cut: bool,
}

impl fmt::Write for CappedWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.cut {
            return Err(fmt::Error);
        }
        let fits = &s[..s.floor_char_boundary(self.room)];
        self.room -= fits.len();
        self.cut = fits.len() < s.len();
        self.out.write_str(fits)?;
        if self.cut { Err(fmt::Error) } else { Ok(()) }
    }
}

/// Which process wrote a line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// picket-edge, the service.
    #[default]
    Edge,
    /// picket-edge-helper.
    Helper,
    /// picket-edge-update.
    Updater,
}

/// How severe a line is, least first. A line that names no level (picket-edge-update's) is
/// `info`; a panic is `error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// Which lines to give: one source's, newest first, older than `cursor` when one is given.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Query {
    pub source: Source,
    /// This severity or a worse one.
    pub severity: Option<Severity>,
    /// Written at or after this time.
    #[serde(with = "crate::time::micros_opt")]
    pub from: Option<Timestamp>,
    /// Written before this time.
    #[serde(with = "crate::time::micros_opt")]
    pub to: Option<Timestamp>,
    /// The line holds this, ignoring case (at most [`MAX_QUERY_TEXT`] characters).
    pub text: Option<String>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Lines wanted (at most [`PAGE_RECORDS`]; 0 means that many).
    pub limit: usize,
}

/// One line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    /// Opaque, unique among the edge's lines.
    pub id: String,
    /// When the edge wrote it.
    #[serde(with = "crate::time::micros")]
    pub at: Timestamp,
    pub severity: Severity,
    /// The line, redacted where it was written, without its time, source or level.
    pub text: String,
}

/// Why some lines older than the query's cursor (or than the newest, without one) are missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// The in-memory buffer (lines written while the SSD wasn't taking them) was full and dropped
    /// lines older than those it holds. Said on the page that reaches the oldest line held.
    Dropped,
    /// The edge restarted since the cursor was given: the lines its buffer held then are gone.
    Restarted,
    /// Retention deleted the log file the cursor was in, or older rotated files before the oldest
    /// file still kept in the requested range. Retention deletes the oldest first, so older files
    /// are taken to be gone and paging goes on through the buffer only; an older file a failed
    /// deletion left behind is read again from the newest page.
    Removed,
    /// The edge could not read a log file or its retention metadata.
    Unreadable,
}

/// A page of lines, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Page {
    pub items: Vec<Line>,
    /// Pass as `cursor` for older lines; `None` when the page reaches the oldest line held.
    pub next_cursor: Option<String>,
    /// Lines are missing, and why; empty when none are known to be.
    pub gaps: Vec<Gap>,
}

/// core → edge (session `diag_request`): one page, answered by a [`Reply`] with the same `id`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Request {
    pub id: u64,
    pub query: Query,
}

/// Why an edge gave no page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyError {
    /// The cursor isn't one the edge gave.
    BadCursor,
    /// The edge is still reading the page asked for before.
    Busy,
}

/// edge → core (session `diag_reply`): the page a [`Request`] asked for, or why there is none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reply {
    pub id: u64,
    pub page: Option<Page>,
    pub error: Option<ReplyError>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_line_is_cut_while_it_is_written() {
        use fmt::Write as _;
        let mut out = String::new();
        capped_line(&mut out, |w| writeln!(w, "short é")).unwrap();
        assert_eq!(out, "short é\n");

        let mut out = String::new();
        let mut pieces = 0;
        capped_line(&mut out, |w| {
            w.write_str("x")?;
            loop {
                pieces += 1;
                w.write_str("ééé")?;
            }
        })
        .unwrap();
        assert!(
            pieces <= MAX_FORMATTED / 6 + 1,
            "the formatter is stopped: {pieces}"
        );
        assert!(
            out.len() <= MAX_FORMATTED && out.len() > MAX_FORMATTED - 8,
            "{}",
            out.len()
        );
        assert!(out.ends_with("é…\n"));

        let line = capped(out);
        assert!(
            line.len() <= MAX_LINE && line.len() > MAX_LINE - 8,
            "{}",
            line.len()
        );
        assert!(line.ends_with("é…\n"));
    }
}
