//! `import` and `export`: lists in and out of the database. Dates travel as Picket's
//! `picket-first-seen` directives (feeds.md §4), read by picket-rules and written as core's file
//! export writes them.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use jiff::Timestamp;
use picket_download::FeedFormat;
use picket_rules::formats::{Directive, Gives, parse_directive};

use crate::db::{self, Line};
use crate::say;

/// A date given on the command line: RFC 3339, or a day (`2021-06-01`, midnight UTC).
pub fn parse_date(s: &str) -> Result<Timestamp> {
    picket_provider_sdk::time::parse_rfc3339(s)
        .ok_or_else(|| anyhow!("{s:?} isn't a date (2021-06-01 or RFC 3339)"))
}

/// `import`: loads the list at `path` into `file`. A line takes the date of the
/// `picket-first-seen` directive before it, else `first_seen`; a line with neither refuses the
/// import (nothing is written). The earliest date wins; future dates are clamped to now.
pub fn import(
    db_path: &Path,
    file: &str,
    format: FeedFormat,
    first_seen: Option<Timestamp>,
    path: &Path,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let now = Timestamp::now();
    let first_seen = first_seen.map(|t| t.min(now));
    let mut conn = db::open(db_path)?;
    let tx = db::write_tx(&mut conn)?;
    db::ensure_file(&tx, file, format)?;
    let reader = std::io::BufReader::new(
        std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?,
    );
    let mut date = first_seen;
    let (mut lines, mut new) = (0u64, 0u64);
    db::for_each_line(reader, format, |line| {
        match line {
            Line::Comment(body) => match parse_directive(body, now) {
                Some(Directive::Date(t)) => date = Some(t),
                Some(Directive::Reset) => date = first_seen,
                Some(Directive::Invalid) => bail!("unreadable directive {:?}", body.trim()),
                None => {}
            },
            Line::Entry(text, gives) => {
                let Some(d) = date else {
                    bail!(
                        "{text:?} has no date: give --first-seen for lines without a picket-first-seen directive"
                    )
                };
                let d = db::ts(d);
                lines += 1;
                if db::put_record(&tx, file, text, gives, &d, None)? {
                    new += 1;
                }
            }
        }
        Ok(())
    })?;
    tx.commit()?;
    say(
        out,
        format_args!("imported {lines} lines into {file} ({new} new)"),
    )?;
    Ok(())
}

/// `export`: `file`'s records as a list Picket's feed import takes: the lines in order of first
/// sighting, each run of lines that share a date under a `picket-first-seen` directive, and
/// `picket-first-seen: none` at the end.
pub fn export(
    db_path: &Path,
    file: &str,
    since: Option<Timestamp>,
    until: Option<Timestamp>,
    seen_since: Option<Timestamp>,
    out: &mut (dyn Write + Send),
) -> Result<()> {
    let conn = db::open(db_path)?;
    let format = db::file_format(&conn, file)?.ok_or_else(|| anyhow!("the database has no file {file:?}"))?;
    db::rules_format(format)?;
    let c = picket_core::feeds::transfer::comment(format);
    let mut current = String::new();
    let mut marked = Gives::Both;
    db::export_records(&conn, file, since, until, seen_since, |line, gives, first| {
        if first != current {
            writeln!(out, "{c} picket-first-seen: {first}")?;
            first.clone_into(&mut current);
        }
        writeln!(out, "{}{line}", gives.mark(&mut marked))?;
        Ok(())
    })?;
    write!(out, "{}", Gives::Both.mark(&mut marked))?;
    writeln!(out, "{c} picket-first-seen: none")?;
    Ok(())
}
