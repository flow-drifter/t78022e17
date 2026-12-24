//! Cron schedules, in UTC and parsed with `croner`: lookup self-tests (providers.md §4
//! "Self-tests") and core's `cron` feed triggers (feed-scheduling.md §1). One parser for both, so
//! the forms, the config check and the schedulers agree: what [`parse`] accepts is what runs, and
//! it runs as written.
//!
//! **The grammar** is croner 5's default, unchanged:
//! - five fields, minute, hour, day of month, month and day of week; or six with a leading
//!   seconds field; or seven with a trailing year as well;
//! - in each field `*`, numbers, ranges (`1-5`), steps (`*/15`, `0-20/2`) and lists of them;
//! - month names (`JAN`–`DEC`) only in the month field and weekday names (`SUN`–`SAT`) only in
//!   the day-of-week field, in any case; Sunday is `0` or `7`;
//! - `L` (last day of the month in day of month, `5L` last Friday in day of week), `W` (nearest
//!   weekday, `15W`, `LW`), `#` (`5#2`, the second Friday) and `?` (same as `*` in either day
//!   field);
//! - day of month and day of week both restricted run on either (`0 0 1,15 * 1`), unless day of
//!   week starts with `+`, which runs on both (`0 0 1 * +1`: the 1st when it is a Monday);
//! - the nicknames `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight` and
//!   `@hourly`.
//!
//! Anything else is refused at save time with the reason, so a mistake is never read as some
//! other valid schedule (#198): a name outside its own field (`mon * * * *`, `0 0 * * jan`) and a
//! bare `L` in day of week (`0 0 * * 1,L`) are refused, where croner 4, and this module's earlier
//! rewrite that kept croner 4's reading, turned them into a schedule nobody wrote.
//! `fixtures/cron/croner4-next-runs.txt` holds croner 4's times; every pattern in it that this
//! grammar accepts keeps them (`selftest`'s golden test). Callers bound the expression's length
//! ([`MAX_CRON`]).

use std::str::FromStr as _;

use jiff::Timestamp;
use jiff::tz::TimeZone;

pub use croner::Cron;
pub use croner::errors::CronError;

/// Parses a schedule (module docs).
pub fn parse(expr: &str) -> Result<Cron, CronError> {
    Cron::from_str(expr)
}

/// The first time after `after` (strictly) on the schedule, if croner finds one.
pub fn next_after(cron: &Cron, after: Timestamp) -> Option<Timestamp> {
    cron.find_next_occurrence(&after.to_zoned_datetime(TimeZone::UTC), false)
        .ok()
        .map(|z| z.timestamp())
}

/// The longest `cron` expression accepted.
pub const MAX_CRON: usize = 128;

/// Parses a self-test schedule ([`parse`], UTC); what the config form refuses.
pub fn parse_cron(expr: &str) -> Result<Cron, String> {
    if expr.len() > MAX_CRON {
        return Err(format!("cron expression over {MAX_CRON} bytes"));
    }
    parse(expr).map_err(|e| format!("invalid cron expression: {}", cron_error(&e)))
}

/// croner's message, unless it quotes part of the expression: croner upper-cases the expression
/// and quotes a field of it (`IllegalCharacters`) or numbers parsed from it (`ComponentError`), a
/// transformed fragment of a secret resolved into the field that the redactor wouldn't know
/// (README §2 "Secrets"; review round 2, CR7). The other variants carry fixed text.
fn cron_error(e: &CronError) -> String {
    match e {
        CronError::IllegalCharacters(_) => "a field holds a character cron doesn't allow".into(),
        CronError::ComponentError(_) => "a field is out of range or malformed".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The grammar of the module docs: names in their own fields, in any case, ranges, steps,
    /// nicknames, `L`, `W`, `#`, `+`, `?`, the seconds and year fields.
    #[test]
    fn the_grammar_parses() {
        for expr in [
            "0 * * * *",
            " 0 0 L * 5L ",
            "5 4 * * sun",
            "0 0 * JAN-MAR MON-FRI",
            "0 0 * * FRI-SUN",
            "0 0 1 jan *",
            "0 0 * feb,mar *",
            "23 0-20/2 * * *",
            "0 0 15W * *",
            "0 0 LW * *",
            "0 0 * * 5#2",
            "0 0 1 * +1",
            "0 0 ? * MON",
            "0 0 * * 7",
            "@weekly",
            "@annually",
            "*/30 * * * * *",
            "0 0 0 * * * 2027",
        ] {
            assert!(parse(expr).is_ok(), "{expr:?}");
        }
    }

    /// #198: a name outside its own field or a bare `L` in day of week is refused, never read
    /// as another schedule; so is anything outside the grammar.
    #[test]
    fn misplaced_names_and_a_bare_l_are_refused() {
        for expr in [
            "0 0 * * jan",
            "0 0 * mon *",
            "mon * * * *",
            "0 0 * feb,mon *",
            "0 0 * JAN-SUN *",
            "0 0 sun * *",
            "0 0 * * 1,L",
            "0 0 * * l,5",
            "0 0 1 * L",
            "0 0 * * L",
            "0 0 1 * +L",
            "0 0 * * dec",
            "60 * * * *",
            "* * * *",
            "0/10 * * * *",
            "not a cron",
            "",
        ] {
            assert!(parse(expr).is_err(), "{expr:?}");
        }
    }
}
