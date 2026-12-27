//! Timestamps: RFC 3339 with microseconds, UTC (api.md §5).
//!
//! [`Timestamp`] is jiff's, built without its serde feature: a serialized timestamp field names
//! one of the adapters below ([`micros`], [`micros_opt`], [`autosi`], [`autosi_opt`]), so none
//! takes jiff's own form, which trims trailing zeros and matches neither stored form (README §2
//! "Compatibility": what N−1 stored or sent stays byte-identical). Every picket time is UTC; jiff
//! is built without a time-zone database.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use jiff::civil;
use jiff::tz::Offset;

pub use jiff::{SignedDuration, Timestamp};

/// Formats a timestamp as RFC 3339 with exactly six fractional digits (truncated, never rounded)
/// and a `Z` suffix: the storage and wire form (api.md §5).
pub fn format_micros(ts: &Timestamp) -> String {
    // `YYYY-MM-DDTHH:MM:SS.ffffffZ`: one allocation.
    let mut s = String::with_capacity(27);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = write!(s, "{ts:.6}");
    s
}

/// Formats a timestamp as RFC 3339 in whole seconds with a `Z` suffix (the helper's
/// `last_repair`, api.md §4; GitHub's `since` parameter).
pub fn format_secs(ts: &Timestamp) -> String {
    format!("{ts:.0}")
}

/// The form chrono's default serde wrote, kept for the JSON that has always used it (the
/// download modules' states in `feed_state.last_json`, verdict delta lines): RFC 3339 with 0, 3,
/// 6 or 9 fractional digits, the fewest that hold the instant exactly, and `Z`.
pub fn format_autosi(ts: &Timestamp) -> String {
    AutoSi(*ts).to_string()
}

/// [`format_autosi`] as a `Display`, for writing without an intermediate `String`.
struct AutoSi(Timestamp);

impl fmt::Display for AutoSi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.0;
        let ns = t.subsec_nanosecond();
        if ns == 0 {
            write!(f, "{t:.0}")
        } else if ns % 1_000_000 == 0 {
            write!(f, "{t:.3}")
        } else if ns % 1_000 == 0 {
            write!(f, "{t:.6}")
        } else {
            write!(f, "{t:.9}")
        }
    }
}

/// Why [`parse`] refused a timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Not RFC 3339 date-time text as chrono read it, or no such date or time.
    Invalid,
    /// A real date and time past the end of the timestamp range
    /// (9999-12-30T22:00:00.999999999Z): chrono read those, a [`Timestamp`] can't hold them.
    OutOfRange,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ParseError::Invalid => "not an RFC 3339 timestamp",
            ParseError::OutOfRange => "an RFC 3339 timestamp past 9999-12-30T22:00:00.999999999Z",
        })
    }
}

impl std::error::Error for ParseError {}

/// Reads RFC 3339 date-time text (§5.6) exactly as chrono's `parse_from_rfc3339` did, so every
/// stored or received timestamp reads as before and nothing more is accepted (README §2
/// "Compatibility", "Untrusted input"): `YYYY-MM-DD`, `T`, `t` or a space, `HH:MM:SS`, an
/// optional `.` and digits (those past the ninth dropped), then `Z`, `z` or `±HH:MM` up to
/// ±23:59 (U+2212 `−` is a minus too). A leap second (`:60`) reads as `:59`.
///
/// jiff's own reader also takes `T10:22Z`, `+0200`, `+02`, `,5`, `[…]` annotations, the basic
/// format, signed six-digit years and offsets to ±25:59, so it never reads stored or received
/// text.
pub fn parse(s: &str) -> Result<Timestamp, ParseError> {
    let (dt, offset) = parse_parts(s.as_bytes()).ok_or(ParseError::Invalid)?;
    offset.to_timestamp(dt).map_err(|_| ParseError::OutOfRange)
}

/// The civil date-time and offset of RFC 3339 text in chrono's profile ([`parse`]).
fn parse_parts(b: &[u8]) -> Option<(jiff::civil::DateTime, jiff::tz::Offset)> {
    // The number in `b[at..at + len]`, all ASCII digits.
    let num = |at: usize, len: usize| -> Option<i32> {
        b.get(at..at + len)?.iter().try_fold(0i32, |n, c| {
            c.is_ascii_digit().then(|| n * 10 + i32::from(c - b'0'))
        })
    };
    let at = |i: usize| b.get(i).copied();
    let year = i16::try_from(num(0, 4)?).ok()?;
    let month = i8::try_from(num(5, 2)?).ok()?;
    let day = i8::try_from(num(8, 2)?).ok()?;
    let hour = i8::try_from(num(11, 2)?).ok()?;
    let minute = i8::try_from(num(14, 2)?).ok()?;
    let second = i8::try_from(num(17, 2)?).ok()?;
    let shaped = at(4) == Some(b'-')
        && at(7) == Some(b'-')
        && matches!(at(10), Some(b'T' | b't' | b' '))
        && at(13) == Some(b':')
        && at(16) == Some(b':');
    if !shaped || second > 60 {
        return None;
    }
    let mut i = 19;
    let mut nanos = 0i32;
    if at(i) == Some(b'.') {
        let digits = b.get(i + 1..)?.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        // The first nine digits, as nanoseconds; chrono dropped the rest.
        let kept = digits.min(9);
        nanos = num(i + 1, kept)?;
        for _ in kept..9 {
            nanos *= 10;
        }
        i += 1 + digits;
    }
    let rest = b.get(i..)?;
    let offset_secs = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => offset_secs(*sign == b'-', [*h1, *h2, *m1, *m2])?,
        // U+2212 MINUS SIGN.
        [0xe2, 0x88, 0x92, h1, h2, b':', m1, m2] => offset_secs(true, [*h1, *h2, *m1, *m2])?,
        _ => return None,
    };
    let dt = jiff::civil::DateTime::new(year, month, day, hour, minute, second.min(59), nanos).ok()?;
    let offset = jiff::tz::Offset::from_seconds(offset_secs).ok()?;
    Some((dt, offset))
}

/// An offset's seconds from its `HHMM` digits: at most 23:59, as RFC 3339's `time-numoffset`.
fn offset_secs(negative: bool, hhmm: [u8; 4]) -> Option<i32> {
    if !hhmm.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let [h1, h2, m1, m2] = hhmm.map(|c| i32::from(c - b'0'));
    let (hours, minutes) = (h1 * 10 + h2, m1 * 10 + m2);
    if hours > 23 || minutes > 59 {
        return None;
    }
    let secs = hours * 3600 + minutes * 60;
    Some(if negative { -secs } else { secs })
}

/// Clamps a received timestamp to the receiver's clock (README §2, Untrusted input): never later
/// than `now`.
pub fn clamp_to_now(ts: Timestamp, now: Timestamp) -> Timestamp {
    if ts > now { now } else { ts }
}

/// `ts + d`, saturating at the ends of the timestamp range. jiff's range ends at
/// 9999-12-30T22:00:00.999999999Z, so a long duration from config, input or storage overflows
/// where it didn't under chrono; `+` would panic.
pub fn saturating_add(ts: Timestamp, d: SignedDuration) -> Timestamp {
    ts.checked_add(d).unwrap_or(if d.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

/// `ts - d`, saturating at the ends of the timestamp range (see [`saturating_add`]).
pub fn saturating_sub(ts: Timestamp, d: SignedDuration) -> Timestamp {
    ts.checked_sub(d).unwrap_or(if d.is_negative() {
        Timestamp::MAX
    } else {
        Timestamp::MIN
    })
}

/// Deserializes an RFC 3339 string through [`parse`] without copying it.
struct Rfc3339;

impl serde::de::Visitor<'_> for Rfc3339 {
    type Value = Timestamp;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an RFC 3339 timestamp")
    }

    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Timestamp, E> {
        parse(s).map_err(E::custom)
    }
}

/// A timestamp read as RFC 3339, for the `Option` adapters.
struct Read(Timestamp);

impl<'de> serde::Deserialize<'de> for Read {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_str(Rfc3339).map(Read)
    }
}

/// Serde adapter writing a [`Timestamp`] as RFC 3339 with microseconds ([`format_micros`]).
pub mod micros {
    use super::{Rfc3339, Timestamp};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Timestamp, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(&format_args!("{ts:.6}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Timestamp, D::Error> {
        de.deserialize_str(Rfc3339)
    }
}

/// Serde adapter for `Option<Timestamp>` written as RFC 3339 with microseconds, or `null`.
pub mod micros_opt {
    use super::{Read, Timestamp};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Option<Timestamp>, ser: S) -> Result<S::Ok, S::Error> {
        match ts {
            Some(t) => super::micros::serialize(t, ser),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Timestamp>, D::Error> {
        Ok(Option::<Read>::deserialize(de)?.map(|r| r.0))
    }
}

/// Serde adapter writing a [`Timestamp`] in chrono's default serde form ([`format_autosi`]).
pub mod autosi {
    use super::{AutoSi, Rfc3339, Timestamp};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Timestamp, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(&AutoSi(*ts))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Timestamp, D::Error> {
        de.deserialize_str(Rfc3339)
    }
}

/// Serde adapter for `Option<Timestamp>` in chrono's default serde form, or `null`.
pub mod autosi_opt {
    use super::{Read, Timestamp};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Option<Timestamp>, ser: S) -> Result<S::Ok, S::Error> {
        match ts {
            Some(t) => super::autosi::serialize(t, ser),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Timestamp>, D::Error> {
        Ok(Option::<Read>::deserialize(de)?.map(|r| r.0))
    }
}

/// RFC 3339 date or date-time; UTC when no zone is given (feeds.md §4). Read as chrono read
/// it: a date-time with an offset through [`parse`], the other forms with
/// strptime ([`naive_utc`]). A real date past the end of the timestamp range (`9999-12-31`, a
/// common "never") reads as [`Timestamp::MAX`], which the run's time then clamps, as before. A text
/// longer than any date is none, and isn't copied.
pub fn parse_rfc3339(v: &str) -> Option<Timestamp> {
    if v.len() > MAX_RFC3339 {
        return None;
    }
    if v.len() == 10 {
        return naive_utc(&format!("{v}T00:00:00"));
    }
    let norm: String = v
        .chars()
        .map(|c| {
            if c == 't' || c == ' ' {
                'T'
            } else if c == 'z' {
                'Z'
            } else {
                c
            }
        })
        .collect();
    match parse(&norm) {
        Ok(t) => return Some(t),
        Err(ParseError::OutOfRange) => return Some(Timestamp::MAX),
        Err(ParseError::Invalid) => {}
    }
    naive_utc(&cut_fraction(&norm))
}

/// The longest text read as a date, well past one with nanoseconds and an offset (35 bytes).
const MAX_RFC3339: usize = 64;
/// strptime's form of a date-time without a zone.
const NAIVE: &str = "%Y-%m-%dT%H:%M:%S%.f";
/// The years chrono's dates held; a signed year outside them was refused.
const CHRONO_YEARS: std::ops::RangeInclusive<i64> = -262_143..=262_142;

/// A date-time without a zone, in UTC, read as chrono's `%Y-%m-%dT%H:%M:%S%.f` read it: an
/// unsigned year of up to four digits, or a signed one of any length within chrono's years
/// (`+002026`, `+10000`, `-0001`; jiff's `%Y` takes four digits at most). Past the timestamp
/// range it saturates.
fn naive_utc(s: &str) -> Option<Timestamp> {
    if !s.starts_with(['+', '-']) {
        return Some(utc(civil::DateTime::strptime(NAIVE, s).ok()?));
    }
    let digits = s.get(1..)?.bytes().take_while(u8::is_ascii_digit).count();
    let (year, rest) = s.split_at_checked(digits.checked_add(1)?)?;
    let year: i64 = year.parse().ok()?;
    if !CHRONO_YEARS.contains(&year) {
        return None;
    }
    // The rest under a leap-year stand-in, so 02-29 reads; the real year is checked here.
    let dt = civil::DateTime::strptime(NAIVE, format!("2000{rest}")).ok()?;
    let leap = year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
    if dt.month() == 2 && dt.day() == 29 && !leap {
        return None;
    }
    Some(match i16::try_from(year) {
        Ok(y) if (-9999..=9999).contains(&y) => utc(dt.with().year(y).build().ok()?),
        _ if year < 0 => Timestamp::MIN,
        _ => Timestamp::MAX,
    })
}

/// `dt` in UTC, saturating at the ends of the timestamp range.
fn utc(dt: civil::DateTime) -> Timestamp {
    Offset::UTC.to_timestamp(dt).unwrap_or(if dt.year() < 0 {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

/// `s` without the fraction digits past the ninth, which chrono's `%.f` dropped (jiff's refuses
/// them).
fn cut_fraction(s: &str) -> Cow<'_, str> {
    let Some((date_time, frac)) = s.split_once('.') else {
        return Cow::Borrowed(s);
    };
    let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
    match (frac.get(..9), frac.get(digits..)) {
        (Some(kept), Some(tail)) if digits > 9 => Cow::Owned(format!("{date_time}.{kept}{tail}")),
        _ => Cow::Borrowed(s),
    }
}
