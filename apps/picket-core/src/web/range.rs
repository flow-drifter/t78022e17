//! An explicit time range on the UI API's time-scoped reads (UI need A-1).
//!
//! A read takes `from` and `to` (RFC 3339 instants with an offset; the range is half-open,
//! `[from, to)`), beside the preset `window` where it had one: sending both is `400`. The UI
//! resolves a relative range once per refresh and sends it to every panel of a page, so they
//! share one "now". Every answer to a ranged read carries [`RangeUsed`]: the range core actually
//! read, the step it bucketed by (charts), the oldest instant the source still holds, whether
//! `from` was older than that (`clipped`), and whether a limit cut the result (`complete`). A
//! range wholly before what the source holds is `422 range_not_retained` with `retained_from` in
//! the error's details.

use jiff::{SignedDuration, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::error::{ApiError, ApiResult};

/// The longest range a read takes: a year (no source keeps more).
const MAX_SPAN_S: i64 = 366 * 24 * 3600;

/// The longest `from` or `to` it parses.
const MAX_INSTANT: usize = 64;

/// The `from` and `to` query parameters.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct RangeQuery {
    /// The range's start, inclusive (RFC 3339 with an offset, e.g. `2026-11-29T06:36:52Z`). Not
    /// with `window`.
    #[schemars(length(max = MAX_INSTANT), extend("format" = "date-time"))]
    pub from: Option<String>,
    /// The range's end, exclusive (RFC 3339 with an offset); with `from` left out of it, now.
    /// Only with `from`.
    #[schemars(length(max = MAX_INSTANT), extend("format" = "date-time"))]
    pub to: Option<String>,
}

/// A resolved range, `[from, to)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub from: Timestamp,
    pub to: Timestamp,
}

impl Range {
    pub fn secs(&self) -> i64 {
        (self.to - self.from).as_secs()
    }

    /// `[now - secs, now)`: a preset window as a range.
    pub fn ending(now: Timestamp, secs: i64) -> Self {
        Self {
            from: now - SignedDuration::from_secs(secs),
            to: now,
        }
    }

    /// The range clipped to what a source holds from `retained_from` on: `422
    /// range_not_retained` when it ends at or before that; else the range from the later of
    /// `from` and `retained_from`, and whether `from` was moved.
    pub fn retained(self, retained_from: Timestamp) -> ApiResult<(Self, bool)> {
        if self.to <= retained_from {
            return Err(not_retained(retained_from));
        }
        if self.from < retained_from {
            return Ok((
                Self {
                    from: retained_from,
                    to: self.to,
                },
                true,
            ));
        }
        Ok((self, false))
    }
}

/// `422 range_not_retained`, with `retained_from` in the details.
pub fn not_retained(retained_from: Timestamp) -> ApiError {
    let at = crate::util::ts(&retained_from);
    ApiError::new(
        axum::http::StatusCode::UNPROCESSABLE_ENTITY,
        "range_not_retained",
        format!("the range ends before the oldest data core keeps ({at})"),
    )
    .with_details(json!({ "retained_from": at }))
}

fn instant(name: &str, v: &str) -> ApiResult<Timestamp> {
    if v.len() > MAX_INSTANT {
        return Err(ApiError::bad_request(format!("{name}: an RFC 3339 instant")));
    }
    v.parse::<Timestamp>()
        .map_err(|_| ApiError::bad_request(format!("{name}: an RFC 3339 instant with an offset")))
}

impl RangeQuery {
    /// The range asked for, if any: `400` for an unreadable instant, `to` without `from`, an
    /// empty or reversed range, a range longer than a year, or a range sent with `window`
    /// (`window`: whether the read's own `window` parameter was sent).
    pub fn parse(&self, window: bool, now: Timestamp) -> ApiResult<Option<Range>> {
        let from = self.from.as_deref().filter(|s| !s.is_empty());
        let to = self.to.as_deref().filter(|s| !s.is_empty());
        let (from, to) = match (from, to) {
            (None, None) => return Ok(None),
            (None, Some(_)) => return Err(ApiError::bad_request("to is only taken with from")),
            (Some(f), t) => (instant("from", f)?, t.map(|t| instant("to", t)).transpose()?),
        };
        if window {
            return Err(ApiError::bad_request(
                "send either window or from and to, not both",
            ));
        }
        let to = to.unwrap_or(now);
        if to <= from {
            return Err(ApiError::bad_request("from must be before to"));
        }
        let r = Range { from, to };
        if r.secs() > MAX_SPAN_S {
            return Err(ApiError::bad_request("a range is at most 366 days"));
        }
        Ok(Some(r))
    }
}

/// The range core read for an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RangeUsed {
    pub from: String,
    pub to: String,
    /// The bucket the answer's series step by (charts and series); null for a list.
    pub step_s: Option<i64>,
    /// The oldest instant this source still holds; null for one that keeps no history (a live
    /// table read whole).
    pub retained_from: Option<String>,
    /// True when `from` was older than `retained_from` and core answered from `retained_from`.
    pub clipped: bool,
    /// False when a limit cut the result (`incomplete_reason` says which).
    pub complete: bool,
    pub incomplete_reason: Option<String>,
}

impl RangeUsed {
    pub fn new(r: Range, retained_from: Option<Timestamp>, clipped: bool) -> Self {
        Self {
            from: crate::util::ts(&r.from),
            to: crate::util::ts(&r.to),
            step_s: None,
            retained_from: retained_from.map(|t| crate::util::ts(&t)),
            clipped,
            complete: true,
            incomplete_reason: None,
        }
    }

    #[must_use]
    pub fn step(mut self, step_s: i64) -> Self {
        self.step_s = Some(step_s);
        self
    }

    /// Marks the answer cut by a limit.
    pub fn cut(&mut self, reason: impl Into<String>) {
        self.complete = false;
        self.incomplete_reason.get_or_insert_with(|| reason.into());
    }
}

/// The step of a chart over `secs`: the smallest of the usual steps that keeps the chart at
/// about 300 buckets or fewer, never finer than `min_step_s` (a source's sample interval), so a
/// range chosen to the second never suggests per-second samples.
pub fn step_for(secs: i64, min_step_s: i64) -> i64 {
    const STEPS: &[i64] = &[
        10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400,
    ];
    let ceil = |a: i64, b: i64| (a + b - 1) / b;
    let want = ceil(secs.max(0), 300).max(min_step_s).max(1);
    STEPS
        .iter()
        .copied()
        .find(|s| *s >= want)
        .unwrap_or_else(|| 86400 * ceil(want, 86400))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(from: Option<&str>, to: Option<&str>) -> RangeQuery {
        RangeQuery {
            from: from.map(str::to_string),
            to: to.map(str::to_string),
        }
    }

    #[test]
    fn ranges_parse_and_refuse() {
        let now: Timestamp = "2026-11-29T12:00:00Z".parse().unwrap();
        assert_eq!(q(None, None).parse(false, now).unwrap(), None);
        let r = q(Some("2026-11-29T10:00:00+01:00"), None)
            .parse(false, now)
            .unwrap()
            .unwrap();
        assert_eq!(r.secs(), 3 * 3600);
        assert!(q(None, Some("2026-11-29T10:00:00Z")).parse(false, now).is_err());
        assert!(q(Some("2026-11-29T10:00:00Z"), None).parse(true, now).is_err());
        assert!(
            q(Some("2026-11-29T10:00:00"), None).parse(false, now).is_err(),
            "no offset"
        );
        assert!(
            q(Some("2026-11-29T10:00:00Z"), Some("2026-11-29T10:00:00Z"))
                .parse(false, now)
                .is_err()
        );
        assert!(
            q(Some("2020-01-01T00:00:00Z"), None).parse(false, now).is_err(),
            "over a year"
        );
    }

    #[test]
    fn a_range_is_clipped_to_what_is_kept() {
        let r = Range {
            from: "2026-11-29T10:00:00Z".parse().unwrap(),
            to: "2026-11-29T12:00:00Z".parse().unwrap(),
        };
        let kept: Timestamp = "2026-11-29T11:00:00Z".parse().unwrap();
        let (c, clipped) = r.retained(kept).unwrap();
        assert!(clipped);
        assert_eq!(c.from, kept);
        let e = r.retained("2026-11-29T12:00:00Z".parse().unwrap()).unwrap_err();
        assert_eq!(e.code, "range_not_retained");
        assert!(e.details.unwrap()["retained_from"].is_string());
    }

    #[test]
    fn steps_keep_charts_near_300_buckets() {
        assert_eq!(step_for(3600, 30), 30);
        assert_eq!(step_for(259, 30), 30, "never finer than the samples");
        assert_eq!(step_for(6 * 3600, 30), 120);
        assert_eq!(step_for(72 * 3600, 30), 900);
        assert_eq!(step_for(30 * 86400, 30), 10800);
        assert!(step_for(365 * 86400, 30) >= 86400);
    }
}
