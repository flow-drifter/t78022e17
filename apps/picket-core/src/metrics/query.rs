//! Charts from `metrics.db` (`GET /api/ui/v1/metrics`, api.md §7; core.md §10 Charts).
//!
//! - Windows `1h`, `6h`, `24h`, `72h`, ending now, in fixed steps of 30 s, 2 min, 5 min and
//!   15 min (≤ 300 points). A window longer than the metrics retention is refused (`422`).
//! - **Heartbeat series:** a heartbeat covers the time since the edge's previous heartbeat of
//!   the same `boot`, or, for a boot's first, since the process started (`ts − up_ms`). A
//!   counter's count over that time is the difference of the two totals (a boot's first total
//!   counts from 0), spread over the steps the time overlaps in proportion, and summed across
//!   edges. Histogram buckets are spread and summed the same way; `.p50` and `.p99` are read from
//!   each step's sum, interpolated within a bucket, in the field's unit. A gauge counts in each
//!   step its time overlaps (the overlap-weighted mean per edge, summed across edges). A step no
//!   heartbeat covers is a gap (`null`), never a zero. Each series' own last value before the
//!   window, with its boot, is its baseline (an optional value may be missing from the edge's
//!   last heartbeat before the window).
//! - **Core's series** are binned at their event or sample time: a step in which core ran and
//!   counted nothing is zero; a step with no core sample is a gap. `convergence_lag_s` is never
//!   summed: each edge and kind keeps its own line.

use std::collections::{BTreeMap, HashMap};

use picket_api::Histogram;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use super::{Kind, Labels, kind_of, map_label};
use crate::error::{CoreError, CoreResult};

/// A chart window and its step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub secs: i64,
    pub step_s: i64,
}

/// The chart windows [`Window::parse`] takes (the UI API's `window` query parameters list them).
pub const WINDOWS: &[&str] = &["1h", "6h", "24h", "72h"];

impl Window {
    pub fn parse(s: &str) -> Option<Self> {
        let (secs, step_s) = match s {
            "1h" => (3600, 30),
            "6h" => (6 * 3600, 120),
            "24h" => (24 * 3600, 300),
            "72h" => (72 * 3600, 900),
            _ => return None,
        };
        Some(Self { secs, step_s })
    }
}

/// Which edges a chart covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EdgeSel {
    /// Summed across edges.
    All,
    /// One line per edge.
    Each,
    One(String),
}

impl EdgeSel {
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            None | Some("all") | Some("") => Self::All,
            Some("each") => Self::Each,
            Some(e) => Self::One(e.to_string()),
        }
    }
}

/// One chart line.
#[derive(Clone, Debug, Serialize, PartialEq, schemars::JsonSchema)]
pub struct Line {
    pub name: String,
    pub labels: Labels,
    /// The edge, or null for a line summed across edges and for a core series without one.
    pub edge: Option<String>,
    /// `[step start (Unix s), value or null]`.
    pub points: Vec<(i64, Option<f64>)>,
    /// A percentile over all steps that lie in the range as a whole, which the percentiles of the steps don't give.
    /// Null for other series.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overall: Option<f64>,
}

/// The reply of `GET metrics`.
#[derive(Clone, Debug, Serialize, PartialEq, schemars::JsonSchema)]
pub struct Chart {
    pub step_s: i64,
    pub series: Vec<Line>,
    /// The range the chart covers (A-1): `complete` is false when a series matched more than
    /// 10,000 label sets and the rest were left out.
    pub range: crate::web::range::RangeUsed,
    /// The lines worth drawing on the requested series (A-2): alert boundaries and limits,
    /// from today's configuration. A series with none has no meaningful line.
    pub boundaries: Vec<super::boundaries::Boundary>,
    /// The accounting boundary of each requested series that measures a resource (A-15):
    /// `process`, `service`, `host`, `filesystem` or `directory`, by series as requested.
    pub scopes: BTreeMap<String, String>,
    /// For each requested series an edge's heartbeats carry (A-29): how old its latest value
    /// may be before it no longer says how the edge is now (the offline threshold, 90 s). A
    /// gauge's last point older than that is the last known value, not the current one.
    pub stale_after_s: BTreeMap<String, u64>,
}

/// The steps a chart covers: `n` steps of `step_s` from `start_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChartSpan {
    pub start_ms: i64,
    pub step_s: i64,
    pub n: usize,
}

impl ChartSpan {
    /// A preset window ending at `now_ms`: the steps up to the one holding `now_ms`.
    pub fn window(w: Window, now_ms: i64) -> Self {
        let step_ms = w.step_s * 1000;
        let end = now_ms - now_ms.rem_euclid(step_ms) + step_ms;
        let n = crate::util::nonneg_usize(w.secs / w.step_s);
        Self {
            start_ms: end - crate::util::sat_i64(n) * step_ms,
            step_s: w.step_s,
            n,
        }
    }

    /// `[from_ms, to_ms)` in steps of `step_s`, from the step holding `from_ms` to the one
    /// holding the range's last instant.
    pub fn range(from_ms: i64, to_ms: i64, step_s: i64) -> Self {
        let step_ms = step_s.max(1) * 1000;
        let start = from_ms - from_ms.rem_euclid(step_ms);
        let end = to_ms + (step_ms - to_ms.rem_euclid(step_ms)) % step_ms;
        Self {
            start_ms: start,
            step_s: step_s.max(1),
            n: crate::util::nonneg_usize((end - start) / step_ms).max(1),
        }
    }
}

/// A parsed series request: the stored name, label filters and a percentile.
#[derive(Clone, Debug, PartialEq)]
pub struct SeriesReq {
    pub requested: String,
    pub name: String,
    pub filters: Labels,
    pub of_hist: Option<HistValue>,
}

/// What a chart shows of a histogram in each step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum HistValue {
    Percentile(f64),
    /// How many values it has.
    Count,
}

/// Parses a series name as api.md §7 writes them: field paths with map keys
/// (`upstream.<id>.queries`, `logs.dropped.<reason>`, `fw_servfail.<cause>`), or without them
/// for every key (`upstream.queries`), core series by name, and `.p50`/`.p99`/`.count` on a
/// histogram.
pub fn parse_series(s: &str) -> Option<SeriesReq> {
    if s.is_empty() || s.len() > 256 {
        return None;
    }
    let (base, of_hist) = match s.rsplit_once('.') {
        Some((b, "p50")) => (b, Some(HistValue::Percentile(0.5))),
        Some((b, "p99")) => (b, Some(HistValue::Percentile(0.99))),
        Some((b, "count")) => (b, Some(HistValue::Count)),
        _ => (s, None),
    };
    let done = |name: &str, filters: Labels| -> Option<SeriesReq> {
        let k = kind_of(name)?;
        if of_hist.is_some() != matches!(k, Kind::Histogram | Kind::CoreHistogram) {
            return None;
        }
        Some(SeriesReq {
            requested: s.to_string(),
            name: name.to_string(),
            filters,
            of_hist,
        })
    };
    if kind_of(base).is_some() {
        return done(base, Labels::new());
    }
    let parts: Vec<&str> = base.split('.').collect();
    match parts.as_slice() {
        ["logs", "dropped", reason] => done(
            "logs.dropped",
            Labels::from([("reason".into(), (*reason).into())]),
        ),
        ["fw_servfail", cause] => done("fw_servfail", Labels::from([("cause".into(), (*cause).into())])),
        // `<family>.<key>.<field>`, else (no such field) one reason of every upstream's
        // `invalid` or `scrubbed`: `upstream.invalid.queries` is upstream `invalid`'s queries.
        [family, key, field] if map_label(family).is_some() => {
            let label = map_label(family)?;
            done(
                &format!("{family}.{field}"),
                Labels::from([(label.into(), (*key).into())]),
            )
            .or_else(|| match (*family, *key) {
                ("upstream", by @ ("invalid" | "scrubbed")) => done(
                    &format!("upstream.{by}"),
                    Labels::from([("reason".into(), (*field).into())]),
                ),
                _ => None,
            })
        }
        ["upstream", key, field @ ("invalid" | "scrubbed"), reason] => done(
            &format!("upstream.{field}"),
            Labels::from([
                ("upstream".into(), (*key).into()),
                ("reason".into(), (*reason).into()),
            ]),
        ),
        _ => None,
    }
}

/// One time interval a stored value covers, with what it adds.
struct Span {
    from_ms: i64,
    to_ms: i64,
    add: Add,
}

enum Add {
    Count(f64),
    Gauge(f64),
    Hist(Histogram),
}

/// The grid of steps for a window ending at `now_ms`.
#[derive(Clone, Copy)]
struct Grid {
    start_ms: i64,
    step_ms: i64,
    n: usize,
}

impl Grid {
    #[cfg(test)]
    fn new(w: Window, now_ms: i64) -> Self {
        Self::of(ChartSpan::window(w, now_ms))
    }

    fn of(s: ChartSpan) -> Self {
        Self {
            start_ms: s.start_ms,
            step_ms: s.step_s * 1000,
            n: s.n,
        }
    }

    fn end_ms(&self) -> i64 {
        self.start_ms + crate::util::sat_i64(self.n) * self.step_ms
    }

    /// The steps that lie in the range as a whole: they are aligned, so the first and the last can reach past it.
    /// Retention may cut into the first.
    fn whole_steps(&self, used: &crate::web::range::RangeUsed) -> Vec<usize> {
        let [from, to] = [&used.from, &used.to].map(|t| crate::util::parse_ts(t).map(|t| t.as_millisecond()));
        let whole = |i: &usize| {
            let start = self.start_ms + crate::util::sat_i64(*i) * self.step_ms;
            (used.clipped || from.is_none_or(|from| start >= from))
                && to.is_none_or(|to| start + self.step_ms <= to)
        };
        (0..self.n).filter(whole).collect()
    }

    /// `(step index, overlap fraction of the span)` for each step `(from, to]` overlaps.
    fn spread(&self, from: i64, to: i64) -> Vec<(usize, f64)> {
        let mut out = Vec::new();
        if to <= self.start_ms || from >= self.end_ms() {
            if to > self.start_ms && to <= self.end_ms() && from >= to {
                // An empty span sits where it ends.
            } else {
                return out;
            }
        }
        if to <= from {
            let i = crate::util::nonneg_usize((to - 1 - self.start_ms).max(0) / self.step_ms);
            if i < self.n && to > self.start_ms {
                out.push((i, 1.0));
            }
            return out;
        }
        let len = (to - from) as f64;
        let first = crate::util::nonneg_usize((from.max(self.start_ms) - self.start_ms) / self.step_ms);
        for i in first..self.n {
            let s = self.start_ms + crate::util::sat_i64(i) * self.step_ms;
            let e = s + self.step_ms;
            if s >= to {
                break;
            }
            let ov = (e.min(to) - s.max(from)) as f64;
            if ov > 0.0 {
                out.push((i, ov / len));
            }
        }
        out
    }
}

/// An edge's samples: `ts → (boot, up_ms)`, from its newest sample before `from_ms` on.
fn samples(
    c: &Connection,
    edge: &str,
    from_ms: i64,
    to_ms: i64,
) -> rusqlite::Result<Vec<(i64, String, i64)>> {
    let mut out: Vec<(i64, String, i64)> = Vec::new();
    let mut st = c.prepare_cached(
        "SELECT ts, boot, up_ms FROM samples WHERE edge_id = ?1 AND ts < ?2 ORDER BY ts DESC LIMIT 1",
    )?;
    if let Some(r) = st
        .query_map(params![edge, from_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .next()
    {
        out.push(r?);
    }
    let mut st = c.prepare_cached(
        "SELECT ts, boot, up_ms FROM samples WHERE edge_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts",
    )?;
    for r in st.query_map(params![edge, from_ms, to_ms], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })? {
        out.push(r?);
    }
    Ok(out)
}

fn points(c: &Connection, id: i64, from_ms: i64, to_ms: i64) -> rusqlite::Result<Vec<(i64, f64)>> {
    let mut out = Vec::new();
    let mut st = c.prepare_cached(
        "SELECT ts, value FROM points WHERE series_id = ?1 AND ts < ?2 ORDER BY ts DESC LIMIT 1",
    )?;
    if let Some(r) = st
        .query_map(params![id, from_ms], |r| Ok((r.get(0)?, r.get(1)?)))?
        .next()
    {
        out.push(r?);
    }
    let mut st = c.prepare_cached(
        "SELECT ts, value FROM points WHERE series_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts",
    )?;
    for r in st.query_map(params![id, from_ms, to_ms], |r| Ok((r.get(0)?, r.get(1)?)))? {
        out.push(r?);
    }
    Ok(out)
}

/// A heartbeat series' baseline: its own newest value before `from_ms`, whichever heartbeat
/// last carried it, with that heartbeat's boot (core.md §10: each series' last sample before
/// the window). An optional value (no helper status, no `ssd_dir`, a map key) may be missing
/// from the edge's last heartbeats before the window, so the edge's last sample isn't enough.
fn baseline_point(
    c: &Connection,
    id: i64,
    edge: &str,
    from_ms: i64,
) -> rusqlite::Result<Option<(i64, f64, String)>> {
    c.prepare_cached(
        "SELECT p.ts, p.value, s.boot FROM points p JOIN samples s ON s.edge_id = ?2 AND s.ts = p.ts
         WHERE p.series_id = ?1 AND p.ts < ?3 ORDER BY p.ts DESC LIMIT 1",
    )?
    .query_row(params![id, edge, from_ms], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
    .optional()
}

fn in_window_points(c: &Connection, id: i64, from_ms: i64, to_ms: i64) -> rusqlite::Result<Vec<(i64, f64)>> {
    let mut st = c.prepare_cached(
        "SELECT ts, value FROM points WHERE series_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts",
    )?;
    st.query_map(params![id, from_ms, to_ms], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

fn hist_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, Histogram)> {
    let buckets: Vec<u64> = serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default();
    Ok((
        r.get(0)?,
        Histogram {
            buckets,
            sum: crate::util::f64_to_u64(r.get::<_, f64>(2)?.max(0.0)),
            count: crate::util::nonneg(r.get(3)?),
        },
    ))
}

/// [`baseline_point`] for a histogram series.
fn baseline_hist(
    c: &Connection,
    id: i64,
    edge: &str,
    from_ms: i64,
) -> rusqlite::Result<Option<(i64, Histogram, String)>> {
    c.prepare_cached(
        "SELECT h.ts, h.buckets, h.sum, h.count, s.boot FROM histograms h JOIN samples s ON s.edge_id = ?2 AND s.ts = h.ts
         WHERE h.series_id = ?1 AND h.ts < ?3 ORDER BY h.ts DESC LIMIT 1",
    )?
    .query_row(params![id, edge, from_ms], |r| {
        let (ts, h) = hist_row(r)?;
        Ok((ts, h, r.get(4)?))
    })
    .optional()
}

fn in_window_hists(
    c: &Connection,
    id: i64,
    from_ms: i64,
    to_ms: i64,
) -> rusqlite::Result<Vec<(i64, Histogram)>> {
    let mut st = c.prepare_cached(
        "SELECT ts, buckets, sum, count FROM histograms WHERE series_id = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts",
    )?;
    st.query_map(params![id, from_ms, to_ms], hist_row)?.collect()
}

fn next_sample_after(c: &Connection, edge: &str, to_ms: i64) -> rusqlite::Result<Option<(i64, String, i64)>> {
    c.prepare_cached(
        "SELECT ts, boot, up_ms FROM samples WHERE edge_id = ?1 AND ts > ?2 ORDER BY ts ASC LIMIT 1",
    )?
    .query_row(params![edge, to_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
    .optional()
}

fn next_point_after(c: &Connection, id: i64, to_ms: i64) -> rusqlite::Result<Option<(i64, f64)>> {
    c.prepare_cached("SELECT ts, value FROM points WHERE series_id = ?1 AND ts > ?2 ORDER BY ts ASC LIMIT 1")?
        .query_row(params![id, to_ms], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
}

/// The first value heartbeat series `id` of `edge` has after `to_ms`, from `table` (`columns` after
/// its `ts`, read by `row`), with that heartbeat's boot and the time it covers from ([`covered`]).
/// Heartbeats in between may lack the series.
fn next_value_after<T>(
    c: &Connection,
    (table, columns): (&str, &str),
    id: i64,
    edge: &str,
    to_ms: i64,
    row: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<(i64, T)>,
) -> rusqlite::Result<Option<(i64, T, String, i64)>> {
    c.prepare_cached(&format!(
        "SELECT v.ts, {columns}, s.boot, coalesce(
           (SELECT b.ts FROM samples b WHERE b.edge_id = s.edge_id AND b.boot = s.boot AND b.ts < s.ts
            ORDER BY b.ts DESC LIMIT 1), s.ts - s.up_ms) AS covers
         FROM {table} v JOIN samples s ON s.edge_id = ?2 AND s.ts = v.ts
         WHERE v.series_id = ?1 AND v.ts > ?3 ORDER BY v.ts LIMIT 1"
    ))?
    .query_row(params![id, edge, to_ms], |r| {
        let (ts, v) = row(r)?;
        Ok((ts, v, r.get("boot")?, r.get("covers")?))
    })
    .optional()
}

/// The time a sample value at `ts` covers: from the previous strictly earlier sample of the same
/// boot, or from the process start for a boot's first sample.
fn covered(samples: &[(i64, String, i64)], ts: i64) -> Option<(i64, String)> {
    let i = samples.binary_search_by_key(&ts, |s| s.0).ok()?;
    let (_, boot, up) = &samples[i];
    match samples[..i].iter().rev().find(|s| s.1 == *boot && s.0 < ts) {
        Some(prev) => Some((prev.0, boot.clone())),
        None => Some((ts - up, boot.clone())),
    }
}

fn is_core_cpu_series(name: &str) -> bool {
    matches!(name, "core_host_cpu_busy_ratio" | "core_cpu_ms" | "plugin_cpu_ms")
}

/// Spans for Core's paired host and process CPU series (`core_host_cpu_busy_ratio`,
/// `core_cpu_ms` and `plugin_cpu_ms`). All are written in the same transaction as Core's `samples` row, so
/// aggregating them over identical `[prev_sample_ts, ts]` spans gives comparable step coverage.
fn core_cpu_spans(c: &Connection, kind: Kind, id: i64, grid: Grid) -> rusqlite::Result<Vec<Span>> {
    let from = grid.start_ms;
    let to = grid.end_ms();
    let mut smp = samples(c, "", from, to)?;
    if let Some(after) = next_sample_after(c, "", to)? {
        smp.push(after);
    }
    let mut pts = in_window_points(c, id, from, to)?;
    if let Some(after) = next_point_after(c, id, to)? {
        pts.push(after);
    }
    let mut spans = Vec::new();
    for (ts, v) in pts {
        let Some((start, _)) = covered(&smp, ts) else {
            continue;
        };
        if ts > to && start >= to {
            continue;
        }
        let add = match kind {
            Kind::CoreGauge => Add::Gauge(v),
            Kind::CoreCounter => Add::Count(v.max(0.0)),
            _ => continue,
        };
        spans.push(Span {
            from_ms: start,
            to_ms: ts,
            add,
        });
    }
    Ok(spans)
}

/// The spans one heartbeat series of one edge adds. A running total's count is its difference
/// from the series' previous value of the same boot (its own baseline before the window),
/// covering the time since that value; with none in the boot it counts from 0 over the time the
/// heartbeat covers. The value that covers the window's end comes after it: a gauge's from the edge's
/// next heartbeat, a total's the series' own next one.
fn heartbeat_spans(
    c: &Connection,
    kind: Kind,
    id: i64,
    edge: &str,
    grid: Grid,
) -> rusqlite::Result<Vec<Span>> {
    let from = grid.start_ms;
    let to = grid.end_ms();
    let mut smp = samples(c, edge, from, to)?;
    let mut spans = Vec::new();
    match kind {
        Kind::Gauge => {
            let mut pts = in_window_points(c, id, from, to)?;
            if let Some(after) = next_sample_after(c, edge, to)? {
                pts.extend(next_point_after(c, id, to)?.filter(|p| p.0 == after.0));
                smp.push(after);
            }
            for (ts, v) in pts {
                let Some((start, _)) = covered(&smp, ts) else {
                    continue;
                };
                spans.push(Span {
                    from_ms: start,
                    to_ms: ts,
                    add: Add::Gauge(v),
                });
            }
        }
        Kind::Counter => {
            let mut prev: Option<(i64, f64, String)> = baseline_point(c, id, edge, from)?;
            let mut vals: Vec<(i64, f64, String, i64)> = in_window_points(c, id, from, to)?
                .into_iter()
                .filter_map(|(ts, v)| covered(&smp, ts).map(|(covers, boot)| (ts, v, boot, covers)))
                .collect();
            vals.extend(next_value_after(c, ("points", "v.value"), id, edge, to, |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?);
            for (ts, v, boot, covers) in vals {
                let (start, count) = match prev.as_ref().filter(|p| p.2 == boot) {
                    Some((pts, pv, _)) => (*pts, (v - pv).max(0.0)),
                    None => (covers, v),
                };
                spans.push(Span {
                    from_ms: start,
                    to_ms: ts,
                    add: Add::Count(count),
                });
                prev = Some((ts, v, boot));
            }
        }
        Kind::Histogram => {
            let mut prev: Option<(i64, Histogram, String)> = baseline_hist(c, id, edge, from)?;
            let mut vals: Vec<(i64, Histogram, String, i64)> = in_window_hists(c, id, from, to)?
                .into_iter()
                .filter_map(|(ts, h)| covered(&smp, ts).map(|(covers, boot)| (ts, h, boot, covers)))
                .collect();
            vals.extend(next_value_after(
                c,
                ("histograms", "v.buckets, v.sum, v.count"),
                id,
                edge,
                to,
                hist_row,
            )?);
            for (ts, h, boot, covers) in vals {
                let (start, d) = match prev.as_ref().filter(|p| p.2 == boot) {
                    Some((pts, ph, _)) => (*pts, h.delta(ph)),
                    None => (covers, h.clone()),
                };
                spans.push(Span {
                    from_ms: start,
                    to_ms: ts,
                    add: Add::Hist(d),
                });
                prev = Some((ts, h, boot));
            }
        }
        _ => {}
    }
    Ok(spans)
}

/// Accumulates spans into steps.
#[derive(Clone)]
struct Acc {
    counts: Vec<Option<f64>>,
    gauge_w: Vec<f64>,
    gauge_v: Vec<f64>,
    /// Bucket counts per step, fractional: a span's buckets are spread in proportion.
    hists: Vec<Option<Vec<f64>>>,
}

impl Acc {
    fn new(n: usize) -> Self {
        Self {
            counts: vec![None; n],
            gauge_w: vec![0.0; n],
            gauge_v: vec![0.0; n],
            hists: vec![None; n],
        }
    }

    fn add(&mut self, grid: &Grid, s: &Span) {
        for (i, frac) in grid.spread(s.from_ms, s.to_ms) {
            match &s.add {
                Add::Count(c) => *self.counts[i].get_or_insert(0.0) += c * frac,
                Add::Gauge(v) => {
                    let ov = frac * (s.to_ms - s.from_ms).max(1) as f64;
                    self.gauge_w[i] += ov;
                    self.gauge_v[i] += v * ov;
                }
                Add::Hist(h) => {
                    let acc = self.hists[i].get_or_insert_with(|| vec![0.0; picket_api::histogram::BUCKETS]);
                    for (b, slot) in acc.iter_mut().enumerate() {
                        *slot += h.bucket(b) as f64 * frac;
                    }
                }
            }
        }
    }

    /// One edge's gauge means, as values to sum across edges.
    fn gauge_values(&self) -> Vec<Option<f64>> {
        self.gauge_w
            .iter()
            .zip(&self.gauge_v)
            .map(|(w, v)| (*w > 0.0).then(|| v / w))
            .collect()
    }
}

/// The `q` quantile of fractional bucket counts, in µs, interpolated within a bucket as
/// [`Histogram::quantile_us`] does; the overflow bucket reports the last finite bound.
fn quantile(buckets: &[f64], q: f64) -> Option<f64> {
    use picket_api::histogram::{BOUNDS_US, BUCKETS};
    let total: f64 = buckets.iter().sum();
    if total <= 0.0 {
        return None;
    }
    // As the integer form: at least the first observation (or the whole of a fraction of one).
    let target = (q.clamp(0.0, 1.0) * total).max(total.min(1.0));
    let mut seen = 0.0;
    for (i, c) in buckets.iter().enumerate().take(BUCKETS) {
        if *c <= 0.0 {
            continue;
        }
        if seen + c >= target {
            let lo = if i == 0 { 0.0 } else { BOUNDS_US[i - 1] as f64 };
            let Some(hi) = picket_api::histogram::bound_us(i) else {
                return Some(BOUNDS_US[BUCKETS - 2] as f64);
            };
            let frac = ((target - seen) / c).clamp(0.0, 1.0);
            return Some(lo + (hi as f64 - lo) * frac);
        }
        seen += c;
    }
    Some(BOUNDS_US[BUCKETS - 2] as f64)
}

/// The bucket counts of `steps` together.
fn sum_of(hists: &[Option<Vec<f64>>], steps: &[usize]) -> Vec<f64> {
    let mut all = vec![0.0; picket_api::histogram::BUCKETS];
    for h in steps.iter().filter_map(|i| hists.get(*i)?.as_ref()) {
        all.iter_mut().zip(h).for_each(|(a, b)| *a += b);
    }
    all
}

fn sum_into(total: &mut [Option<f64>], add: &[Option<f64>]) {
    for (t, a) in total.iter_mut().zip(add) {
        if let Some(a) = a {
            *t.get_or_insert(0.0) += a;
        }
    }
}

/// Builds a chart. `retention_s` is the metrics retention (a longer window is refused).
pub fn chart(
    c: &Connection,
    series: &[String],
    w: Window,
    edges: &EdgeSel,
    now_ms: i64,
    retention_s: i64,
) -> CoreResult<Chart> {
    if w.secs > retention_s {
        return Err(CoreError::Invalid(
            "the window is longer than the metrics retention".into(),
        ));
    }
    let span = ChartSpan::window(w, now_ms);
    let now = jiff::Timestamp::from_millisecond(now_ms).unwrap_or_default();
    let range = crate::web::range::Range::ending(now, w.secs);
    let retained = now - jiff::SignedDuration::from_secs(retention_s);
    let used = crate::web::range::RangeUsed::new(range, Some(retained), false).step(w.step_s);
    chart_span(c, series, span, edges, used)
}

/// The stored series that `req` asks for of `edges`, at most one more than [`MAX_LABEL_SETS`].
fn label_sets(c: &Connection, req: &SeriesReq, edges: &EdgeSel) -> rusqlite::Result<Vec<(i64, Labels)>> {
    let mut st = c.prepare_cached("SELECT id, labels_json FROM series WHERE name = ?1")?;
    let mut found = st.query([&req.name])?;
    let mut out = Vec::new();
    while out.len() <= MAX_LABEL_SETS
        && let Some(r) = found.next()?
    {
        let Ok(labels) = serde_json::from_str::<Labels>(&r.get::<_, String>(1)?) else {
            continue;
        };
        let of_edge = !matches!(edges, EdgeSel::One(e) if labels.get("edge") != Some(e));
        if of_edge && req.filters.iter().all(|(k, v)| labels.get(k) == Some(v)) {
            out.push((r.get(0)?, labels));
        }
    }
    Ok(out)
}

/// The chart of `series` over `span`; `used` is the range the answer reports.
pub fn chart_span(
    c: &Connection,
    series: &[String],
    span: ChartSpan,
    edges: &EdgeSel,
    mut used: crate::web::range::RangeUsed,
) -> CoreResult<Chart> {
    if series.len() > 32 {
        return Err(CoreError::Invalid("at most 32 series per chart".into()));
    }
    let grid = Grid::of(span);
    let whole = grid.whole_steps(&used);
    let mut lines = Vec::new();
    let mut scopes = BTreeMap::new();
    let mut stale_after_s = BTreeMap::new();
    for s in series {
        let req = parse_series(s).ok_or_else(|| CoreError::Invalid(format!("unknown series {s:?}")))?;
        let kind = kind_of(&req.name).unwrap_or(Kind::Counter);
        if let Some(scope) = super::scope_of(&req.name) {
            scopes.insert(req.requested.clone(), scope.to_string());
        }
        if matches!(kind, Kind::Counter | Kind::Gauge | Kind::Histogram) {
            stale_after_s.insert(req.requested.clone(), crate::edges::OFFLINE_AFTER.as_secs());
        }
        // Candidate series rows.
        let mut rows = label_sets(c, &req, edges)?;
        if rows.len() > MAX_LABEL_SETS {
            rows.truncate(MAX_LABEL_SETS);
            used.cut(format!(
                "series {s} has more than {MAX_LABEL_SETS} label sets; the rest are left out"
            ));
        }
        // Group: per label set without `edge` (summed), or with it (each / lags / one edge).
        let keep_edge = matches!(edges, EdgeSel::Each | EdgeSel::One(_)) || kind == Kind::CoreGauge;
        let mut groups: BTreeMap<Labels, Vec<(i64, Labels)>> = BTreeMap::new();
        for (id, l) in rows {
            let mut key = l.clone();
            if !keep_edge {
                key.remove("edge");
            }
            groups.entry(key).or_default().push((id, l));
        }
        let mut core: Option<Vec<bool>> = None;
        for (key, members) in groups {
            let mut values: Vec<Option<f64>> = vec![None; grid.n];
            let mut hist_total: Vec<Option<Vec<f64>>> = vec![None; grid.n];
            for (id, l) in &members {
                let edge = l.get("edge").cloned().unwrap_or_default();
                match kind {
                    Kind::Counter | Kind::Gauge | Kind::Histogram => {
                        let mut acc = Acc::new(grid.n);
                        for sp in heartbeat_spans(c, kind, *id, &edge, grid)? {
                            acc.add(&grid, &sp);
                        }
                        match kind {
                            Kind::Counter => sum_into(&mut values, &acc.counts),
                            Kind::Gauge => sum_into(&mut values, &acc.gauge_values()),
                            _ => {
                                for (t, h) in hist_total.iter_mut().zip(acc.hists) {
                                    if let Some(h) = h {
                                        let t = t
                                            .get_or_insert_with(|| vec![0.0; picket_api::histogram::BUCKETS]);
                                        for (a, b) in t.iter_mut().zip(h) {
                                            *a += b;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Kind::CoreHistogram => {
                        // One row per sample, holding what ended since the previous one: summed
                        // per step; a step without jobs has no percentile (core.md §10).
                        for (ts, h) in in_window_hists(c, *id, grid.start_ms, grid.end_ms())? {
                            if ts < grid.start_ms {
                                continue;
                            }
                            let i = crate::util::nonneg_usize((ts - grid.start_ms) / grid.step_ms);
                            let Some(t) = hist_total.get_mut(i) else { continue };
                            let t = t.get_or_insert_with(|| vec![0.0; picket_api::histogram::BUCKETS]);
                            for (k, a) in t.iter_mut().enumerate() {
                                *a += h.bucket(k) as f64;
                            }
                        }
                    }
                    Kind::CoreCounter | Kind::CoreGauge if is_core_cpu_series(&req.name) => {
                        let mut acc = Acc::new(grid.n);
                        for sp in core_cpu_spans(c, kind, *id, grid)? {
                            acc.add(&grid, &sp);
                        }
                        if kind == Kind::CoreCounter {
                            sum_into(&mut values, &acc.counts);
                        } else {
                            sum_into(&mut values, &acc.gauge_values());
                        }
                    }
                    Kind::CoreCounter | Kind::CoreGauge => {
                        let core = match &core {
                            Some(c) => c.clone(),
                            None => {
                                let up = core_steps(c, grid)?;
                                core = Some(up.clone());
                                up
                            }
                        };
                        let pts = points(c, *id, grid.start_ms, grid.end_ms())?;
                        let mut v: Vec<Option<f64>> = core.iter().map(|up| up.then_some(0.0)).collect();
                        let mut last: HashMap<usize, f64> = HashMap::new();
                        for (ts, x) in pts {
                            if ts < grid.start_ms {
                                continue;
                            }
                            let i = crate::util::nonneg_usize((ts - grid.start_ms) / grid.step_ms);
                            if i >= grid.n {
                                continue;
                            }
                            if kind == Kind::CoreCounter {
                                *v[i].get_or_insert(0.0) += x;
                            } else if req.name == "plugin_mem" {
                                // Most plugins run for seconds: the last sample would hide them.
                                last.entry(i).and_modify(|most| *most = most.max(x)).or_insert(x);
                            } else {
                                last.insert(i, x);
                            }
                        }
                        if kind == Kind::CoreGauge {
                            v = (0..grid.n).map(|i| last.get(&i).copied()).collect();
                        }
                        sum_into(&mut values, &v);
                    }
                }
            }
            let mut overall = None;
            if let Some(of) = req.of_hist {
                let unit = if req.name.ends_with("_ms") { 1000.0 } else { 1.0 };
                let value = |h: &Vec<f64>| match of {
                    HistValue::Percentile(p) => quantile(h, p).map(|us| us / unit),
                    HistValue::Count => Some(h.iter().sum()),
                };
                values = hist_total.iter().map(|h| h.as_ref().and_then(value)).collect();
                if matches!(of, HistValue::Percentile(_)) {
                    overall = value(&sum_of(&hist_total, &whole));
                }
            }
            let edge = key.get("edge").cloned();
            let mut labels = key.clone();
            labels.remove("edge");
            lines.push(Line {
                overall,
                name: req.requested.clone(),
                labels,
                edge,
                points: values
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| ((grid.start_ms + crate::util::sat_i64(i) * grid.step_ms) / 1000, v))
                    .collect(),
            });
        }
    }
    Ok(Chart {
        step_s: span.step_s,
        series: lines,
        range: used,
        boundaries: Vec::new(),
        scopes,
        stale_after_s,
    })
}

/// The label sets one requested series reads at most (#130: a chart is bounded).
pub const MAX_LABEL_SETS: usize = 10_000;

/// Which steps core ran in (it has a presence sample there).
fn core_steps(c: &Connection, grid: Grid) -> rusqlite::Result<Vec<bool>> {
    let mut up = vec![false; grid.n];
    let mut st = c.prepare_cached("SELECT ts FROM samples WHERE edge_id = '' AND ts >= ?1 AND ts < ?2")?;
    for ts in st.query_map(params![grid.start_ms, grid.end_ms()], |r| r.get::<_, i64>(0))? {
        let i = crate::util::nonneg_usize((ts? - grid.start_ms) / grid.step_ms);
        if i < grid.n {
            up[i] = true;
        }
    }
    Ok(up)
}

/// Aggregated upstream query counts and RTT histogram over a time window.
#[derive(Clone, Debug, Default)]
pub struct UpstreamWindowTotals {
    pub queries: u64,
    pub errors: u64,
    pub rtt_ms: Histogram,
}

fn find_series_id(c: &Connection, name: &str, labels: &Labels) -> rusqlite::Result<Option<i64>> {
    let lj = serde_json::to_string(labels).unwrap_or_else(|_| "{}".into());
    c.prepare_cached("SELECT id FROM series WHERE name = ?1 AND labels_json = ?2")?
        .query_row(params![name, lj], |r| r.get(0))
        .optional()
}

/// Sums Core's stored upstream metrics (`core_upstream_*`) for `key` (`<upstream>` or
/// `<upstream>@<group>`) in `[from_ms, to_ms]`.
pub fn core_upstream_window_totals(
    c: &Connection,
    key: &str,
    from_ms: i64,
    to_ms: i64,
) -> rusqlite::Result<UpstreamWindowTotals> {
    let lbl = super::labels("", &[("upstream", key)]);
    let mut out = UpstreamWindowTotals::default();
    if let Some(id) = find_series_id(c, "core_upstream_queries", &lbl)? {
        let sum: f64 = in_window_points(c, id, from_ms, to_ms)?
            .into_iter()
            .map(|(_, v)| v.max(0.0))
            .sum();
        out.queries = crate::util::f64_to_u64(sum);
    }
    if let Some(id) = find_series_id(c, "core_upstream_errors", &lbl)? {
        let sum: f64 = in_window_points(c, id, from_ms, to_ms)?
            .into_iter()
            .map(|(_, v)| v.max(0.0))
            .sum();
        out.errors = crate::util::f64_to_u64(sum);
    }
    if let Some(id) = find_series_id(c, "core_upstream_rtt_ms", &lbl)? {
        for (_, h) in in_window_hists(c, id, from_ms, to_ms)? {
            out.rtt_ms.add(&h);
        }
    }
    Ok(out)
}

/// Sums an edge's stored heartbeat upstream metrics (`upstream.*`) for `key` (`<upstream>` or
/// `<upstream>@<group>`) in `[from_ms, to_ms]`, optionally folding in an unstored live heartbeat.
pub fn edge_upstream_window_totals(
    c: &Connection,
    edge: &str,
    key: &str,
    from_ms: i64,
    to_ms: i64,
    live: Option<(&str, i64, &picket_api::session::UpstreamMetrics)>,
) -> rusqlite::Result<UpstreamWindowTotals> {
    let live = live.filter(|(_, ts, _)| *ts >= from_ms && *ts <= to_ms);
    let lbl = super::labels(edge, &[("upstream", key)]);
    let smp = samples(c, edge, from_ms, to_ms)?;
    let mut out = UpstreamWindowTotals::default();

    let sum_counter = |series_name: &str, live_val: Option<u64>| -> rusqlite::Result<u64> {
        let Some(id) = find_series_id(c, series_name, &lbl)? else {
            return Ok(live_val.unwrap_or(0));
        };
        let mut prev: Option<(i64, f64, String)> = baseline_point(c, id, edge, from_ms)?;
        let mut total = 0.0_f64;
        for (ts, v) in in_window_points(c, id, from_ms, to_ms)? {
            let Some((_, boot)) = covered(&smp, ts) else {
                continue;
            };
            let delta = match prev.as_ref().filter(|p| p.2 == boot) {
                Some((_, pv, _)) => (v - pv).max(0.0),
                None => v.max(0.0),
            };
            total += delta;
            prev = Some((ts, v, boot));
        }
        if let (Some((live_boot, live_ts, _)), Some(lv)) = (live, live_val) {
            let unstored = match prev.as_ref() {
                Some((pts, pv, pb)) if pb == live_boot => {
                    if live_ts > *pts {
                        ((lv as f64) - pv).max(0.0)
                    } else {
                        0.0
                    }
                }
                Some((pts, _, _)) if live_ts > *pts => lv as f64,
                None => lv as f64,
                _ => 0.0,
            };
            total += unstored;
        }
        Ok(crate::util::f64_to_u64(total))
    };

    out.queries = sum_counter("upstream.queries", live.map(|(_, _, u)| u.queries))?;
    out.errors = sum_counter("upstream.errors", live.map(|(_, _, u)| u.errors))?;

    if let Some(id) = find_series_id(c, "upstream.rtt_ms", &lbl)? {
        let mut prev: Option<(i64, Histogram, String)> = baseline_hist(c, id, edge, from_ms)?;
        for (ts, h) in in_window_hists(c, id, from_ms, to_ms)? {
            let Some((_, boot)) = covered(&smp, ts) else {
                continue;
            };
            let delta = match prev.as_ref().filter(|p| p.2 == boot) {
                Some((_, ph, _)) => h.delta(ph),
                None => h.clone(),
            };
            out.rtt_ms.add(&delta);
            prev = Some((ts, h, boot));
        }
        if let Some((live_boot, live_ts, u)) = live {
            match prev.as_ref() {
                Some((pts, ph, pb)) if pb == live_boot && live_ts > *pts => {
                    out.rtt_ms.add(&u.rtt_ms.delta(ph));
                }
                Some((pts, _, pb)) if pb != live_boot && live_ts > *pts => {
                    out.rtt_ms.add(&u.rtt_ms);
                }
                None => out.rtt_ms.add(&u.rtt_ms),
                _ => {}
            }
        }
    } else if let Some((_, _, u)) = live {
        out.rtt_ms.add(&u.rtt_ms);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn series_names() {
        let r = parse_series("upstream.cf-dot.queries").unwrap();
        assert_eq!(r.name, "upstream.queries");
        assert_eq!(r.filters.get("upstream").map(String::as_str), Some("cf-dot"));
        assert_eq!(
            parse_series("latency_us.p99").unwrap().of_hist,
            Some(HistValue::Percentile(0.99))
        );
        assert!(
            parse_series("latency_us").is_none(),
            "a histogram is charted by percentile or count"
        );
        assert!(
            parse_series("queries.p50").is_none() && parse_series("queries.count").is_none(),
            "a counter has no percentile"
        );
        assert_eq!(parse_series("logs.dropped.too_old").unwrap().name, "logs.dropped");
        let one = parse_series("fw_servfail.set_full").unwrap();
        assert_eq!(
            (one.name.as_str(), one.filters.get("cause").map(String::as_str)),
            ("fw_servfail", Some("set_full"))
        );
        assert!(parse_series("fw_servfail").unwrap().filters.is_empty());
        assert_eq!(
            parse_series("lookups.q9.call_ms.p50").unwrap().name,
            "lookups.call_ms"
        );
        assert_eq!(
            parse_series("by_decision.block").unwrap().name,
            "by_decision.block"
        );
        assert!(parse_series("convergence_lag_s").is_some());
        let r = parse_series("upstream.cf.scrubbed.ttl").unwrap();
        assert_eq!(r.name, "upstream.scrubbed");
        assert_eq!(r.filters["upstream"], "cf");
        assert_eq!(r.filters["reason"], "ttl");
        assert_eq!(
            parse_series("upstream.scrubbed.ttl").unwrap().filters,
            Labels::from([("reason".into(), "ttl".into())])
        );
        assert_eq!(
            parse_series("upstream.invalid.bad_id").unwrap().name,
            "upstream.invalid"
        );
        let q = parse_series("upstream.invalid.queries").unwrap();
        assert_eq!(
            (q.name.as_str(), q.filters["upstream"].as_str()),
            ("upstream.queries", "invalid"),
            "an upstream named invalid"
        );
        assert_eq!(
            parse_series("upstream.cf.scrubbed").unwrap().name,
            "upstream.scrubbed"
        );
        assert!(parse_series("analysis_skipped").is_some());
        assert!(parse_series("nope").is_none());
    }

    #[test]
    fn fractional_quantiles_match_the_histogram_ones() {
        let mut h = Histogram::default();
        for us in [5u64, 10, 11, 100, 1000, 5000, 5000, 70_000_000] {
            h.record(us, us);
        }
        let f: Vec<f64> = (0..picket_api::histogram::BUCKETS)
            .map(|i| h.bucket(i) as f64)
            .collect();
        for q in [0.1, 0.5, 0.9, 0.99] {
            assert_eq!(quantile(&f, q), h.quantile_us(q), "{q}");
        }
        assert!(quantile(&[0.0; 3], 0.5).is_none());
    }

    /// A fresh `metrics.db` and a connection to it.
    fn metrics_db() -> (tempfile::TempDir, Connection) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::metrics(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::METRICS).unwrap();
        let c = crate::db::open_connection(&opts, 1024).unwrap();
        (d, c)
    }

    fn series(c: &Connection, name: &str) -> i64 {
        c.execute(
            "INSERT INTO series(name, labels_json) VALUES (?1, '{\"edge\":\"e1\"}')",
            [name],
        )
        .unwrap();
        c.last_insert_rowid()
    }

    fn total(chart: &Chart) -> f64 {
        chart.series[0].points.iter().filter_map(|p| p.1).sum()
    }

    #[test]
    fn a_window_starting_mid_boot_counts_from_each_series_own_baseline() {
        // core.md §10 Charts (review A10; build-and-test.md §5 Metrics): a boot that started
        // before the window is charted from each series' last value before it. fw.rejects grows
        // by 10 every 30 s, but the edge's last heartbeat before the window had no fw (a failed
        // helper status call): the window must still count only its own growth, never the
        // running total since the boot.
        let (_d, c) = metrics_db();
        let fw = series(&c, "fw.rejects");
        let q = series(&c, "queries");
        let now: i64 = 1_800_000_000_000;
        let grid = Grid::new(Window::parse("1h").unwrap(), now);
        // Heartbeats every 30 s, off the step grid (so one interval straddles the window's
        // start), from 2 h before the window to its end.
        let boot_start = grid.start_ms - 2 * 3_600_000 - 7_000;
        let mut ts = boot_start + 30_000;
        let mut n = 0i64;
        while ts <= now {
            n += 1;
            c.execute(
                "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('e1', ?1, 'b1', ?2)",
                rusqlite::params![ts, ts - boot_start],
            )
            .unwrap();
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                rusqlite::params![q, ts, (n * 10) as f64],
            )
            .unwrap();
            // The last heartbeat before the window has no fw.
            let last_before = ts < grid.start_ms && ts + 30_000 >= grid.start_ms;
            if !last_before {
                c.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                    rusqlite::params![fw, ts, (n * 10) as f64],
                )
                .unwrap();
            }
            ts += 30_000;
        }
        let chart = |name: &str| {
            super::chart(
                &c,
                &[name.to_string()],
                Window::parse("1h").unwrap(),
                &EdgeSel::All,
                now,
                72 * 3600,
            )
            .unwrap()
        };
        // 1 h of 10 per 30 s: 1200, give or take the step the window starts in.
        let queries = total(&chart("queries"));
        assert!((1150.0..=1210.0).contains(&queries), "queries {queries}");
        let rejects = total(&chart("fw.rejects"));
        assert!((1150.0..=1210.0).contains(&rejects), "fw.rejects {rejects}");
    }

    /// Without it a chart would lack lines, or be too low, and look complete.
    #[test]
    fn a_series_that_cannot_be_read_fails_the_chart() {
        let (_d, c) = metrics_db();
        series(&c, "queries");
        let chart = || {
            let window = Window::parse("1h").unwrap();
            super::chart(
                &c,
                &["queries".into()],
                window,
                &EdgeSel::All,
                1_800_000_000_000,
                3600,
            )
        };
        assert!(chart().is_ok());
        c.execute(
            "INSERT INTO series(name, labels_json) VALUES ('queries', CAST(x'ff' AS TEXT))",
            [],
        )
        .unwrap();
        assert!(chart().is_err());
    }

    /// How many values a histogram has is charted as the sum of all edges, each value in the step it came in.
    #[test]
    fn a_histograms_values_are_counted() {
        let (_d, c) = metrics_db();
        let now: i64 = 1_800_000_000_000;
        let grid = Grid::new(Window::parse("1h").unwrap(), now);
        for (edge, per_beat) in [("e1", 4u64), ("e2", 1)] {
            c.execute(
                "INSERT INTO series(name, labels_json) VALUES ('lookups.call_ms', ?1)",
                [json!({"edge": edge, "provider": "q9"}).to_string()],
            )
            .unwrap();
            let id = c.last_insert_rowid();
            for n in 0..=10u64 {
                let ts = grid.start_ms + 30_000 * crate::util::sat_i64(n);
                c.execute(
                    "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES (?1, ?2, 'b1', ?3)",
                    params![edge, ts, 600_000 + ts - grid.start_ms],
                )
                .unwrap();
                let mut buckets = vec![0u64; picket_api::histogram::BUCKETS];
                (buckets[3], buckets[9]) = (n * per_beat, n);
                c.execute(
                    "INSERT INTO histograms(series_id, ts, buckets, sum, count) VALUES (?1, ?2, ?3, 0, ?4)",
                    params![
                        id,
                        ts,
                        serde_json::to_string(&buckets).unwrap(),
                        crate::util::sat_i64(n * (per_beat + 1))
                    ],
                )
                .unwrap();
            }
        }
        let series = ["lookups.q9.call_ms.count".to_string()];
        let window = Window::parse("1h").unwrap();
        let chart = super::chart(&c, &series, window, &EdgeSel::All, now, 72 * 3600).unwrap();
        assert!((total(&chart) - 70.0).abs() < 1e-6, "{}", total(&chart));
    }

    /// Most calls were fast, and for half of the time there were only a few slow ones.
    #[test]
    fn a_percentile_is_also_given_over_the_whole_range() {
        let (_d, c) = metrics_db();
        let now: i64 = 1_800_000_000_000;
        let grid = Grid::new(Window::parse("1h").unwrap(), now);
        let labels = json!({"edge": "e1", "provider": "q9"}).to_string();
        let sql = "INSERT INTO series(name, labels_json) VALUES ('lookups.call_ms', ?1)";
        c.execute(sql, [labels]).unwrap();
        let id = c.last_insert_rowid();
        for n in 0..=100u64 {
            let ts = grid.start_ms + 30_000 * crate::util::sat_i64(n);
            let sql = "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('e1', ?1, 'b1', ?2)";
            c.execute(sql, params![ts, 600_000 + ts - grid.start_ms]).unwrap();
            let mut buckets = vec![0u64; picket_api::histogram::BUCKETS];
            (buckets[3], buckets[9]) = (n.min(50) * 10, n.saturating_sub(50));
            let count = crate::util::sat_i64(buckets.iter().sum::<u64>());
            let sql = "INSERT INTO histograms(series_id, ts, buckets, sum, count) VALUES (?1, ?2, ?3, 0, ?4)";
            c.execute(
                sql,
                params![id, ts, serde_json::to_string(&buckets).unwrap(), count],
            )
            .unwrap();
        }
        let window = Window::parse("1h").unwrap();
        let line = |series: &str| {
            let chart = super::chart(&c, &[series.into()], window, &EdgeSel::All, now, 72 * 3600).unwrap();
            chart.series[0].clone()
        };
        let p50 = line("lookups.q9.call_ms.p50");
        let steps: Vec<f64> = p50.points.iter().filter_map(|p| p.1).collect();
        let (fast, slow) = (steps[0], *steps.last().unwrap());
        assert!(fast < slow);
        assert!((p50.overall.unwrap() - fast).abs() < fast, "{p50:?}");
        assert_eq!(line("lookups.q9.call_ms.count").overall, None);

        // A range from the middle of the fast calls that ends within its second step.
        let at = |s: i64| jiff::Timestamp::from_millisecond(grid.start_ms + s * 1000).unwrap();
        let step = grid.step_ms / 1000;
        let overall = |from: i64, to: i64| {
            let range = crate::web::range::Range {
                from: at(from),
                to: at(to),
            };
            let span = ChartSpan::range(at(from).as_millisecond(), at(to).as_millisecond(), step);
            let used = crate::web::range::RangeUsed::new(range, None, false).step(step);
            let series = ["lookups.q9.call_ms.p50".to_string()];
            chart_span(&c, &series, span, &EdgeSel::All, used).unwrap().series[0].overall
        };
        // Fast until 1500 s, slow after it.
        assert_eq!(overall(1200, 1501), overall(1200, 1500));
        assert!(overall(1200, 1500).unwrap() < slow && overall(1500, 1800).unwrap() > fast);
        assert_eq!(overall(1201, 1200 + step), None);
    }

    /// A chart of a past range counts up to its end: the value covering the end is in a heartbeat
    /// after it, which may lack the series.
    #[test]
    fn a_past_range_reads_the_values_that_cover_its_end() {
        let (_d, c) = metrics_db();
        let t0 = 1_799_999_940_000i64;
        let beat = |edge: &str, s: i64, boot: &str, up_s: i64| {
            c.execute(
                "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES (?1, ?2, ?3, ?4)",
                params![edge, t0 + s * 1000, boot, up_s * 1000],
            )
            .unwrap();
        };
        let new_series = |edge: &str, name: &str| {
            c.execute(
                "INSERT INTO series(name, labels_json) VALUES (?1, ?2)",
                params![name, json!({ "edge": edge }).to_string()],
            )
            .unwrap();
            c.last_insert_rowid()
        };
        let point = |id: i64, s: i64, v: f64| {
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                params![id, t0 + s * 1000, v],
            )
            .unwrap();
        };
        let hist = |id: i64, s: i64, n: u64| {
            let mut buckets = vec![0u64; picket_api::histogram::BUCKETS];
            buckets[3] = n;
            c.execute(
                "INSERT INTO histograms(series_id, ts, buckets, sum, count) VALUES (?1, ?2, ?3, 0, ?4)",
                params![
                    id,
                    t0 + s * 1000,
                    serde_json::to_string(&buckets).unwrap(),
                    crate::util::sat_i64(n)
                ],
            )
            .unwrap();
        };
        let points = |edge: &str, name: &str| -> Vec<Option<f64>> {
            let kind = kind_of(name).unwrap();
            let id = find_series_id(&c, name, &Labels::from([("edge".into(), edge.into())]))
                .unwrap()
                .unwrap();
            let grid = Grid::of(ChartSpan::range(t0, t0 + 120_000, 60));
            let mut acc = Acc::new(grid.n);
            for s in heartbeat_spans(&c, kind, id, edge, grid).unwrap() {
                acc.add(&grid, &s);
            }
            match kind {
                Kind::Gauge => acc.gauge_values(),
                Kind::Histogram => acc
                    .hists
                    .iter()
                    .map(|h| h.as_ref().map(|h| h.iter().sum()))
                    .collect(),
                _ => acc.counts,
            }
        };

        // The range is 0 s to 120 s in two steps. e1's heartbeat at 150 s has only the gauge, the
        // one at 180 s all three.
        for s in [0, 60, 90, 150, 180] {
            beat("e1", s, "b1", 1000 + s);
        }
        let (q, l, g) = (
            new_series("e1", "queries"),
            new_series("e1", "latency_us"),
            new_series("e1", "rss"),
        );
        for (s, v) in [(0, 0), (60, 60), (90, 90), (180, 180)] {
            point(q, s, v as f64);
            hist(l, s, v);
        }
        for (s, v) in [(0, 5.0), (60, 5.0), (90, 5.0), (150, 7.0), (180, 100.0)] {
            point(g, s, v);
        }
        assert_eq!(points("e1", "queries"), [Some(60.0), Some(60.0)]);
        assert_eq!(points("e1", "latency_us"), [Some(60.0), Some(60.0)]);
        assert_eq!(points("e1", "rss"), [Some(5.0), Some(6.0)]);

        // A gauge the next heartbeat lacks says nothing of the end; a later one's isn't it.
        let g = new_series("e1", "cgroup_mem.helper_rss");
        point(g, 60, 5.0);
        point(g, 180, 9.0);
        assert_eq!(points("e1", "cgroup_mem.helper_rss"), [Some(5.0), None]);

        // e2 is cut off from 60 s to 240 s: its counts are spread over that time.
        beat("e2", 0, "b1", 1000);
        beat("e2", 60, "b1", 1060);
        beat("e2", 240, "b1", 1240);
        let q = new_series("e2", "queries");
        for (s, v) in [(0, 0.0), (60, 60.0), (240, 240.0)] {
            point(q, s, v);
        }
        assert_eq!(points("e2", "queries"), [Some(60.0), Some(60.0)]);

        // e3 restarted at 90 s: its next value counts from the new boot's start. A series that is
        // new only after the range adds nothing to it.
        beat("e3", 0, "b1", 1000);
        beat("e3", 60, "b1", 1060);
        beat("e3", 150, "b2", 60);
        beat("e3", 180, "b2", 90);
        let (q, r) = (new_series("e3", "queries"), new_series("e3", "fw.rejects"));
        for (s, v) in [(0, 0.0), (60, 60.0), (150, 60.0)] {
            point(q, s, v);
        }
        point(r, 180, 50.0);
        assert_eq!(points("e3", "queries"), [Some(60.0), Some(30.0)]);
        assert_eq!(points("e3", "fw.rejects"), [None, None]);
    }

    #[test]
    fn spans_spread_in_proportion() {
        let g = Grid {
            start_ms: 0,
            step_ms: 1000,
            n: 4,
        };
        let s = g.spread(500, 2500);
        assert_eq!(s, vec![(0, 0.25), (1, 0.5), (2, 0.25)]);
        assert!(g.spread(5000, 6000).is_empty());
        assert_eq!(g.spread(-1000, 1000), vec![(0, 0.5)]);
    }

    fn core_series(c: &Connection, name: &str) -> i64 {
        c.execute("INSERT INTO series(name, labels_json) VALUES (?1, '{}')", [name])
            .unwrap();
        c.last_insert_rowid()
    }

    #[test]
    fn core_host_and_process_cpu_aggregate_over_matching_intervals() {
        let (_d, c) = metrics_db();
        let host_id = core_series(&c, "core_host_cpu_busy_ratio");
        let proc_id = core_series(&c, "core_cpu_ms");
        let rss_id = core_series(&c, "core_rss");
        let plugin_id = core_series(&c, "plugin_mem");

        // Three 5-minute (300 s) steps on a 2-core host:
        // Step 0: early burst (first 30 s at 100% host / 60_000 ms Core = 100% of 2 cores),
        //         remaining 9 intervals at 1% host / 0 ms Core.
        // Step 1: late burst (first 9 intervals at 2% host / 0 ms Core, last 30 s at 52% host / 30_000 ms Core).
        // Step 2: steady 20% host / 12_000 ms Core per 30 s, with RSS changing from 100 -> 250 MiB.
        let step_ms = 300_000i64;
        let start_ms = 1_800_000_000_000i64;
        let end_ms = start_ms + 3 * step_ms;
        let boot_start = start_ms - 60_000;

        // Baseline sample at start_ms (boot b1).
        c.execute(
            "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('', ?1, 'b1', ?2)",
            rusqlite::params![start_ms, start_ms - boot_start],
        )
        .unwrap();

        for idx in 1..=30i64 {
            let ts = start_ms + idx * 30_000;
            let (host_busy, proc_ms, rss) = match idx {
                1 => (1.0, 60_000.0, 100.0),
                2..=10 => (0.01, 0.0, 110.0),
                11..=19 => (0.02, 0.0, 120.0),
                20 => (0.52, 30_000.0, 130.0),
                21..=29 => (0.20, 12_000.0, 150.0),
                _ => (0.20, 12_000.0, 250.0),
            };
            c.execute(
                "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('', ?1, 'b1', ?2)",
                rusqlite::params![ts, ts - boot_start],
            )
            .unwrap();
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                rusqlite::params![host_id, ts, host_busy],
            )
            .unwrap();
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                rusqlite::params![proc_id, ts, proc_ms],
            )
            .unwrap();
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                rusqlite::params![rss_id, ts, rss],
            )
            .unwrap();
            // A plugin that ran for a moment in the step's fourth interval.
            c.execute(
                "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                rusqlite::params![plugin_id, ts, if idx % 10 == 4 { rss } else { 0.0 }],
            )
            .unwrap();
        }

        let span = ChartSpan {
            start_ms,
            step_s: 300,
            n: 3,
        };
        let used = crate::web::range::RangeUsed::new(
            crate::web::range::Range {
                from: jiff::Timestamp::from_millisecond(start_ms).unwrap(),
                to: jiff::Timestamp::from_millisecond(end_ms).unwrap(),
            },
            None,
            false,
        )
        .step(300);
        let chart = chart_span(
            &c,
            &[
                "core_host_cpu_busy_ratio".into(),
                "core_cpu_ms".into(),
                "core_rss".into(),
                "plugin_mem".into(),
            ],
            span,
            &EdgeSel::All,
            used,
        )
        .unwrap();

        let line = |name: &str| -> Vec<Option<f64>> {
            chart
                .series
                .iter()
                .find(|l| l.name == name)
                .unwrap()
                .points
                .iter()
                .map(|p| p.1)
                .collect()
        };
        let host = line("core_host_cpu_busy_ratio");
        let proc = line("core_cpu_ms");
        let rss = line("core_rss");

        // Step 0: mean((1.0 + 9*0.01)/10) = 0.109, NOT the trailing 0.01; proc = 60_000 ms (10% of 2 cores).
        assert!(
            (host[0].unwrap() - 0.109).abs() < 1e-9,
            "step 0 host {:?}",
            host[0]
        );
        assert!(
            (proc[0].unwrap() - 60_000.0).abs() < 1e-6,
            "step 0 proc {:?}",
            proc[0]
        );
        assert!(
            proc[0].unwrap() / (step_ms as f64 * 2.0) <= host[0].unwrap(),
            "process CPU share must not exceed averaged host CPU on early burst"
        );

        // Step 1: mean((9*0.02 + 0.52)/10) = 0.070, NOT the trailing 0.52; proc = 30_000 ms (5% of 2 cores).
        assert!(
            (host[1].unwrap() - 0.070).abs() < 1e-9,
            "step 1 host {:?}",
            host[1]
        );
        assert!(
            (proc[1].unwrap() - 30_000.0).abs() < 1e-6,
            "step 1 proc {:?}",
            proc[1]
        );

        // Step 2: steady 0.20 host, 120_000 ms proc (20% of 2 cores).
        assert!(
            (host[2].unwrap() - 0.20).abs() < 1e-9,
            "step 2 host {:?}",
            host[2]
        );
        assert!(
            (proc[2].unwrap() - 120_000.0).abs() < 1e-6,
            "step 2 proc {:?}",
            proc[2]
        );

        // Unrelated point-in-time CoreGauge (core_rss) keeps its last sample in each step.
        assert_eq!(
            rss[2],
            Some(150.0),
            "step 2 keeps last in-step sample before exclusive end"
        );
        // A plugin's memory is the most of the step.
        assert_eq!(line("plugin_mem"), [Some(110.0), Some(120.0), Some(150.0)]);
    }

    #[test]
    fn core_cpu_handles_boundary_straddles_missing_samples_and_restarts() {
        let (_d, c) = metrics_db();
        let host_id = core_series(&c, "core_host_cpu_busy_ratio");
        let proc_id = core_series(&c, "core_cpu_ms");

        let step_ms = 60_000i64;
        let start_ms = 1_800_000_000_000i64;
        // Two 60 s steps: [start, start+60s), [start+60s, start+120s).
        // Samples straddle both left and right edges, with a missing core_cpu_ms sample and a restart:
        // - b1 at start-10s (baseline)
        // - b1 at start+20s: span [start-10s, start+20s] (30s, 20s inside step 0) -> host=0.60, proc=30_000
        // - b1 at start+50s: span [start+20s, start+50s] (30s, inside step 0) -> host=0.30, proc MISSING (None)
        // - b2 (restart!) at start+70s (up_ms=0): tick 0 baseline, no CPU points
        // - b2 at start+100s (up_ms=30s): span [start+70s, start+100s] (30s, inside step 1) -> host=0.40, proc=15_000
        // - b2 at start+130s (up_ms=60s, AFTER end_ms): span [start+100s, start+130s] (20s inside step 1) -> host=0.10, proc=9_000
        let rows = [
            (start_ms - 10_000, "b1", 10_000, None, None),
            (start_ms + 20_000, "b1", 40_000, Some(0.60), Some(30_000.0)),
            (start_ms + 50_000, "b1", 70_000, Some(0.30), None),
            (start_ms + 70_000, "b2", 0, None, None),
            (start_ms + 100_000, "b2", 30_000, Some(0.40), Some(15_000.0)),
            (start_ms + 130_000, "b2", 60_000, Some(0.10), Some(9_000.0)),
        ];
        for (ts, boot, up, host, proc) in rows {
            c.execute(
                "INSERT INTO samples(edge_id, ts, boot, up_ms) VALUES ('', ?1, ?2, ?3)",
                rusqlite::params![ts, boot, up],
            )
            .unwrap();
            if let Some(h) = host {
                c.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                    rusqlite::params![host_id, ts, h],
                )
                .unwrap();
            }
            if let Some(p) = proc {
                c.execute(
                    "INSERT INTO points(series_id, ts, value) VALUES (?1, ?2, ?3)",
                    rusqlite::params![proc_id, ts, p],
                )
                .unwrap();
            }
        }

        let span = ChartSpan {
            start_ms,
            step_s: 60,
            n: 2,
        };
        let used = crate::web::range::RangeUsed::new(
            crate::web::range::Range {
                from: jiff::Timestamp::from_millisecond(start_ms).unwrap(),
                to: jiff::Timestamp::from_millisecond(start_ms + 2 * step_ms).unwrap(),
            },
            None,
            false,
        )
        .step(60);
        let chart = chart_span(
            &c,
            &["core_host_cpu_busy_ratio".into(), "core_cpu_ms".into()],
            span,
            &EdgeSel::All,
            used,
        )
        .unwrap();

        let host = &chart.series[0].points;
        let proc = &chart.series[1].points;

        // Step 0: host weighted mean = (0.60*20s + 0.30*30s) / 50s = 0.42; proc = 30_000 * (20/30) = 20_000.
        assert!(
            (host[0].1.unwrap() - 0.42).abs() < 1e-9,
            "step 0 host {:?}",
            host[0]
        );
        assert!(
            (proc[0].1.unwrap() - 20_000.0).abs() < 1e-6,
            "step 0 proc {:?}",
            proc[0]
        );

        // Step 1: tick 0 of b2 creates no span; b2 spans [70s, 100s] (30s) and [100s, 130s] (20s in step 1).
        // host = (0.40*30s + 0.10*20s) / 50s = 0.28; proc = 15_000 + 9_000 * (20/30) = 21_000.
        assert!(
            (host[1].1.unwrap() - 0.28).abs() < 1e-9,
            "step 1 host {:?}",
            host[1]
        );
        assert!(
            (proc[1].1.unwrap() - 21_000.0).abs() < 1e-6,
            "step 1 proc {:?}",
            proc[1]
        );

        // A step covering only [50s, 70s) where no CPU sample ends inside or spans it must remain
        // None, never fabricated 0.0.
        let used_only = crate::web::range::RangeUsed::new(
            crate::web::range::Range {
                from: jiff::Timestamp::from_millisecond(start_ms + 50_000).unwrap(),
                to: jiff::Timestamp::from_millisecond(start_ms + 70_000).unwrap(),
            },
            None,
            false,
        )
        .step(20);
        let gap_span = ChartSpan {
            start_ms: start_ms + 50_000,
            step_s: 20,
            n: 1,
        };
        let gap_chart = chart_span(
            &c,
            &["core_host_cpu_busy_ratio".into(), "core_cpu_ms".into()],
            gap_span,
            &EdgeSel::All,
            used_only,
        )
        .unwrap();
        assert_eq!(gap_chart.series[0].points[0].1, None);
        assert_eq!(gap_chart.series[1].points[0].1, None);
    }
}
