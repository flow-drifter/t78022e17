//! Reading the query log for the UI (core.md §12; api.md §7): the record and detail shapes, the
//! search, the top lists, devices, the device and profile summaries, the trial view and the
//! reply a client got.
//!
//! Every read is bounded: searches page with a cursor (at most [`MAX_LIMIT`] records a page,
//! newest partition first), aggregates read each partition in the window once and merge its rows
//! in a temporary SQLite table, so a window's distinct names never sit in RAM, and lists cap
//! their items. Text from outside core (names, devices, rule text, verdict details) is returned as
//! data; the UI renders it as text only (core.md §12).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use anyhow::Result;
use base64::Engine;
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::attribution::{Attribution, Match};
use super::partition::{LogStore, Partition, hour_start};
use super::record::{self, Rec};

/// Records one search page holds at most.
pub const MAX_LIMIT: usize = 500;
/// Devices `GET devices` lists at most, and addresses per device.
pub const MAX_DEVICES: usize = 5000;
const MAX_ADDRESSES: usize = 32;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// One query record as the log search returns it (api.md §5 `q` records).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogRecord {
    /// The record's id in this API (its hour, edge, boot and seq).
    pub id: String,
    pub ts: String,
    pub edge: String,
    pub boot: String,
    pub seq: i64,
    pub listener: String,
    /// `udp`, `tcp`, `dot` or `doh`.
    pub proto: String,
    /// The source address.
    pub source_addr: String,
    /// The client's name, else the device's MAC, else null.
    pub device: Option<String>,
    pub profile: Option<String>,
    /// How the edge chose `profile`: `listener_endpoint` (a DoH path or DoT name),
    /// `client_mac`, `client_range` or `default`; null when not recorded (an older edge or
    /// partition, or a record without a profile).
    pub selected: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    /// `allow`, `block`, `rewrite`, `refused` or `servfail`.
    pub decision: String,
    /// What decided (api.md §5 `reason`).
    pub reason: Option<Json>,
    pub answers: Vec<String>,
    pub targets: Vec<String>,
    pub cname: Vec<String>,
    pub truncated: bool,
    pub tc: bool,
    pub answer_id: Option<String>,
    pub received_at: Option<String>,
    pub age_s: Option<i64>,
    /// Core never got the referenced answer: only the preview is known.
    pub answer_missing: bool,
    /// The client's DO bit.
    #[serde(rename = "do")]
    pub client_do: bool,
    pub upstream: Option<Json>,
    pub fw: Option<Json>,
    pub us: Option<Json>,
    /// Bundles whose cold check the edge couldn't make.
    pub cold_unchecked: Vec<String>,
    /// The wire check's result: `ok`, `mismatch`, `skipped`, or null before it ran.
    pub wire_check: Option<String>,
    /// When the trial check ran (null before it, or for a record it doesn't check).
    pub trial_check: Option<String>,
    /// Core's check of unchecked cold lookups: `ok`, `missed` or `unavailable`.
    pub cold_check: Option<String>,
    /// Only the preview is known (`truncated` or `answer_missing`).
    pub incomplete: bool,
}

fn parse_json(s: &Option<String>) -> Option<Json> {
    s.as_deref().and_then(|s| serde_json::from_str(s).ok())
}

/// The API shape of a record.
pub fn record_view(r: &Rec) -> LogRecord {
    // Ignore the (potentially much larger) waterfall while serving list and evidence views.
    #[derive(Deserialize)]
    struct Summary {
        #[serde(rename = "trace", default)]
        _trace: serde::de::IgnoredAny,
        #[serde(flatten)]
        timings: serde_json::Map<String, Json>,
    }
    let us = r
        .timings_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Summary>(raw).ok())
        .map(|s| Json::Object(s.timings));
    record_with_timings(r, us)
}

fn record_with_timings(r: &Rec, us: Option<Json>) -> LogRecord {
    LogRecord {
        id: r.api_id(),
        ts: r.ts.clone(),
        edge: r.edge.clone(),
        boot: r.boot.clone(),
        seq: r.seq,
        listener: r.listener.clone(),
        proto: r.proto.clone(),
        source_addr: r.client_ip.clone(),
        device: r.device.clone(),
        profile: r.profile.clone(),
        selected: r.selected.clone(),
        qname: r.qname.clone(),
        qtype: r.qtype.clone(),
        rcode: r.rcode.clone(),
        decision: r.decision.clone(),
        reason: r.reason.as_ref().and_then(|x| serde_json::to_value(x).ok()),
        answers: r.answers.clone(),
        targets: r.targets.clone(),
        cname: r.cname.clone(),
        truncated: r.truncated,
        tc: r.tc,
        answer_id: r.answer_id.clone(),
        received_at: r.received_at.clone(),
        age_s: r.age_s,
        answer_missing: r.answer_missing,
        client_do: r.client_do,
        upstream: parse_json(&r.upstream_json),
        fw: parse_json(&r.fw_json),
        us,
        cold_unchecked: r.cold_unchecked.clone(),
        wire_check: r.wire_check.clone(),
        trial_check: r.trial_check.clone(),
        cold_check: r.cold_check.clone(),
        incomplete: r.incomplete(),
    }
}

/// A page of records.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogPage {
    pub items: Vec<LogRecord>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
}

/// `GET logs` filters (core.md §12 query log).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct LogQuery {
    /// Oldest event time (RFC 3339); default the retention window's start.
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339); default now.
    pub to: Option<String>,
    /// An edge id (all or absent: every edge).
    pub edge: Option<String>,
    /// The client's address.
    pub source_addr: Option<String>,
    /// A device key, as `GET devices` gives it: the client name or MAC an edge named the
    /// client by, or its address when the edge named none (an unnamed record's key is its
    /// address, so a named device's records are not found by its address: `source_addr` finds them).
    pub device: Option<String>,
    /// A query name.
    pub qname: Option<String>,
    /// How qname matches: exact, suffix (default: the name and every name below it) or
    /// substring.
    #[serde(rename = "match")]
    #[schemars(extend("enum" = ["exact", "suffix", "substring"]))]
    pub match_: Option<String>,
    /// allow, block, rewrite, refused or servfail.
    #[schemars(extend("enum" = ["allow", "block", "rewrite", "refused", "servfail"]))]
    pub decision: Option<String>,
    /// A profile id.
    pub profile: Option<String>,
    /// The deciding bundle.
    pub bundle: Option<String>,
    /// The records a trial of this bundle counted (a would-block of it; with `profile=`, that
    /// profile's trial): the queries behind a trial's figures (A-31).
    pub would_block: Option<String>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// The filters of `GET logs`, read and checked once.
struct Filters {
    from: Timestamp,
    to: Timestamp,
    edge: Option<String>,
    source_addr: Option<String>,
    device: Option<String>,
    qname: Option<String>,
    mode: String,
    decision: Option<String>,
    profile: Option<String>,
    bundle: Option<String>,
    would_block: Option<String>,
}

type SqlArgs = Vec<Box<dyn rusqlite::ToSql>>;

impl Filters {
    fn of(q: &LogQuery, retention: std::time::Duration, now: Timestamp) -> Result<Self> {
        let oldest = crate::util::window_start(now, retention);
        let mode = short("match", &q.match_, 16)?.unwrap_or_else(|| "suffix".into());
        if !matches!(mode.as_str(), "exact" | "suffix" | "substring") {
            return Err(bad("match: exact, suffix or substring"));
        }
        let decision = short("decision", &q.decision, 16)?;
        if let Some(d) = &decision
            && !matches!(d.as_str(), "allow" | "block" | "rewrite" | "refused" | "servfail")
        {
            return Err(bad("decision: allow, block, rewrite, refused or servfail"));
        }
        Ok(Self {
            from: time("from", &q.from)?.unwrap_or(oldest).max(oldest),
            to: time("to", &q.to)?.unwrap_or(now),
            edge: short("edge", &q.edge, 256)?.filter(|e| e != "all"),
            source_addr: short("source_addr", &q.source_addr, 64)?,
            device: short("device", &q.device, 256)?,
            qname: short("qname", &q.qname, 253)?.map(|n| n.trim_end_matches('.').to_ascii_lowercase()),
            mode,
            decision,
            profile: short("profile", &q.profile, 128)?,
            bundle: short("bundle", &q.bundle, 128)?,
            would_block: short("would_block", &q.would_block, 128)?,
        })
    }

    /// Normalizes `[from, to)` into microsecond strings and bound inclusivity flags. On negative
    /// year boundaries, strict `< to` becomes `<= to - 1us` when that places both endpoints in the
    /// same negative year so SQLite can use the `events_ts` index directly.
    fn normalize_ts_bounds(from: Timestamp, to: Timestamp) -> (String, bool, String, bool) {
        let from_strict = from.subsec_nanosecond().rem_euclid(1_000) != 0;
        let mut to_inclusive = to.subsec_nanosecond().rem_euclid(1_000) != 0;
        let from_s = crate::util::ts(&from);
        let mut to_s = crate::util::ts(&to);
        if let Some((fy, _)) = crate::blobs::parse_negative_year_ts(&from_s)
            && !to_inclusive
            && to > from
            && let Ok(prev_us) = to.checked_sub(SignedDuration::from_micros(1))
        {
            let prev_s = crate::util::ts(&prev_us);
            if crate::blobs::parse_negative_year_ts(&prev_s).map(|(y, _)| y) == Some(fy) {
                to_s = prev_s;
                to_inclusive = true;
            }
        }
        (from_s, from_strict, to_s, to_inclusive)
    }

    fn push_ts_bound(
        ts_s: String,
        neg: Option<(i32, String)>,
        is_lower: bool,
        strict_or_inclusive: bool,
        clause: &mut String,
        args: &mut SqlArgs,
    ) {
        if let Some((y, rest)) = neg {
            args.push(Box::new(y));
            let p1 = args.len();
            args.push(Box::new(rest));
            let p2 = args.len();
            let pred = match (is_lower, strict_or_inclusive) {
                (true, true) => {
                    crate::blobs::negative_year_after_sql("e.ts", &format!("?{p1}"), &format!("?{p2}"))
                }
                (true, false) => {
                    crate::blobs::negative_year_at_or_after_sql("e.ts", &format!("?{p1}"), &format!("?{p2}"))
                }
                (false, true) => {
                    crate::blobs::negative_year_at_or_before_sql("e.ts", &format!("?{p1}"), &format!("?{p2}"))
                }
                (false, false) => {
                    crate::blobs::negative_year_before_sql("e.ts", &format!("?{p1}"), &format!("?{p2}"))
                }
            };
            clause.push_str(&pred);
        } else {
            args.push(Box::new(ts_s));
            let op = match (is_lower, strict_or_inclusive) {
                (true, true) => ">",
                (true, false) => ">=",
                (false, true) => "<=",
                (false, false) => "<",
            };
            clause.push_str(&format!("e.ts {op} ?{}", args.len()));
        }
    }

    fn push_ts_range(from: Timestamp, to: Timestamp, clause: &mut String, args: &mut SqlArgs) {
        let (from_s, from_strict, to_s, to_inclusive) = Self::normalize_ts_bounds(from, to);
        let from_neg = crate::blobs::parse_negative_year_ts(&from_s).map(|(y, r)| (y, r.to_string()));
        let to_neg = crate::blobs::parse_negative_year_ts(&to_s).map(|(y, r)| (y, r.to_string()));
        let direct_indexed = match (&from_neg, &to_neg) {
            (None, None) => true,
            (Some((fy, _)), Some((ty, _))) => fy == ty,
            _ => false,
        };
        if direct_indexed {
            Self::push_ts_bound(from_s, None, true, from_strict, clause, args);
            clause.push_str(" AND ");
            Self::push_ts_bound(to_s, None, false, to_inclusive, clause, args);
        } else {
            Self::push_ts_bound(from_s, from_neg, true, from_strict, clause, args);
            clause.push_str(" AND ");
            Self::push_ts_bound(to_s, to_neg, false, to_inclusive, clause, args);
        }
    }

    /// The `WHERE` clause of these filters on partition `p`, bounded to `[from, to)`, and its
    /// arguments; `None` when no record of `p` can match (a would-block filter on a partition
    /// without would-blocks). Preserves the direct indexed `e.ts >= ?1 AND e.ts < ?2` predicate
    /// for all non-negative bounds while comparing negative years temporally.
    fn clause_in_range(
        &self,
        p: &super::partition::Partition,
        from: Timestamp,
        to: Timestamp,
    ) -> Option<(String, SqlArgs)> {
        if self.would_block.is_some() && !p.has_table("would_blocks") {
            return None;
        }
        // Half-open, as every range is (A-1): a record at `to` belongs to the next range.
        // Stored `e.ts` has microsecond precision (floored via `format_micros`), so a sub-us
        // `from` (`rem_ns > 0`) excludes `floor_us(from)` (`>`), and a sub-us `to` (`rem_ns > 0`)
        // includes `floor_us(to)` (`<=`), preserving honest `[from, to)` nanosecond semantics.
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        let mut clause = String::from("WHERE ");
        Self::push_ts_range(from, to, &mut clause, &mut args);
        let mut add = |cond: &str, v: Box<dyn rusqlite::ToSql>, clause: &mut String| {
            args.push(v);
            clause.push_str(&cond.replace('?', &format!("?{}", args.len())));
        };
        if let Some(e) = &self.edge {
            add(" AND e.edge_id = ?", Box::new(e.clone()), &mut clause);
        }
        if let Some(c) = &self.source_addr {
            add(" AND e.client_ip = ?", Box::new(c.clone()), &mut clause);
        }
        if let Some(d) = &self.device {
            // `coalesce(e.device, e.client_ip) = ?`, the device list's key, written so the
            // device and address indexes serve it.
            add(
                " AND (e.device = ? OR (e.device IS NULL AND e.client_ip = ?))",
                Box::new(d.clone()),
                &mut clause,
            );
        }
        if let Some(n) = &self.qname {
            match self.mode.as_str() {
                "exact" => add(" AND e.qname = ?", Box::new(n.clone()), &mut clause),
                "substring" => add(" AND instr(e.qname, ?) > 0", Box::new(n.clone()), &mut clause),
                _ => {
                    add(" AND (e.qname = ?", Box::new(n.clone()), &mut clause);
                    add(
                        " OR e.qname LIKE ? ESCAPE '\\')",
                        Box::new(format!("%.{}", like_escape(n))),
                        &mut clause,
                    );
                }
            }
        }
        if let Some(d) = &self.decision {
            add(" AND e.decision = ?", Box::new(d.clone()), &mut clause);
        }
        if let Some(pr) = &self.profile {
            add(" AND e.profile = ?", Box::new(pr.clone()), &mut clause);
        }
        if let Some(b) = &self.bundle {
            add(" AND e.bundle = ?", Box::new(b.clone()), &mut clause);
        }
        if let Some(b) = &self.would_block {
            add(
                " AND EXISTS (SELECT 1 FROM would_blocks w WHERE w.edge_id = e.edge_id AND w.boot = e.boot AND w.seq = e.seq AND w.bundle_id = ?)",
                Box::new(b.clone()),
                &mut clause,
            );
        }
        Some((clause, args))
    }
}

/// `GET logs/totals`: how many records the filters match, by decision (A-31).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct LogTotals {
    pub total: u64,
    /// Every decision is present.
    pub by_decision: BTreeMap<String, u64>,
    /// False when the range spans more than 74 hourly partitions (the default 72 h retention's,
    /// with an hour boundary): the newest 74 are counted, and `from` says where counting began.
    pub complete: bool,
    /// The range counted: from (clamped to the retention window, or moved to the oldest hour
    /// counted) and to.
    pub from: String,
    pub to: String,
}

/// `GET logs/totals`: the filters of `GET logs`, without paging.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct LogTotalsQuery {
    /// Oldest event time (RFC 3339); default the retention window's start.
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339); default now.
    pub to: Option<String>,
    /// An edge id (all or absent: every edge).
    pub edge: Option<String>,
    /// The client's address.
    pub source_addr: Option<String>,
    /// A device key, as `GET devices` gives it.
    pub device: Option<String>,
    /// A query name.
    pub qname: Option<String>,
    /// How qname matches: exact, suffix (default) or substring.
    #[serde(rename = "match")]
    #[schemars(extend("enum" = ["exact", "suffix", "substring"]))]
    pub match_: Option<String>,
    /// allow, block, rewrite, refused or servfail.
    #[schemars(extend("enum" = ["allow", "block", "rewrite", "refused", "servfail"]))]
    pub decision: Option<String>,
    /// A profile id.
    pub profile: Option<String>,
    /// The deciding bundle.
    pub bundle: Option<String>,
    /// The records a trial of this bundle counted.
    pub would_block: Option<String>,
}

impl From<LogTotalsQuery> for LogQuery {
    fn from(q: LogTotalsQuery) -> Self {
        LogQuery {
            from: q.from,
            to: q.to,
            edge: q.edge,
            source_addr: q.source_addr,
            device: q.device,
            qname: q.qname,
            match_: q.match_,
            decision: q.decision,
            profile: q.profile,
            bundle: q.bundle,
            would_block: q.would_block,
            cursor: None,
            limit: None,
        }
    }
}

/// Hourly partitions `GET logs/totals` counts at most, newest first: as many as a summary reads,
/// so the default retention (72 h) is counted whole and a longer range is cut, with
/// `complete: false` (README §2 Bounded).
pub const TOTALS_MAX_PARTITIONS: usize = SUMMARY_MAX_PARTITIONS;
// The descriptions that state it say 74.
const _: () = assert!(TOTALS_MAX_PARTITIONS == 74);

fn count_partition_decisions(
    p: &Partition,
    clause: &str,
    args: &[Box<dyn rusqlite::ToSql>],
    total: &mut u64,
    by: &mut BTreeMap<String, u64>,
) -> Result<()> {
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    let mut st = p.conn.prepare(&format!(
        "SELECT e.decision, count(*) FROM events e {clause} GROUP BY e.decision"
    ))?;
    let mut rows = st.query(refs.as_slice())?;
    while let Some(r) = rows.next()? {
        let d: Option<String> = r.get(0)?;
        let n = crate::util::nonneg(r.get(1)?);
        *total += n;
        if let Some(d) = d {
            *by.entry(d).or_default() += n;
        }
    }
    Ok(())
}

fn format_bound(t: &Timestamp) -> String {
    if t.subsec_nanosecond().rem_euclid(1_000) != 0 {
        format!("{t:.9}")
    } else {
        crate::util::ts(t)
    }
}

/// The totals of `GET logs`'s filters (`cursor` and `limit` are ignored), over the newest
/// [`TOTALS_MAX_PARTITIONS`] distinct physical partitions of the range, matching [`search`]'s
/// logical bounds, ordering, and canonical-wins cross-partition record uniqueness.
pub fn totals(
    store: &LogStore,
    q: &LogQuery,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<LogTotals> {
    let f = Filters::of(q, retention, now)?;
    let mut by: BTreeMap<String, u64> = ["allow", "block", "rewrite", "refused", "servfail"]
        .into_iter()
        .map(|d| (d.to_string(), 0))
        .collect();
    let mut total = 0u64;
    let on_disk: Vec<Timestamp> = store.list()?.into_iter().map(|(h, _)| h).collect();
    // Cap by distinct physical partition files intersecting `[f.from, f.to)` (counting a
    // pre-epoch file once even when it can serve both its own hour and its preceding legacy hour).
    let mut candidate_files: Vec<Timestamp> = on_disk
        .iter()
        .copied()
        .filter(|&p| {
            f.from < f.to
                && ((p < f.to && super::partition::hour_end(&p) > f.from)
                    || (p <= Timestamp::UNIX_EPOCH
                        && prev_hour(p).is_some()
                        && picket_api::time::saturating_sub(p, SignedDuration::from_secs(1)) < f.to
                        && p > f.from))
        })
        .collect();
    candidate_files.reverse();
    let complete = candidate_files.len() <= TOTALS_MAX_PARTITIONS;
    let from = if complete {
        f.from
    } else {
        // Newest first: the oldest of the newest `TOTALS_MAX_PARTITIONS` files is where counting
        // begins, ensuring `search([totals.from, totals.to))` touches the exact same logical set.
        f.from.max(candidate_files[TOTALS_MAX_PARTITIONS - 1])
    };
    let buckets = search_buckets_from_list(on_disk, from, f.to, None);
    for bucket in buckets {
        let (range_from, range_to) = if bucket.clamp_to_hour {
            (
                from.max(bucket.hour),
                f.to.min(super::partition::hour_end(&bucket.hour)),
            )
        } else {
            (from, f.to)
        };
        if bucket.partitions.len() == 1 {
            let Some(p) = store.open(&bucket.partitions[0], false)? else {
                continue;
            };
            let Some((clause, args)) = f.clause_in_range(&p, range_from, range_to) else {
                continue;
            };
            count_partition_decisions(&p, &clause, &args, &mut total, &mut by)?;
            continue;
        }
        // Overlapping pre-epoch pair (`[canonical, legacy]`): aggregate the canonical partition
        // directly, then count only rows from the legacy neighbour whose primary key
        // `(edge_id, boot, seq)` is absent from the canonical partition (unconditional
        // canonical-wins parity with `search`, `detail`, and `grants`).
        let primary = store.open(&bucket.partitions[0], false)?;
        if let Some(p0) = primary.as_ref()
            && let Some((clause0, args0)) = f.clause_in_range(p0, range_from, range_to)
        {
            count_partition_decisions(p0, &clause0, &args0, &mut total, &mut by)?;
        }
        for part_hour in &bucket.partitions[1..] {
            let Some(p) = store.open(part_hour, false)? else {
                continue;
            };
            let Some((clause, args)) = f.clause_in_range(&p, range_from, range_to) else {
                continue;
            };
            let Some(p0) = primary.as_ref() else {
                count_partition_decisions(&p, &clause, &args, &mut total, &mut by)?;
                continue;
            };
            let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
            let mut st = p.conn.prepare(&format!(
                "SELECT e.edge_id, e.boot, e.seq, e.decision FROM events e {clause}"
            ))?;
            let mut rows = st.query(refs.as_slice())?;
            while let Some(r) = rows.next()? {
                let edge_id: String = r.get(0)?;
                let boot: String = r.get(1)?;
                let seq: i64 = r.get(2)?;
                if super::record::has_event_key(p0, &edge_id, &boot, seq)? {
                    continue;
                }
                let d: Option<String> = r.get(3)?;
                total += 1;
                if let Some(d) = d {
                    *by.entry(d).or_default() += 1;
                }
            }
        }
    }
    Ok(LogTotals {
        total,
        by_decision: by,
        complete,
        from: format_bound(&from),
        to: format_bound(&f.to),
    })
}

/// A refusal of a query parameter (`400`).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BadQuery(pub String);

#[derive(Serialize, Deserialize)]
struct Cursor {
    h: String,
    ts: String,
    e: String,
    b: String,
    s: i64,
}

fn bad(m: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(BadQuery(m.into()))
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

fn short(field: &str, v: &Option<String>, max: usize) -> Result<Option<String>> {
    match v.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) if s.len() > max || s.chars().any(char::is_control) => {
            Err(bad(format!("{field}: at most {max} printable characters")))
        }
        Some(s) => Ok(Some(s.to_string())),
    }
}

/// Parses a canonical signed-year UTC timestamp (`-YYYYYY-MM-DDTHH:MM:SS(.fffffffff)?Z`) returned
/// by [`format_bound`], so signed-year `LogTotals` bounds round-trip through `search` without
/// loosening wire RFC 3339 validation.
fn parse_canonical_signed_bound(s: &str) -> Option<Timestamp> {
    let body = s.strip_prefix('-')?.strip_suffix('Z')?;
    let (main, _) = match body.split_once('.') {
        Some((m, f)) if !f.is_empty() && f.len() <= 9 && f.bytes().all(|b| b.is_ascii_digit()) => {
            (m, Some(f))
        }
        Some(_) => return None,
        None => (body, None),
    };
    let b = main.as_bytes();
    if b.len() != 21
        || b[6] != b'-'
        || b[9] != b'-'
        || b[12] != b'T'
        || b[15] != b':'
        || b[18] != b':'
        || !b[0..6].iter().all(u8::is_ascii_digit)
        || !b[7..9].iter().all(u8::is_ascii_digit)
        || !b[10..12].iter().all(u8::is_ascii_digit)
        || !b[13..15].iter().all(u8::is_ascii_digit)
        || !b[16..18].iter().all(u8::is_ascii_digit)
        || !b[19..21].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    s.parse::<Timestamp>().ok()
}

fn time(field: &str, v: &Option<String>) -> Result<Option<Timestamp>> {
    match v.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) if s.starts_with('-') => parse_canonical_signed_bound(s)
            .map(Some)
            .ok_or_else(|| bad(format!("{field}: an RFC 3339 time"))),
        Some(s) => match picket_api::time::parse(s) {
            Ok(t) => Ok(Some(t)),
            // A real time past the timestamp range (the UI's date picker can send
            // 9999-12-31T23:59:00.000Z): the range's end, as a bound it means the same.
            Err(picket_api::time::ParseError::OutOfRange) => Ok(Some(Timestamp::MAX)),
            Err(picket_api::time::ParseError::Invalid) => Err(bad(format!("{field}: an RFC 3339 time"))),
        },
    }
}

/// The partitions in `[from, to)`, newest first (including the pre-epoch legacy neighbour hour
/// only when `to` reaches past its final-second boundary, so rows filed there by pre-fix
/// `hour_start` remain visible without opening an unreachable next file).
pub(crate) fn partitions_between(store: &LogStore, from: Timestamp, to: Timestamp) -> Result<Vec<Timestamp>> {
    let lo = hour_start(&from);
    let to_hour = hour_start(&to);
    let next_hi = super::partition::hour_end(&to_hour);
    let hi = if to < Timestamp::UNIX_EPOCH
        && to > picket_api::time::saturating_sub(next_hi, SignedDuration::from_secs(1))
    {
        next_hi
    } else {
        to
    };
    let mut v: Vec<Timestamp> = store
        .list()?
        .into_iter()
        .map(|(h, _)| h)
        .filter(|h| *h >= lo && *h <= hi)
        .collect();
    v.reverse();
    Ok(v)
}

fn prev_hour(h: Timestamp) -> Option<Timestamp> {
    let prev = h.checked_sub(SignedDuration::from_secs(1)).ok()?;
    let ph = hour_start(&prev);
    (ph < h).then_some(ph)
}

/// One logical hour in [`search`], with the physical partition(s) that may hold its rows.
/// Post-epoch hours (`> UNIX_EPOCH`) always have one strictly isolated partition; pre-epoch hours
/// (`< UNIX_EPOCH`) may merge rows from `hour` and its legacy neighbour `hour_end(hour)`.
struct SearchBucket {
    hour: Timestamp,
    partitions: Vec<Timestamp>,
    clamp_to_hour: bool,
}

fn search_buckets(
    store: &LogStore,
    from: Timestamp,
    to: Timestamp,
    cursor_hour: Option<Timestamp>,
) -> Result<Vec<SearchBucket>> {
    if from >= to {
        return Ok(Vec::new());
    }
    let on_disk: Vec<Timestamp> = store.list()?.into_iter().map(|(h, _)| h).collect();
    Ok(search_buckets_from_list(on_disk, from, to, cursor_hour))
}

fn search_buckets_from_list(
    on_disk: Vec<Timestamp>,
    from: Timestamp,
    to: Timestamp,
    cursor_hour: Option<Timestamp>,
) -> Vec<SearchBucket> {
    if from >= to || on_disk.is_empty() {
        return Vec::new();
    }
    let mut map: BTreeMap<Timestamp, Vec<Timestamp>> = BTreeMap::new();
    for p in on_disk {
        if p < to && super::partition::hour_end(&p) > from && cursor_hour.is_none_or(|ch| p <= ch) {
            map.entry(p).or_default().push(p);
        }
        // Any partition at or before the Unix epoch may also hold pre-fix legacy last-second rows
        // belonging to its preceding logical hour (`(p - 1s, p)`).
        if p <= Timestamp::UNIX_EPOCH
            && let Some(prev) = prev_hour(p)
            && picket_api::time::saturating_sub(p, SignedDuration::from_secs(1)) < to
            && p > from
            && cursor_hour.is_none_or(|ch| prev <= ch)
        {
            map.entry(prev).or_default().push(p);
        }
    }
    map.into_iter()
        .rev()
        .map(|(hour, partitions)| SearchBucket {
            hour,
            partitions,
            clamp_to_hour: hour <= Timestamp::UNIX_EPOCH,
        })
        .collect()
}

fn cmp_rec_desc(a: &Rec, b: &Rec) -> std::cmp::Ordering {
    crate::blobs::cmp_ts(&b.ts, &a.ts)
        .then_with(|| b.edge.cmp(&a.edge))
        .then_with(|| b.boot.cmp(&a.boot))
        .then_with(|| b.seq.cmp(&a.seq))
}

fn load_partition_page_from(
    p: &Partition,
    f: &Filters,
    range_from: Timestamp,
    range_to: Timestamp,
    cursor: Option<(&str, &str, &str, i64)>,
    limit: usize,
) -> Result<Vec<Rec>> {
    let Some((mut clause, mut args)) = f.clause_in_range(p, range_from, range_to) else {
        return Ok(Vec::new());
    };
    if let Some((ts, e, b, s)) = cursor {
        args.push(Box::new(ts.to_string()));
        let a = args.len();
        args.push(Box::new(e.to_string()));
        args.push(Box::new(b.to_string()));
        args.push(Box::new(s));
        clause.push_str(&format!(
            " AND (e.ts, e.edge_id, e.boot, e.seq) < (?{}, ?{}, ?{}, ?{})",
            a,
            a + 1,
            a + 2,
            a + 3
        ));
    }
    args.push(Box::new(limit));
    clause.push_str(&format!(
        " ORDER BY e.ts DESC, e.edge_id DESC, e.boot DESC, e.seq DESC LIMIT ?{}",
        args.len()
    ));
    let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
    Ok(record::load(p, &clause, &refs)?)
}

fn load_partition_page(
    store: &LogStore,
    f: &Filters,
    part_hour: &Timestamp,
    range_from: Timestamp,
    range_to: Timestamp,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Vec<Rec>> {
    let Some(p) = store.open(part_hour, false)? else {
        return Ok(Vec::new());
    };
    let cur = cursor.map(|c| (c.ts.as_str(), c.e.as_str(), c.b.as_str(), c.s));
    load_partition_page_from(&p, f, range_from, range_to, cur, limit)
}

/// Loads up to `need` rows from a pre-epoch legacy neighbour partition `p`, unconditionally
/// skipping any key `(edge_id, boot, seq)` that exists in its canonical partition `primary`.
/// Uses keyset refill so shadowed rows never shorten a page.
fn load_unshadowed_partition_page(
    p: &Partition,
    primary: Option<&Partition>,
    f: &Filters,
    range_from: Timestamp,
    range_to: Timestamp,
    cursor: Option<&Cursor>,
    need: usize,
) -> Result<Vec<Rec>> {
    let Some(p0) = primary else {
        let cur = cursor.map(|c| (c.ts.as_str(), c.e.as_str(), c.b.as_str(), c.s));
        return load_partition_page_from(p, f, range_from, range_to, cur, need);
    };
    let mut kept: Vec<Rec> = Vec::with_capacity(need);
    let mut cur: Option<(String, String, String, i64)> =
        cursor.map(|c| (c.ts.clone(), c.e.clone(), c.b.clone(), c.s));
    while kept.len() < need {
        let batch_lim = need.saturating_sub(kept.len()).max(32);
        let cur_ref = cur
            .as_ref()
            .map(|(ts, e, b, s)| (ts.as_str(), e.as_str(), b.as_str(), *s));
        let rows = load_partition_page_from(p, f, range_from, range_to, cur_ref, batch_lim)?;
        let got_len = rows.len();
        for r in rows {
            cur = Some((r.ts.clone(), r.edge.clone(), r.boot.clone(), r.seq));
            if super::record::has_event_key(p0, &r.edge, &r.boot, r.seq)? {
                continue;
            }
            kept.push(r);
            if kept.len() >= need {
                break;
            }
        }
        if got_len < batch_lim {
            break;
        }
    }
    Ok(kept)
}

fn load_bucket(
    store: &LogStore,
    f: &Filters,
    bucket: &SearchBucket,
    cursor: Option<&Cursor>,
    cursor_hour: Option<Timestamp>,
    need: usize,
) -> Result<Vec<Rec>> {
    let (range_from, range_to) = if bucket.clamp_to_hour {
        (
            f.from.max(bucket.hour),
            f.to.min(super::partition::hour_end(&bucket.hour)),
        )
    } else {
        (f.from, f.to)
    };
    let bucket_cursor = cursor.filter(|_| cursor_hour == Some(bucket.hour));
    if bucket.partitions.len() == 1 {
        return load_partition_page(
            store,
            f,
            &bucket.partitions[0],
            range_from,
            range_to,
            bucket_cursor,
            need,
        );
    }
    // Overlapping pre-epoch pair (`[canonical, legacy]`): canonical partition wins unconditionally
    // for any `(edge_id, boot, seq)` present there, ensuring wide pages, 1-by-1 pagination,
    // filtered queries, `totals`, `detail`, and `grants` all observe the exact same logical set.
    let primary = store.open(&bucket.partitions[0], false)?;
    let mut merged: Vec<Rec> = match primary.as_ref() {
        Some(p0) => {
            let cur = bucket_cursor.map(|c| (c.ts.as_str(), c.e.as_str(), c.b.as_str(), c.s));
            load_partition_page_from(p0, f, range_from, range_to, cur, need)?
        }
        None => Vec::new(),
    };
    for part_hour in &bucket.partitions[1..] {
        let Some(p) = store.open(part_hour, false)? else {
            continue;
        };
        merged.extend(load_unshadowed_partition_page(
            &p,
            primary.as_ref(),
            f,
            range_from,
            range_to,
            bucket_cursor,
            need,
        )?);
    }
    merged.sort_by(cmp_rec_desc);
    merged.truncate(need);
    Ok(merged)
}

/// `GET logs`: the records matching `q`, newest first, a page at a time.
pub fn search(
    store: &LogStore,
    q: &LogQuery,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<LogPage> {
    // Checked as every UI API `limit` is (`web::api::limit_param`).
    let limit = match q.limit {
        None => 100,
        Some(n) if (1..=MAX_LIMIT).contains(&n) => n,
        Some(_) => return Err(bad(format!("limit: 1 to {MAX_LIMIT}"))),
    };
    let f = Filters::of(q, retention, now)?;
    let (from, to) = (f.from, f.to);
    let cursor: Option<Cursor> = match q.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(c) => Some(
            crate::web::api::decode_cursor(c)
                .and_then(|s| serde_json::from_str(&s).ok())
                .ok_or_else(|| bad("cursor: the next_cursor of a previous page"))?,
        ),
    };
    let cursor_hour: Option<Timestamp> = match &cursor {
        None => None,
        Some(c) => {
            let ch = crate::util::parse_stored_ts(&c.h)
                .map(|t| hour_start(&t))
                .ok_or_else(|| bad("cursor: the next_cursor of a previous page"))?;
            let ts = crate::util::parse_stored_ts(&c.ts)
                .ok_or_else(|| bad("cursor: the next_cursor of a previous page"))?;
            let ts_hour = hour_start(&ts);
            // Accept valid pre-upgrade cursors whose `h` was computed by pre-fix `hour_start`
            // (next hour for a pre-epoch final-second record) and anchor them to `ts`'s true
            // logical hour so the bucket cursor filter runs instead of repeating the cursor row.
            if ch != ts_hour && super::partition::possible_legacy_hour(&ts) != Some(ch) {
                return Err(bad("cursor: the next_cursor of a previous page"));
            }
            Some(ts_hour)
        }
    };
    let mut items: Vec<LogRecord> = Vec::new();
    let mut last: Option<(Rec, Timestamp)> = None;
    for bucket in search_buckets(store, from, to, cursor_hour)? {
        let need = limit - items.len() + 1;
        let recs = load_bucket(store, &f, &bucket, cursor.as_ref(), cursor_hour, need)?;
        for r in recs {
            if items.len() >= limit {
                // One more exists: the page has a next cursor.
                let (l, l_hour) = last.as_ref().map_or((&r, bucket.hour), |(l, h)| (l, *h));
                let c = Cursor {
                    h: crate::util::ts(&l.time().map(|t| hour_start(&t)).unwrap_or(l_hour)),
                    ts: l.ts.clone(),
                    e: l.edge.clone(),
                    b: l.boot.clone(),
                    s: l.seq,
                };
                return Ok(LogPage {
                    items,
                    next_cursor: Some(crate::web::api::encode_cursor(&serde_json::to_string(&c)?)),
                });
            }
            items.push(record_view(&r));
            last = Some((r, bucket.hour));
        }
    }
    Ok(LogPage {
        items,
        next_cursor: None,
    })
}

/// The reply a client got (core.md §6 "The reply a client got").
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Reply {
    /// `response` (the reply the edge made), `tc` (cut to the header, question and OPT),
    /// `answer` (the referenced answer as the edge served it) or `preview` (only the logged
    /// preview is known).
    pub source: String,
    /// Only the preview is known (a reply the edge made whose `response` was left out for size,
    /// or a `truncated`/`answer_missing` record).
    pub incomplete: bool,
    /// The reply's wire, base64.
    pub wire: Option<String>,
    /// Its records, in presentation format.
    pub records: Vec<String>,
    /// The reply decoded (A-30), when `wire` holds one.
    pub decoded: Option<DecodedMessage>,
    pub rcode: Option<String>,
    pub tc: bool,
    /// The `answer` rebuild applies this core's serving rules (picket-wire's scrub, the DO=0
    /// predicate, the stale EDE), but the record came from an edge boot of another release, or
    /// one whose release core never heard: that edge may have served by other rules, so the
    /// rebuilt reply may differ from the one the client got. False for every other source.
    pub approximate: bool,
}

/// The upstream answer a record references, as evidence.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AnswerView {
    pub id: String,
    pub received_at: Option<String>,
    pub age_s: Option<i64>,
    /// The scrubbed answer as logged, base64.
    pub wire: String,
    /// Its records, in presentation format.
    pub records: Vec<String>,
    /// The answer decoded (A-30).
    pub decoded: Option<DecodedMessage>,
}

/// One lookup on the record (api.md §5 `lookups[]`). Every field is always sent, null where it
/// has no value.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct LookupView {
    pub provider: String,
    pub verdict: Option<String>,
    pub score: Option<f64>,
    pub reason: Option<String>,
    /// The module's detail of the answer, a small JSON object as logged (providers.md §4, api.md
    /// §5), null when the lookup has none (a cache hit, a timeout, a module that gives none): the
    /// same value an alert's `details.providers[].detail` and an evidence copy's
    /// `lookups[].detail` hold. The UI renders it as text only (core.md §12).
    #[schemars(with = "Option<serde_json::Map<String, Json>>")]
    pub detail: Option<Json>,
    /// `cache` for a verdict from the edge's RAM tier or verdict set, else `provider`.
    pub source: String,
    pub ms: Option<u64>,
    pub timed_out: bool,
    pub retry: bool,
}

/// A record's attribution as the detail shows it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AttributionView {
    /// `complete`, `incomplete` or `unavailable` (storage.md §3 `attribution.status`).
    pub state: String,
    /// Every match with its feed, text, line, format and role.
    pub matches: Vec<Match>,
    /// The ladder step and bundle replay found decisive.
    pub decisive: Option<(u8, String)>,
    /// `ok`, `mismatch`, `unverified` or `skipped` (core.md §6 step 4).
    pub self_check: String,
    /// Why the self-check isn't `ok`: for `mismatch`, the check that failed (`ladder`,
    /// `decision`, `stage`, `key`, `cold`); for `unverified`, the evidence missing
    /// (`cold_unavailable`, `cold_listing`, `cold_bound`, `no_key`); for `skipped`,
    /// `unavailable` or `partial`. Null when `ok`, and for attributions stored before it.
    pub self_check_reason: Option<String>,
    /// The versions or feed runs that are gone (state `unavailable`).
    pub unavailable: Vec<super::attribution::UnavailableView>,
}

/// A would-block of a trial bundle on the record.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WouldBlockView {
    pub bundle: String,
    pub head: String,
    pub key: Option<String>,
    pub stage: Option<String>,
    pub status: Option<String>,
    pub matches: Vec<Match>,
}

/// `GET logs/{id}`: the record, the reply the client got, the upstream answer, the attribution
/// with roles, each lookup's verdict, reason and detail, the trial would-blocks and the versions.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogDetail {
    #[serde(flatten)]
    pub record: LogRecord,
    /// Request-relative operations retained by the edge, when capture was enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<picket_api::logs::RequestTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_waterfall: Option<crate::lookups::waterfall::AsyncWaterfall>,
    pub attribution: Option<AttributionView>,
    pub lookups: Vec<LookupView>,
    pub versions: Option<Json>,
    /// The upstream answer `answer_id` names (separate evidence for a CNAME rewrite).
    pub answer: Option<AnswerView>,
    /// The reply the client got (core.md §6).
    pub response: Reply,
    pub would_blocks: Vec<WouldBlockView>,
    /// What the record was decided with and what changed since (A-17), typed, with whole ids.
    pub context: RecordContext,
}

/// How the edge chose the record's profile (A-4's `selected`).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct ProfileSelection {
    /// `listener_endpoint`, `client_mac`, `client_range` or `default`; null when the record
    /// doesn't say (an older edge).
    pub reason: Option<String>,
    /// The listener the query came in on.
    pub listener: String,
    /// The client entry that names the device, when one did (the record's device is its name).
    pub client: Option<String>,
}

/// One bundle version the record's edge held.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PolicyBundle {
    /// The head as the record logged it (16 hex characters).
    pub recorded: String,
    /// The whole head id; null when core no longer keeps that version.
    pub head: Option<String>,
    /// When core published it.
    pub built_at: Option<String>,
    /// The edge was activating it part-way (shards on different heads).
    pub partial: bool,
}

/// The configuration and bundle versions the record was decided with.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct Policy {
    /// The edge configuration as logged (short) and its whole id (null when core no longer
    /// keeps it).
    pub edge_config_recorded: Option<String>,
    pub edge_config: Option<String>,
    pub bundles: BTreeMap<String, PolicyBundle>,
}

/// What changed since the record, for the profile it names.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct SinceRecord {
    /// Of the bundles the profile blocks, allows or tries now, those whose head now is another
    /// than the one the record's edge held (or that it didn't hold).
    pub bundle_changed: Vec<String>,
    /// The profile was changed since the record (the journal); null for a record naming no
    /// profile.
    pub profile_changed: Option<bool>,
    /// False when the journal no longer reaches back to the record's time.
    pub complete: bool,
}

/// `LogDetail.context` (A-17).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct RecordContext {
    pub profile_selection: ProfileSelection,
    pub policy: Policy,
    pub since: SinceRecord,
}

/// The context of record `r` (its view `rec`), from core's tables and the configuration now.
pub fn context(
    core: &Connection,
    model: &crate::config::Model,
    rec: &LogRecord,
    versions_json: &str,
) -> Result<RecordContext> {
    let client = rec
        .device
        .as_deref()
        .filter(|d| model.clients.iter().any(|c| c.name == *d))
        .map(str::to_string);
    let mut policy = Policy::default();
    if let Some(v) = super::replay::parse_versions(versions_json) {
        policy.edge_config = super::replay::load_config(core, &rec.edge, &v.config)?.map(|c| c.id);
        policy.edge_config_recorded = Some(v.config.clone());
        for (bundle, bv) in &v.bundles {
            let (short, partial) = match bv {
                picket_api::logs::BundleVersion::Plain(h) => (h.clone(), false),
                picket_api::logs::BundleVersion::Parts(p) => (p.head.clone(), true),
            };
            let row: Option<(String, String)> =
                if !short.is_empty() && short.len() <= 64 && short.bytes().all(|b| b.is_ascii_hexdigit()) {
                    core.query_row(
                        "SELECT head_id, published_at FROM bundle_versions
                     WHERE bundle_id = ?1 AND head_id >= ?2 AND head_id < ?2 || 'g' LIMIT 1",
                        params![bundle, short.to_ascii_lowercase()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
                } else {
                    None
                };
            policy.bundles.insert(
                bundle.clone(),
                PolicyBundle {
                    recorded: short,
                    head: row.as_ref().map(|r| r.0.clone()),
                    built_at: row.map(|r| r.1),
                    partial,
                },
            );
        }
    }
    let mut since = SinceRecord::default();
    let oldest: Option<String> = core.query_row("SELECT min(at) FROM config_changes", [], |r| r.get(0))?;
    since.complete = oldest.as_deref().is_some_and(|o| o <= rec.ts.as_str());
    if let Some(p) = rec.profile.as_deref() {
        since.profile_changed = Some(core.query_row(
            "SELECT EXISTS (SELECT 1 FROM config_changes WHERE entity = 'profile' AND entity_id = ?1 AND at > ?2)",
            params![p, rec.ts],
            |r| r.get(0),
        )?);
        if let Some(def) = model.profiles.get(p) {
            let mut uses: Vec<&String> = def
                .edge
                .block
                .iter()
                .chain(&def.edge.allow)
                .chain(&def.trial_bundles)
                .collect();
            uses.sort();
            uses.dedup();
            let mut st = core.prepare_cached("SELECT head_id FROM bundle_builds WHERE bundle_id = ?1")?;
            for b in uses {
                let now: Option<String> = st.query_row([b], |r| r.get(0)).optional()?.flatten();
                let held = policy.bundles.get(b);
                let same = match (held, &now) {
                    (Some(h), Some(n)) => match &h.head {
                        Some(full) => full == n,
                        None => n.starts_with(&h.recorded.to_ascii_lowercase()),
                    },
                    (None, None) => true,
                    _ => false,
                };
                if !same {
                    since.bundle_changed.push(b.clone());
                }
            }
        }
    }
    Ok(RecordContext {
        profile_selection: ProfileSelection {
            reason: rec.selected.clone(),
            listener: rec.listener.clone(),
            client,
        },
        policy,
        since,
    })
}

/// The records of a message in presentation format (decoded with `domain`; bounded).
/// A DNS message decoded for display (UI need A-30): its header, question and records, each
/// field as text. Records past 256 in a section are left out (`complete` false), as is anything
/// after a part that doesn't parse.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecodedMessage {
    pub id: u16,
    /// `NOERROR`, `NXDOMAIN`, `SERVFAIL`, …
    pub rcode: String,
    /// The header flags set: `qr`, `aa`, `tc`, `rd`, `ra`, `ad`, `cd`.
    pub flags: Vec<String>,
    pub question: Vec<DecodedQuestion>,
    pub answer: Vec<DecodedRecord>,
    pub authority: Vec<DecodedRecord>,
    /// The additional section, the OPT record included (type `OPT`).
    pub additional: Vec<DecodedRecord>,
    /// False when the message held more than this lists, or stopped parsing.
    pub complete: bool,
}

/// A question as a decoded message lists it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecodedQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub qtype: String,
    pub class: String,
}

/// A record as a decoded message lists it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecodedRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub class: String,
    pub ttl: u32,
    /// The record data in presentation format; `\# <length>` for data this release can't read.
    pub data: String,
}

/// Records one decoded section lists at most.
const DECODED_MAX: usize = 256;

/// Decodes `msg` for display; `None` when its header doesn't parse.
pub fn decode_message(msg: &[u8]) -> Option<DecodedMessage> {
    use domain::base::Message;
    use domain::base::name::ParsedName;
    use domain::rdata::AllRecordData;
    let m = Message::from_octets(msg).ok()?;
    let h = m.header();
    let flags = [
        ("qr", h.qr()),
        ("aa", h.aa()),
        ("tc", h.tc()),
        ("rd", h.rd()),
        ("ra", h.ra()),
        ("ad", h.ad()),
        ("cd", h.cd()),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(f, _)| f.to_string())
    .collect();
    let clean = |s: String| crate::util::sanitize_for_message(&s, 1024);
    let mut out = DecodedMessage {
        id: h.id(),
        rcode: h.rcode().to_string(),
        flags,
        question: Vec::new(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        complete: true,
    };
    let Ok((q, a, ns, ar)) = m.sections() else {
        out.complete = false;
        return Some(out);
    };
    for qq in q {
        match qq {
            Ok(qq) if out.question.len() < DECODED_MAX => out.question.push(DecodedQuestion {
                name: clean(qq.qname().to_string()),
                qtype: qq.qtype().to_string(),
                class: qq.qclass().to_string(),
            }),
            _ => {
                out.complete = false;
                break;
            }
        }
    }
    let sections = [a, ns, ar];
    for (i, sec) in sections.into_iter().enumerate() {
        let mut list = Vec::new();
        for rec in sec {
            let Ok(rec) = rec else {
                out.complete = false;
                break;
            };
            if list.len() >= DECODED_MAX {
                out.complete = false;
                break;
            }
            let data = match rec.to_record::<AllRecordData<&[u8], ParsedName<&[u8]>>>() {
                Ok(Some(r)) => r.data().to_string(),
                _ => format!("\\# {}", rec.rdlen()),
            };
            list.push(DecodedRecord {
                name: clean(rec.owner().to_string()),
                rtype: rec.rtype().to_string(),
                class: rec.class().to_string(),
                ttl: rec.ttl().as_secs(),
                data: clean(data),
            });
        }
        match i {
            0 => out.answer = list,
            1 => out.authority = list,
            _ => out.additional = list,
        }
    }
    Some(out)
}

pub fn records_text(msg: &[u8]) -> Vec<String> {
    use domain::base::Message;
    use domain::base::name::ParsedName;
    use domain::rdata::AllRecordData;
    let Ok(m) = Message::from_octets(msg) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(sections) = m.sections() {
        let (q, a, ns, ar) = sections;
        for qq in q.flatten().take(4) {
            out.push(format!(";{} {} {}", qq.qname(), qq.qclass(), qq.qtype()));
        }
        for sec in [a, ns, ar] {
            for rec in sec.flatten().take(256) {
                match rec.to_record::<AllRecordData<&[u8], ParsedName<&[u8]>>>() {
                    Ok(Some(r)) => out.push(format!(
                        "{} {} {} {} {}",
                        r.owner(),
                        r.ttl().as_secs(),
                        r.class(),
                        r.rtype(),
                        r.data()
                    )),
                    _ => out.push(format!(
                        "{} {} {} {} \\# {}",
                        rec.owner(),
                        rec.ttl().as_secs(),
                        rec.class(),
                        rec.rtype(),
                        rec.rdlen()
                    )),
                }
                if out.len() >= 512 {
                    return out;
                }
            }
        }
    }
    out.into_iter()
        .map(|s| crate::util::sanitize_for_message(&s, 1024))
        .collect()
}

fn rcode_of(msg: &[u8]) -> Option<String> {
    domain::base::Message::from_octets(msg)
        .ok()
        .map(|m| m.header().rcode().to_string())
}

/// A TC reply: ID 0 (the log has none), QR, TC, RD and RA, the answer's CD and rcode, the
/// question, and an OPT (the edge's UDP payload, the client's DO) when the client sent one.
fn tc_form(question: &[u8], cd: bool, rcode: u16, opt: Option<bool>) -> Vec<u8> {
    let mut m = Vec::with_capacity(12 + question.len() + 11);
    m.extend_from_slice(&[
        0,
        0,
        0x80 | 0x02 | 0x01,
        0x80 | if cd { 0x10 } else { 0 } | (rcode & 0x0F) as u8,
    ]);
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(opt.is_some())]);
    m.extend_from_slice(question);
    if let Some(do_bit) = opt {
        m.push(0);
        m.extend_from_slice(&41u16.to_be_bytes());
        m.extend_from_slice(&picket_wire::EDGE_UDP_PAYLOAD.to_be_bytes());
        m.extend_from_slice(&[
            ((rcode >> 4) & 0xFF) as u8,
            0,
            if do_bit { 0x80 } else { 0 },
            0,
            0,
            0,
        ]);
    }
    m
}

/// The question section of a record's query, in wire form: its `qname` (api.md §5 escapes
/// decoded), `qtype` and class IN; `None` when the name doesn't decode.
fn logged_question(r: &Rec) -> Option<Vec<u8>> {
    let labels = picket_api::names::decode_labels(&r.qname)?;
    let mut q = Vec::with_capacity(r.qname.len().saturating_add(6));
    for l in &labels {
        let len = u8::try_from(l.len()).ok().filter(|n| (1..=63).contains(n))?;
        q.push(len);
        q.extend_from_slice(l);
    }
    q.push(0);
    if q.len() > 255 {
        return None;
    }
    q.extend_from_slice(&r.qtype_num().to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

/// Rebuilds the reply a client got from the record (core.md §6).
pub fn reply_of(r: &Rec, cfg: Option<&super::replay::PublishedConfig>) -> Reply {
    if let Some(resp) = &r.response {
        return Reply {
            source: "response".into(),
            incomplete: false,
            wire: Some(b64(resp)),
            records: records_text(resp),
            decoded: decode_message(resp),
            rcode: rcode_of(resp),
            tc: r.tc,
            approximate: false,
        };
    }
    let preview = |incomplete: bool| Reply {
        source: "preview".into(),
        incomplete,
        wire: None,
        records: r
            .cname
            .iter()
            .map(|c| format!("CNAME {c}"))
            .chain(r.answers.iter().map(|a| format!("ADDRESS {a}")))
            .chain(r.targets.iter().map(|t| format!("TARGET {t}")))
            .collect(),
        decoded: None,
        rcode: Some(r.rcode.clone()),
        tc: r.tc,
        approximate: false,
    };
    // A TC reply is the header, the question and any OPT, with TC set (core.md §6; api.md §5;
    // edge.md §8): of a reply the edge made, or one whose answer core lacks, the client got
    // none of the records, so the preview isn't shown as the reply.
    if r.tc
        && (r.edge_made() || r.answer_wire.is_none())
        && let Some(question) = logged_question(r)
    {
        let edns: Option<picket_api::logs::EdnsInfo> =
            r.edns_json.as_deref().and_then(|s| serde_json::from_str(s).ok());
        let rcode = picket_wire::types::rcode_from_text(&r.rcode).unwrap_or(0);
        let w = tc_form(&question, false, rcode, edns.as_ref().map(|_| r.client_do));
        return Reply {
            source: "tc".into(),
            incomplete: false,
            records: records_text(&w),
            decoded: decode_message(&w),
            rcode: rcode_of(&w),
            wire: Some(b64(&w)),
            tc: true,
            approximate: false,
        };
    }
    // A reply the edge made whose `response` was left out for size: preview only.
    if r.edge_made() {
        return preview(true);
    }
    let Some(wire) = &r.answer_wire else {
        return preview(r.incomplete() || r.answer_id.is_some());
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "CacheValue::from_logged_wire requires a SystemTime wall-clock parameter"
    )]
    let Ok(value) = picket_wire::cache::CacheValue::from_logged_wire(wire, SystemTime::now(), Instant::now())
    else {
        return preview(true);
    };
    let profile = cfg.and_then(|c| r.profile.as_ref().and_then(|p| c.profiles.get(p)));
    let clamp = profile.map(|p| p.ttl).unwrap_or_default();
    let upstream: Option<picket_api::logs::UpstreamInfo> = r
        .upstream_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let stale_ttl = cfg
        .and_then(|c| c.cache.as_ref())
        .map(|c| c.stale_ttl_s)
        .unwrap_or(30);
    let cause = upstream
        .as_ref()
        .and_then(|u| u.cause.clone())
        .unwrap_or_else(|| "optimistic".into());
    let stale = upstream
        .as_ref()
        .is_some_and(|u| u.stale)
        .then_some(picket_wire::cache::StaleServe {
            ttl: stale_ttl,
            cause: cause.as_str(),
        });
    let proto: picket_api::logs::Proto =
        serde_json::from_value(Json::String(r.proto.clone())).unwrap_or(picket_api::logs::Proto::Udp);
    let edns: Option<picket_api::logs::EdnsInfo> =
        r.edns_json.as_deref().and_then(|s| serde_json::from_str(s).ok());
    let to = picket_wire::reply::ReplyTo::logged(
        value.question(),
        value.cd(),
        proto,
        r.client_do,
        edns.as_ref(),
        picket_wire::EDGE_UDP_PAYLOAD,
    );
    let p = picket_wire::cache::ServeParams {
        age_s: u32::try_from(r.age_s.unwrap_or(0).max(0)).unwrap_or(u32::MAX),
        clamp,
        stale,
    };
    if r.tc {
        // The TC form: the header, the question and any OPT, with TC set (edge.md §8).
        let w = tc_form(
            value.question(),
            value.cd(),
            value.rcode(),
            edns.as_ref().map(|_| r.client_do),
        );
        return Reply {
            source: "tc".into(),
            incomplete: false,
            records: records_text(&w),
            decoded: decode_message(&w),
            rcode: rcode_of(&w),
            wire: Some(b64(&w)),
            tc: true,
            approximate: false,
        };
    }
    let mut out = vec![0u8; 65_535];
    match picket_wire::cache::rebuild_reply(&mut out, &to, &value, &p, false) {
        Ok(rep) => {
            let w = &out[..rep.len];
            Reply {
                source: if r.tc { "tc" } else { "answer" }.into(),
                incomplete: r.incomplete(),
                wire: Some(b64(w)),
                records: records_text(w),
                decoded: decode_message(w),
                rcode: rcode_of(w),
                tc: rep.tc,
                approximate: false,
            }
        }
        Err(_) => preview(true),
    }
}

/// `GET logs/{id}`.
pub fn detail(store: &LogStore, core: &Connection, id: &str) -> Result<Option<LogDetail>> {
    let Some((hour, edge, boot, seq)) = record::parse_record_id(id) else {
        return Err(bad("id: a record id from the log search"));
    };
    let Some((p, r)) = record::load_in_hour_or_legacy(store, &hour, &edge, &boot, seq)? else {
        return Ok(None);
    };
    let attribution: Option<AttributionView> = if p.has_table("attribution") {
        p.conn
            .query_row(
                "SELECT matches_json, status FROM attribution WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
                params![edge, boot, seq],
                |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?)),
            )
            .ok()
            .map(|(j, status)| {
                let a: Attribution = j.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
                AttributionView {
                    state: status,
                    matches: a.matches,
                    decisive: a.decisive,
                    self_check: a.self_check,
                    self_check_reason: a.self_check_reason,
                    unavailable: a.unavailable,
                }
            })
    } else {
        None
    };
    let would_blocks = if p.has_table("would_blocks") {
        let mut st = p.conn.prepare(
            "SELECT bundle_id, head_id, key, stage, status, matches_json FROM would_blocks
             WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3 ORDER BY bundle_id LIMIT 64",
        )?;
        let rows = st.query_map(params![edge, boot, seq], |row| {
            Ok(WouldBlockView {
                bundle: row.get(0)?,
                head: row.get(1)?,
                key: row.get(2)?,
                stage: row.get(3)?,
                status: row.get(4)?,
                matches: row
                    .get::<_, Option<String>>(5)?
                    .and_then(|j| serde_json::from_str(&j).ok())
                    .unwrap_or_default(),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let lookups = lookups_of(&r);
    let versions: Option<Json> = serde_json::from_str(&r.versions_json).ok();
    let cfg = super::replay::parse_versions(&r.versions_json).and_then(|v| {
        super::replay::load_config(core, &r.edge, &v.config)
            .ok()
            .flatten()
    });
    let answer = match (&r.answer_id, &r.answer_wire) {
        (Some(id), Some(w)) => Some(AnswerView {
            id: id.clone(),
            received_at: r.received_at.clone(),
            age_s: r.age_s,
            wire: b64(w),
            records: records_text(w),
            decoded: decode_message(w),
        }),
        _ => None,
    };
    let mut reply = reply_of(&r, cfg.as_ref());
    // The rebuild is exact only for a record from an edge boot of this release (issues #192,
    // #173: the scrub and the stale EDE changed between releases).
    if reply.source == "answer" {
        let release: Option<String> = core
            .query_row(
                "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = ?2",
                params![r.edge, r.boot],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        reply.approximate = release.as_deref() != Some(picket_api::release_version());
    }
    let mut us = parse_json(&r.timings_json);
    // Accept the inline format from development builds when reading those partitions.
    let inline = us
        .as_mut()
        .and_then(Json::as_object_mut)
        .and_then(|t| t.remove("trace"));
    let value = if p.has_column("events", "trace_json") {
        p.conn.query_row(
            "SELECT trace_json FROM events WHERE rowid = ?1",
            [r.rowid],
            |row| {
                let raw = row.get_ref(0)?.as_str().ok();
                Ok(raw
                    .filter(|s| s.len() <= picket_api::logs::MAX_TRACE_BYTES)
                    .and_then(|s| serde_json::from_str(s).ok()))
            },
        )?
    } else {
        inline
    };
    let trace = value
        .and_then(|v| picket_api::logs::RequestTrace::from_json(v, us.as_ref()?.get("total")?.as_u64()?));
    let record = record_with_timings(&r, us);
    let model = crate::config::store::load_model(core)?;
    let context = context(core, &model, &record, &r.versions_json)?;
    let async_waterfall = if trace.is_some() {
        crate::lookups::waterfall::best_effort(crate::lookups::waterfall::read(core, &edge, &boot, seq))
            .flatten()
    } else {
        None
    };
    Ok(Some(LogDetail {
        async_waterfall,
        record,
        trace,
        attribution,
        lookups,
        versions,
        answer,
        response: reply,
        would_blocks,
        context,
    }))
}

fn lookups_of(r: &Rec) -> Vec<LookupView> {
    let items: Vec<picket_api::logs::LookupItem> = r
        .lookups_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    items
        .into_iter()
        .take(32)
        .map(|l| LookupView {
            provider: l.provider.clone(),
            verdict: serde_json::to_value(l.verdict)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string)),
            score: l.score.and_then(crate::lookups::store::score_f64),
            reason: l.reason.clone(),
            // Ingest admits only an object (`logs::decode`); anything else is never sent.
            detail: l.detail.filter(Json::is_object),
            source: if l.cached { "cache" } else { "provider" }.into(),
            ms: Some(u64::from(l.ms)),
            timed_out: l.timed_out,
            retry: l.retry,
        })
        .collect()
}

// Aggregates ---------------------------------------------------------------------------------

/// A window ending now and the edge it covers (api.md §7 "Dashboard and System charts").
#[derive(Clone, Debug)]
pub struct Scope {
    pub from: Timestamp,
    pub to: Timestamp,
    pub step_s: i64,
    pub edge: Option<String>,
}

impl Scope {
    /// `window` (`1h`, `6h`, `24h`, `72h`; default 24 h) ending now, and `edge` (`all` or an
    /// id). A window longer than the query-log retention is refused (`422`, by the caller).
    pub fn parse(window: Option<&str>, edge: Option<&str>, now: Timestamp) -> Option<Scope> {
        let w = crate::metrics::query::Window::parse(window.unwrap_or("24h"))?;
        Some(Scope {
            from: now - SignedDuration::from_secs(w.secs),
            to: now,
            step_s: w.step_s,
            edge: edge
                .filter(|e| !e.is_empty() && *e != "all" && *e != "each")
                .map(str::to_string),
        })
    }

    pub fn secs(&self) -> i64 {
        (self.to - self.from).as_secs()
    }
}

/// A key and its count.
#[derive(Clone, Debug, Serialize, JsonSchema, PartialEq)]
pub struct TopItem {
    pub key: String,
    pub count: i64,
    /// The bundle that decided most of its blocks (device and profile views).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
}

/// `GET top` (api.md §7).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TopList {
    pub items: Vec<TopItem>,
    /// The range read (A-1). Filled by the API.
    pub range: Option<crate::web::range::RangeUsed>,
}

/// The temporary table [`aggregate_into`] merges counts in.
fn agg_table() -> Result<Connection> {
    let tmp = Connection::open("")?;
    tmp.execute_batch(
        "CREATE TEMP TABLE agg(key TEXT PRIMARY KEY, n INTEGER NOT NULL, bundle TEXT, bn INTEGER NOT NULL DEFAULT 0);",
    )?;
    Ok(tmp)
}

/// Returns SQL comparison operators `(lo_op, hi_op)` for half-open `[from, to)` when stored `ts`
/// strings are microsecond-formatted (`util::ts` truncates sub-microsecond nanoseconds): a non-zero
/// sub-microsecond lower bound requires strict `>` and a non-zero sub-microsecond upper bound
/// requires inclusive `<=`, matching [`Filter::normalize_ts_bounds`].
fn fast_ts_bounds(from: Timestamp, to: Timestamp) -> (&'static str, &'static str) {
    let lo_op = if from.subsec_nanosecond().rem_euclid(1_000) != 0 {
        ">"
    } else {
        ">="
    };
    let hi_op = if to.subsec_nanosecond().rem_euclid(1_000) != 0 {
        "<="
    } else {
        "<"
    };
    (lo_op, hi_op)
}

/// Runs the count (selecting `(key, count, bundle)`) on one partition of the scope and merges it
/// into `tmp`'s `agg`.
fn aggregate_into(
    tmp: &Connection,
    p: &Partition,
    scope: &Scope,
    sql_where: &str,
    key_expr: &str,
    extra: &[&dyn rusqlite::ToSql],
) -> Result<()> {
    let (lo_op, hi_op) = fast_ts_bounds(scope.from, scope.to);
    let mut clause = format!("WHERE ts {lo_op} ?1 AND ts {hi_op} ?2 {sql_where}");
    let mut args: Vec<&dyn rusqlite::ToSql> = Vec::new();
    let from = crate::util::ts(&scope.from);
    let to = crate::util::ts(&scope.to);
    args.push(&from);
    args.push(&to);
    for a in extra {
        args.push(*a);
    }
    if let Some(e) = &scope.edge {
        args.push(e);
        clause.push_str(&format!(" AND edge_id = ?{}", args.len()));
    }
    let bundle_col = if p.has_column("events", "bundle") {
        "bundle"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT {key_expr} AS k, count(*), {bundle_col}, count({bundle_col}) FROM events {clause} GROUP BY k, {bundle_col}"
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    let mut ins = tmp.prepare_cached(
        "INSERT INTO agg(key, n, bundle, bn) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET n = n + excluded.n,
           bundle = CASE WHEN excluded.bn > bn THEN excluded.bundle ELSE bundle END,
           bn = max(bn, excluded.bn)",
    )?;
    while let Some(r) = rows.next()? {
        let k: Option<String> = r.get(0)?;
        let Some(k) = k else { continue };
        let n: i64 = r.get(1)?;
        let b: Option<String> = r.get(2)?;
        let bn: i64 = r.get(3)?;
        ins.execute(params![k, n, b, bn])?;
    }
    Ok(())
}

/// The top `limit` of `tmp`'s `agg`.
fn agg_top(tmp: &Connection, limit: usize) -> Result<Vec<TopItem>> {
    let mut st = tmp.prepare("SELECT key, n, bundle FROM agg ORDER BY n DESC, key LIMIT ?1")?;
    let v = st
        .query_map([limit], |r| {
            Ok(TopItem {
                key: r.get(0)?,
                count: r.get(1)?,
                bundle: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(v)
}

/// Pre-epoch aggregate helper: scans rows in `p`, skipping legacy rows shadowed by `hour - 1h`,
/// and merges deduplicated `(key, bundle)` counts into `tmp`'s `agg`.
#[expect(
    clippy::too_many_arguments,
    reason = "per-partition aggregate scan parameters"
)]
fn aggregate_into_dedup(
    tmp: &Connection,
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    scope: &Scope,
    sql_where: &str,
    key_expr: &str,
    extra: &[&dyn rusqlite::ToSql],
) -> Result<()> {
    let from = crate::util::ts(&scope.from);
    let to = crate::util::ts(&scope.to);
    // Keep `?1` and `?2` bound so caller `sql_where` placeholders (`?3`, ...) match `aggregate_into`.
    let mut clause = format!("WHERE (?1 IS NOT NULL AND ?2 IS NOT NULL) {sql_where}");
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&from, &to];
    for a in extra {
        args.push(*a);
    }
    if let Some(e) = &scope.edge {
        args.push(e);
        clause.push_str(&format!(" AND edge_id = ?{}", args.len()));
    }
    let bundle_col = if p.has_column("events", "bundle") {
        "bundle"
    } else {
        "NULL"
    };
    let sql = format!("SELECT edge_id, boot, seq, ts, {key_expr} AS k, {bundle_col} FROM events {clause}");
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    let mut grouped: HashMap<(String, Option<String>), i64> = HashMap::new();
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if parsed < scope.from || parsed >= scope.to {
            continue;
        }
        if shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        let Some(k) = r.get::<_, Option<String>>(4)? else {
            continue;
        };
        let b: Option<String> = r.get(5)?;
        *grouped.entry((k, b)).or_default() += 1;
    }
    let mut ins = tmp.prepare_cached(
        "INSERT INTO agg(key, n, bundle, bn) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET n = n + excluded.n,
           bundle = CASE WHEN excluded.bn > bn THEN excluded.bundle ELSE bundle END,
           bn = max(bn, excluded.bn)",
    )?;
    for ((k, b), n) in grouped {
        let bn = if b.is_some() { n } else { 0 };
        ins.execute(params![k, n, b, bn])?;
    }
    Ok(())
}

/// Runs `sql` (selecting `(key, count, bundle)`) on every partition of the scope and merges the
/// counts in a temporary table; returns the top `limit`.
fn aggregate(
    store: &LogStore,
    scope: &Scope,
    sql_where: &str,
    key_expr: &str,
    extra: &[&dyn rusqlite::ToSql],
    limit: usize,
) -> Result<Vec<TopItem>> {
    let tmp = agg_table()?;
    let needs_temporal = scope.from < Timestamp::UNIX_EPOCH
        && (crate::blobs::parse_negative_year_ts(&crate::util::ts(&scope.from)).is_some()
            || crate::blobs::parse_negative_year_ts(&crate::util::ts(&scope.to)).is_some());
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        if needs_temporal || super::record::prev_pre_epoch_hour(hour).is_some() {
            aggregate_into_dedup(&tmp, store, hour, &p, scope, sql_where, key_expr, extra)?;
        } else {
            aggregate_into(&tmp, &p, scope, sql_where, key_expr, extra)?;
        }
    }
    agg_top(&tmp, limit)
}

/// `GET top`'s `limit`: default 10, at most 100 (api.md §7).
pub const TOP_DEFAULT: usize = 10;
pub const TOP_MAX: usize = 100;

/// `GET top?kind=blocked|allowed|clients` (core.md §12 dashboard top panels): names in records
/// whose `decision` is `block` or `allow`, and devices over all records (each record's
/// `device`, else its `client`).
pub fn top(store: &LogStore, kind: &str, scope: &Scope, limit: usize) -> Result<TopList> {
    let limit = limit.clamp(1, TOP_MAX);
    let items = match kind {
        "blocked" => aggregate(store, scope, "AND decision = 'block'", "qname", &[], limit)?,
        "allowed" => aggregate(store, scope, "AND decision = 'allow'", "qname", &[], limit)?,
        "clients" => aggregate(store, scope, "", "coalesce(device, client_ip)", &[], limit)?,
        _ => return Err(bad("kind: blocked, allowed or clients")),
    };
    let items = items
        .into_iter()
        .map(|mut i| {
            i.bundle = None;
            i
        })
        .collect();
    Ok(TopList { items, range: None })
}

/// One device the edges have seen (core.md §12 Clients).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Device {
    /// The device's key in logs: its client name, else its MAC, else its address.
    pub key: String,
    /// A MAC core currently knows for it: the key itself when it is a MAC; for a device keyed by a
    /// client name, the first MAC of the client entry that has that name now. Null otherwise: for
    /// a client name no entry has now, or whose entry lists no MACs (a MAC logged at its address
    /// before may belong to another device by now), and for an address-keyed device.
    pub mac: Option<String>,
    /// The MACs core knows for it (lowercase, at most 16): the key when it is a MAC; for a device
    /// keyed by a client name, the `macs` of the client entry that has that name now (none when
    /// no entry has it or the entry lists none); for an address-keyed device, the MAC most
    /// recently logged as the device of the address it was last seen with, by the edge that saw
    /// it (at most one, and only a hint: that address may be shared or reused, so it is never
    /// the device's `mac`).
    pub macs: Vec<String>,
    /// Addresses it was seen with (most recent first, at most 32).
    pub addresses: Vec<String>,
    /// The client entry's name when one names it.
    pub name: Option<String>,
    /// PTR and DHCP host names: core doesn't learn them yet (null).
    pub ptr: Option<String>,
    pub dhcp_name: Option<String>,
    /// The client entry naming the device, if any.
    pub client: Option<String>,
    /// The edge that saw it last.
    pub edge: Option<String>,
    pub last_seen: Option<String>,
    /// Logged queries in the range (else the retention window).
    pub queries: i64,
    /// Of those, the blocked ones.
    pub blocked: i64,
    /// What the configuration gives a plain request from it now (UI need A-4).
    pub configured: super::protection::Configured,
}

/// The filters of `GET devices` (UI need A-28).
#[derive(Clone, Debug, Default)]
pub struct DeviceFilter {
    /// Part of the key, the client name or an address (case-insensitive).
    pub q: Option<String>,
    /// Devices whose records in the range name this profile.
    pub profile: Option<String>,
    /// Devices the client entry with this name names now.
    pub client: Option<String>,
    /// Records of this edge only.
    pub edge: Option<String>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceList {
    pub items: Vec<Device>,
    pub next_cursor: Option<String>,
    /// Devices the filters match in all (before paging).
    pub total: u64,
    /// False when the scan stopped at its bound (5,000 devices): `total` is then at least.
    pub complete: bool,
    /// The range read, when one was asked for.
    pub range: Option<crate::web::range::RangeUsed>,
}

fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// MACs one device lists at most.
const MAX_DEVICE_MACS: usize = 16;

/// `GET devices`: the devices in the logged records of the retention window, with the MACs core
/// currently knows for each (core.md §12 Clients: the private-MAC mark and "addable as a client"
/// need the MAC). **Currently knows** means: what the record's key is (a MAC-keyed device's
/// MAC), or what the configuration says now (a device keyed by its client name, api.md §5
/// `device`, has the `macs` of the client entry that has that name now, which are
/// authoritative). A MAC inferred from older records is never a client-named device's: the
/// name→MAC mapping that put the name in those records (an entry's `macs` or `source_ips`) may be
/// gone, and the address may have gone to another device since, so a name no entry has now, or
/// whose entry lists no MACs, has no MAC. An address-keyed device lists the MAC last logged at
/// its address by its edge (an address on another edge is another network) as a hint, but never
/// takes it as its `mac`: that address may be shared or reused.
pub fn devices(
    store: &LogStore,
    model: &crate::config::Model,
    f: &DeviceFilter,
) -> Result<(Vec<Device>, bool)> {
    let clients = &model.clients;
    struct Acc {
        addrs: Vec<(String, String)>,
        edge: Option<String>,
        last: String,
        /// Its newest sighting's address (on `edge`, at `last`).
        last_addr: Option<String>,
        n: i64,
        blocked: i64,
    }
    let mut complete = true;
    let hours: Vec<Timestamp> = match (f.from, f.to) {
        (Some(a), Some(b)) => partitions_between(store, a, b)?,
        _ => store.list()?.into_iter().map(|(h, _)| h).collect(),
    };
    let mut clause = String::from("WHERE 1");
    let mut args: Vec<String> = Vec::new();
    if let (Some(a), Some(b)) = (f.from, f.to) {
        let (lo_op, hi_op) = fast_ts_bounds(a, b);
        args.push(crate::util::ts(&a));
        args.push(crate::util::ts(&b));
        clause.push_str(&format!(" AND ts {lo_op} ?1 AND ts {hi_op} ?2"));
    }
    if let Some(e) = &f.edge {
        args.push(e.clone());
        clause.push_str(&format!(" AND edge_id = ?{}", args.len()));
    }
    let needs_temporal = f
        .from
        .is_some_and(|a| crate::blobs::parse_negative_year_ts(&crate::util::ts(&a)).is_some())
        || f.to
            .is_some_and(|b| crate::blobs::parse_negative_year_ts(&crate::util::ts(&b)).is_some());
    // A profile filter keeps the devices with a visible record naming it (any visible record of
    // theirs counts), applying canonical-wins shadow checks and temporal bounds on pre-epoch/signed
    // partitions so a shadowed legacy copy cannot qualify a device for the wrong profile.
    let profile_keys = match &f.profile {
        None => None,
        Some(p) => Some(devices_profile_keys(
            store,
            &hours,
            f,
            &clause,
            &args,
            p,
            needs_temporal,
        )?),
    };
    let mut acc: HashMap<String, Acc> = HashMap::new();
    // (edge, address) → (MAC, newest time) from MAC-keyed records (bounded like the devices).
    let mut addr_mac: HashMap<(String, String), (String, String)> = HashMap::new();
    for hour in hours.into_iter().rev() {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let grouped_rows: Vec<DeviceGroupRow> = if needs_temporal
            || super::record::prev_pre_epoch_hour(hour).is_some()
        {
            devices_dedup_rows(store, hour, &p, &clause, &args, f.from, f.to)?
        } else {
            let mut st = p.conn.prepare(&format!(
                "SELECT coalesce(device, client_ip), client_ip, edge_id, max(ts), count(*),
                            sum(decision = 'block') FROM events {clause}
                     GROUP BY coalesce(device, client_ip), client_ip, edge_id"
            ))?;
            let params: Vec<&dyn rusqlite::ToSql> = args.iter().map(|x| x as &dyn rusqlite::ToSql).collect();
            let mut rows = st.query(params.as_slice())?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                ));
            }
            out
        };
        for (key, addr, edge, last, n, blocked) in grouped_rows {
            let Some(key) = key else { continue };
            if profile_keys.as_ref().is_some_and(|k| !k.contains(&key)) {
                continue;
            }
            if is_mac(&key)
                && let Some(addr) = &addr
            {
                let at = (edge.clone(), addr.clone());
                if addr_mac.contains_key(&at) || addr_mac.len() < MAX_DEVICES * MAX_ADDRESSES {
                    let e = addr_mac
                        .entry(at)
                        .or_insert_with(|| (key.to_ascii_lowercase(), String::new()));
                    if crate::blobs::cmp_ts(&last, &e.1).is_gt() {
                        *e = (key.to_ascii_lowercase(), last.clone());
                    }
                }
            }
            if !acc.contains_key(&key) && acc.len() >= MAX_DEVICES {
                complete = false;
                continue;
            }
            let a = acc.entry(key).or_insert(Acc {
                addrs: Vec::new(),
                edge: None,
                last: String::new(),
                last_addr: None,
                n: 0,
                blocked: 0,
            });
            a.n += n;
            a.blocked += blocked;
            if crate::blobs::cmp_ts(&last, &a.last).is_gt() {
                a.last = last.clone();
                a.edge = Some(edge);
                a.last_addr = addr.clone();
            }
            if let Some(addr) = addr {
                if let Some(e) = a.addrs.iter_mut().find(|(x, _)| *x == addr) {
                    if crate::blobs::cmp_ts(&last, &e.1).is_gt() {
                        e.1 = last;
                    }
                } else if a.addrs.len() < MAX_ADDRESSES {
                    a.addrs.push((addr, last));
                }
            }
        }
    }
    let mut items: Vec<Device> = acc
        .into_iter()
        .map(|(key, mut a)| {
            a.addrs.sort_by(|x, y| y.1.cmp(&x.1));
            // The entry that has the key as its name now, else the first that covers the device.
            let named = clients.iter().find(|c| c.name == key);
            let entry = named.or_else(|| {
                clients.iter().find(|c| {
                    c.macs.iter().any(|m| m.eq_ignore_ascii_case(&key))
                        || a.addrs.iter().any(|(ip, _)| {
                            c.source_ips.iter().any(|r| {
                                ip.parse::<IpAddr>().is_ok_and(|ip| {
                                    r.parse::<ipnet::IpNet>().is_ok_and(|n| n.contains(&ip))
                                        || r.parse::<IpAddr>().is_ok_and(|x| x == ip)
                                })
                            })
                        })
                })
            });
            let by_address = key.parse::<IpAddr>().is_ok();
            let macs: Vec<String> = if is_mac(&key) {
                vec![key.to_ascii_lowercase()]
            } else if by_address {
                // A hint only: the MAC last logged at its address by its edge (the doc above).
                a.edge
                    .as_ref()
                    .zip(a.last_addr.as_ref())
                    .and_then(|(edge, addr)| addr_mac.get(&(edge.clone(), addr.clone())))
                    .map(|(m, _)| vec![m.clone()])
                    .unwrap_or_default()
            } else {
                // A client name: the MACs of the entry that has it now, which are authoritative.
                let mut v: Vec<String> = Vec::new();
                for m in named
                    .into_iter()
                    .flat_map(|c| c.macs.iter().map(|m| m.to_ascii_lowercase()))
                {
                    if is_mac(&m) && !v.contains(&m) && v.len() < MAX_DEVICE_MACS {
                        v.push(m);
                    }
                }
                v
            };
            let (cmac, cip, _) = super::protection::identity(model, &key, a.last_addr.as_deref());
            let configured = super::protection::configured(model, cmac.as_deref(), cip);
            Device {
                configured,
                blocked: a.blocked,
                mac: if by_address { None } else { macs.first().cloned() },
                macs,
                name: entry.map(|c| c.name.clone()),
                client: entry.map(|c| c.name.clone()),
                addresses: a.addrs.into_iter().map(|(x, _)| x).collect(),
                ptr: None,
                dhcp_name: None,
                edge: a.edge,
                last_seen: (!a.last.is_empty()).then_some(a.last),
                queries: a.n,
                key,
            }
        })
        .collect();
    if let Some(c) = &f.client {
        items.retain(|d| d.client.as_deref() == Some(c.as_str()));
    }
    if let Some(q) = f.q.as_deref().map(str::to_lowercase).filter(|q| !q.is_empty()) {
        items.retain(|d| {
            d.key.to_lowercase().contains(&q)
                || d.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&q))
                || d.addresses.iter().any(|a| a.contains(&q))
                || d.macs.iter().any(|m| m.contains(&q))
        });
    }
    items.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.key.cmp(&b.key)));
    Ok((items, complete))
}

/// One temporary allow on a device (core.md §12 device and profile views): those in force at
/// some time in the window, newest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AllowView {
    pub allow_id: String,
    pub target: String,
    pub kind: String,
    pub expires_at: Option<String>,
    pub ended_at: Option<String>,
    pub edge: String,
    /// The device it is for (its client name or MAC, else null: then `source_addr` names it).
    pub device: Option<String>,
    /// The address it was created from.
    pub source_addr: Option<String>,
    /// As `GET temp-allows` gives it: `active`, `revoked`, `ended` or `expired`.
    pub state: crate::lookups::api::AllowState,
    pub revoke_acked_at: Option<String>,
}

/// Allows one summary lists at most.
const SUMMARY_MAX_ALLOWS: i64 = 50;

/// A device as a summary's allows match it: on the edge it was seen on (temporary allows are per
/// edge, api.md §5 `allow`, and the same address on another edge is another network's device),
/// or on any edge.
pub type EdgeDevice = (Option<String>, String);

/// The separator of an (edge, device key) pair in [`allows_of`]'s list (neither holds it: edge
/// ids are ids, keys are client names, MACs or addresses from decoded records).
const PAIR_SEP: char = '\u{1f}';

/// Reads the allows of `devices` (each matched against an allow's `device` and `client`, on its
/// edge or on any edge) in force since `from`.
fn allows_of(core: &Connection, devices: &[EdgeDevice], from: &str) -> Result<Vec<AllowView>> {
    let now = crate::util::now_ts();
    let mut on_edge: Vec<String> = Vec::new();
    let mut anywhere: Vec<&str> = Vec::new();
    for (edge, key) in devices {
        match edge {
            Some(e) => on_edge.push(format!("{e}{PAIR_SEP}{key}")),
            None => anywhere.push(key),
        }
    }
    // Each `IN (json_each)` list is built once into a temporary index (no scan per allow).
    let sql = format!(
        "SELECT allow_id, target, kind, expires_at, ended_at, edge_id, device, client,
                revoke_requested_at, revoke_acked_at
         FROM temp_allows
         WHERE target IS NOT NULL AND kind IS NOT NULL
           AND (device IN (SELECT value FROM json_each(?1)) OR client IN (SELECT value FROM json_each(?1))
             OR edge_id || char(31) || device IN (SELECT value FROM json_each(?4))
             OR edge_id || char(31) || client IN (SELECT value FROM json_each(?4)))
           AND {}
         ORDER BY created_at DESC LIMIT ?3",
        crate::lookups::api::ALLOW_SINCE_SQL.replace("?from", "?2")
    );
    let mut st = core.prepare(&sql)?;
    let v = st
        .query_map(
            params![
                serde_json::to_string(&anywhere)?,
                from,
                SUMMARY_MAX_ALLOWS,
                serde_json::to_string(&on_edge)?
            ],
            |r| {
                let ended: Option<String> = r.get(4)?;
                let expires: Option<String> = r.get(3)?;
                let requested: Option<String> = r.get(8)?;
                let acked: Option<String> = r.get(9)?;
                let (state, ended_at) = crate::lookups::api::allow_state(
                    ended.as_deref(),
                    expires.as_deref(),
                    requested.as_deref(),
                    acked.as_deref(),
                    &now,
                );
                Ok(AllowView {
                    allow_id: r.get(0)?,
                    target: r.get(1)?,
                    kind: r.get(2)?,
                    expires_at: expires,
                    ended_at,
                    edge: r.get(5)?,
                    device: r.get(6)?,
                    source_addr: r.get(7)?,
                    state,
                    revoke_acked_at: acked,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(v)
}

/// One device in a profile's view.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceCount {
    pub key: String,
    pub queries: i64,
    pub blocked: i64,
}

/// `GET query-summary` (core.md §12 Clients: a view per device, and per profile for its devices).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Summary {
    pub queries: i64,
    pub blocked: i64,
    /// Decisions over time, one line per decision, stepped as the dashboard charts are.
    pub decisions: Vec<crate::metrics::query::Line>,
    pub step_s: i64,
    pub top: Vec<TopItem>,
    pub top_blocked: Vec<TopItem>,
    pub temporary_allows: Vec<AllowView>,
    /// The profile's devices (profile view).
    pub devices: Vec<DeviceCount>,
    /// The range read (A-1); `complete` is false when it spans more hourly partitions than a
    /// summary reads (74: the oldest are left out). Filled by the API.
    pub range: Option<crate::web::range::RangeUsed>,
}

/// The device or profile condition of a summary.
#[derive(Clone, Debug)]
pub enum Subject {
    Device(String),
    Profile(String),
}

/// `GET query-summary`.
/// Partitions one summary reads at most: its window (at most 72 h, `422` past the query-log
/// retention) holds at most 73 hourly partitions, plus one for an hour boundary (README §2
/// Bounded).
pub const SUMMARY_MAX_PARTITIONS: usize = 74;
// The descriptions that state it say 74.
const _: () = assert!(SUMMARY_MAX_PARTITIONS == 74);

/// The temporary allows of a device, from core.db: for a device view, read before and apart
/// from the partition scan (so no core.db reader waits on log files); a profile's come after the
/// scan from [`profile_allows`], once its devices are known. A device view counts the device's
/// records on every edge, or on the scope's edge: its allows are those of the same edges.
pub fn summary_allows(core: &Connection, subject: &Subject, scope: &Scope) -> Result<Vec<AllowView>> {
    match subject {
        Subject::Device(d) => allows_of(
            core,
            &[(scope.edge.clone(), d.clone())],
            &crate::util::ts(&scope.from),
        ),
        Subject::Profile(_) => Ok(Vec::new()),
    }
}

/// A profile's view's temporary allows (core.md §12: "per profile for its devices ... and
/// temporary allows"): those of the devices its records in the window name (by their device
/// key, `device` else `client`, as the summary counts them), each on the edge whose records name
/// it, from core.db after the partition scan ([`summary`] returns the devices).
pub fn profile_allows(core: &Connection, devices: &[EdgeDevice], scope: &Scope) -> Result<Vec<AllowView>> {
    if devices.is_empty() {
        return Ok(Vec::new());
    }
    allows_of(core, devices, &crate::util::ts(&scope.from))
}

fn is_pre_epoch_or_signed(hour: Timestamp, scope: &Scope) -> bool {
    super::record::prev_pre_epoch_hour(hour).is_some()
        || crate::blobs::parse_negative_year_ts(&crate::util::ts(&scope.from)).is_some()
        || crate::blobs::parse_negative_year_ts(&crate::util::ts(&scope.to)).is_some()
}

struct SummaryAcc {
    slots: usize,
    start_bucket: i64,
    track_seen_on: bool,
    per: BTreeMap<String, Vec<f64>>,
    queries: i64,
    blocked: i64,
    devices: HashMap<String, (i64, i64)>,
    seen_on: HashSet<(String, String)>,
}

impl SummaryAcc {
    fn add_bucket(
        &mut self,
        bucket: i64,
        decision: String,
        n: i64,
        nb: i64,
        dev: Option<String>,
        edge: Option<String>,
    ) {
        self.queries += n;
        self.blocked += nb;
        if let Some(i) = bucket
            .checked_sub(self.start_bucket)
            .and_then(|d| usize::try_from(d).ok())
        {
            let line = self.per.entry(decision).or_insert_with(|| vec![0.0; self.slots]);
            if let Some(slot) = line.get_mut(i) {
                *slot += n as f64;
            }
        }
        if let Some(dev) = dev
            && (self.devices.contains_key(&dev) || self.devices.len() < MAX_DEVICES)
        {
            if self.track_seen_on
                && let Some(edge) = edge
                && self.seen_on.len() < MAX_DEVICES
            {
                self.seen_on.insert((edge, dev.clone()));
            }
            let e = self.devices.entry(dev).or_insert((0, 0));
            e.0 += n;
            e.1 += nb;
        }
    }
}

fn floor_epoch_secs(t: Timestamp) -> i64 {
    t.as_second() - i64::from(t.subsec_nanosecond() < 0)
}

type DeviceGroupKey = (Option<String>, Option<String>, String);
fn devices_profile_keys_dedup(
    store: &LogStore,
    hour: Timestamp,
    part: &Partition,
    f: &DeviceFilter,
    profile: &str,
    keys: &mut std::collections::HashSet<String>,
) -> Result<()> {
    let mut dedup_clause = String::from("WHERE profile = ?1");
    let mut dedup_args: Vec<&dyn rusqlite::ToSql> = vec![&profile];
    if let Some(e) = &f.edge {
        dedup_args.push(e);
        dedup_clause.push_str(" AND edge_id = ?2");
    }
    let mut st = part.conn.prepare(&format!(
        "SELECT edge_id, boot, seq, ts, coalesce(device, client_ip) FROM events {dedup_clause}"
    ))?;
    let mut rows = st.query(dedup_args.as_slice())?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if f.from.is_some_and(|a| parsed < a) || f.to.is_some_and(|b| parsed >= b) {
            continue;
        }
        if shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        if let Some(k) = r.get::<_, Option<String>>(4)? {
            keys.insert(k);
        }
    }
    Ok(())
}

fn devices_profile_keys(
    store: &LogStore,
    hours: &[Timestamp],
    f: &DeviceFilter,
    clause: &str,
    args: &[String],
    profile: &str,
    needs_temporal: bool,
) -> Result<std::collections::HashSet<String>> {
    let mut keys = std::collections::HashSet::new();
    for &hour in hours {
        let Some(part) = store.open(&hour, false)? else {
            continue;
        };
        if needs_temporal || super::record::prev_pre_epoch_hour(hour).is_some() {
            devices_profile_keys_dedup(store, hour, &part, f, profile, &mut keys)?;
            continue;
        }
        let mut a = args.to_vec();
        a.push(profile.to_string());
        let sql = format!(
            "SELECT DISTINCT coalesce(device, client_ip) FROM events {clause} AND profile = ?{}",
            a.len()
        );
        let mut st = part.conn.prepare(&sql)?;
        let params: Vec<&dyn rusqlite::ToSql> = a.iter().map(|x| x as &dyn rusqlite::ToSql).collect();
        let mut rows = st.query(params.as_slice())?;
        while let Some(r) = rows.next()? {
            if let Some(k) = r.get::<_, Option<String>>(0)? {
                keys.insert(k);
            }
        }
    }
    Ok(keys)
}

type DeviceGroupAcc = (String, i64, i64);
type DeviceGroupRow = (Option<String>, Option<String>, String, String, i64, i64);

fn devices_dedup_rows(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    clause: &str,
    args: &[String],
    from: Option<Timestamp>,
    to: Option<Timestamp>,
) -> Result<Vec<DeviceGroupRow>> {
    // Drop lexical ts filters from `clause` so pre-epoch/negative-year timestamps filter temporally.
    let mut dedup_clause = String::from("WHERE 1");
    let mut dedup_args: Vec<&dyn rusqlite::ToSql> = Vec::new();
    let edge_idx = usize::from(from.is_some() && to.is_some()) * 2;
    if clause.contains("AND edge_id =")
        && let Some(e) = args.get(edge_idx)
    {
        dedup_args.push(e);
        dedup_clause.push_str(" AND edge_id = ?1");
    }
    let mut st = p.conn.prepare(&format!(
        "SELECT edge_id, boot, seq, ts, coalesce(device, client_ip), client_ip, decision
         FROM events {dedup_clause}"
    ))?;
    let mut rows = st.query(dedup_args.as_slice())?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    let mut grouped: HashMap<DeviceGroupKey, DeviceGroupAcc> = HashMap::new();
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if from.is_some_and(|a| parsed < a) || to.is_some_and(|b| parsed >= b) {
            continue;
        }
        if shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        let key: Option<String> = r.get(4)?;
        let addr: Option<String> = r.get(5)?;
        let dec: Option<String> = r.get(6)?;
        let entry = grouped
            .entry((key, addr, edge))
            .or_insert_with(|| (String::new(), 0, 0));
        if entry.0.is_empty() || crate::blobs::cmp_ts(&ts, &entry.0).is_gt() {
            entry.0 = ts;
        }
        entry.1 += 1;
        entry.2 += i64::from(dec.as_deref() == Some("block"));
    }
    Ok(grouped
        .into_iter()
        .map(|((k, a, e), (last, n, b))| (k, a, e, last, n, b))
        .collect())
}

fn summary_scan_partition_dedup(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    scope: &Scope,
    cond: &str,
    val: &str,
    acc: &mut SummaryAcc,
) -> Result<()> {
    let from = crate::util::ts(&scope.from);
    let to = crate::util::ts(&scope.to);
    let mut clause = format!("WHERE (?1 IS NOT NULL AND ?2 IS NOT NULL) {cond}");
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&from, &to, &val];
    if let Some(e) = &scope.edge {
        args.push(e);
        clause.push_str(" AND edge_id = ?4");
    }
    let sql = format!(
        "SELECT edge_id, boot, seq, ts, decision, coalesce(device, client_ip)
         FROM events {clause}"
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if parsed < scope.from || parsed >= scope.to || shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        let d: String = r.get::<_, Option<String>>(4)?.unwrap_or_default();
        let dev: Option<String> = r.get(5)?;
        let nb = i64::from(d == "block");
        let b = floor_epoch_secs(parsed).div_euclid(scope.step_s);
        acc.add_bucket(b, d, 1, nb, dev, Some(edge));
    }
    Ok(())
}

fn summary_scan_partition_fast(
    p: &Partition,
    scope: &Scope,
    cond: &str,
    val: &str,
    acc: &mut SummaryAcc,
) -> Result<()> {
    let (lo_op, hi_op) = fast_ts_bounds(scope.from, scope.to);
    let mut clause = format!("WHERE ts {lo_op} ?1 AND ts {hi_op} ?2 {cond}");
    let from = crate::util::ts(&scope.from);
    let to = crate::util::ts(&scope.to);
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&from, &to, &val];
    if let Some(e) = &scope.edge {
        args.push(e);
        clause.push_str(" AND edge_id = ?4");
    }
    let sql = format!(
        "SELECT CAST(strftime('%s', substr(ts, 1, 19)) AS INTEGER) / ?{n} AS b, decision, count(*),
                coalesce(device, client_ip), sum(decision = 'block'), edge_id
         FROM events {clause} GROUP BY b, decision, coalesce(device, client_ip), edge_id",
        n = args.len() + 1
    );
    let step = scope.step_s;
    args.push(&step);
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    while let Some(r) = rows.next()? {
        let b: i64 = r.get(0)?;
        let d: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
        let n: i64 = r.get(2)?;
        let dev: Option<String> = r.get(3)?;
        let nb: i64 = r.get::<_, Option<i64>>(4)?.unwrap_or(0);
        let edge: Option<String> = r.get(5)?;
        acc.add_bucket(b, d, n, nb, dev, edge);
    }
    Ok(())
}

/// `GET query-summary` over the log partitions (no core.db connection: the temporary allows come
/// from [`summary_allows`], or for a profile from [`profile_allows`] with the devices this
/// returns beside the summary: every (edge, device key) its records in the window name, at most
/// [`MAX_DEVICES`]). Each partition of the window is opened once, at most
/// [`SUMMARY_MAX_PARTITIONS`], newest first.
pub fn summary(
    store: &LogStore,
    subject: &Subject,
    scope: &Scope,
    temporary_allows: Vec<AllowView>,
) -> Result<(Summary, Vec<EdgeDevice>)> {
    let (sum, keys, _) = summary_with_truncation(store, subject, scope, temporary_allows)?;
    Ok((sum, keys))
}

pub(crate) fn summary_with_truncation(
    store: &LogStore,
    subject: &Subject,
    scope: &Scope,
    temporary_allows: Vec<AllowView>,
) -> Result<(Summary, Vec<EdgeDevice>, bool)> {
    let (cond, val) = match subject {
        Subject::Device(d) => ("AND coalesce(device, client_ip) = ?3", d.clone()),
        Subject::Profile(p) => ("AND profile = ?3", p.clone()),
    };
    let step_s = scope.step_s.max(1);
    let start_bucket = floor_epoch_secs(scope.from).div_euclid(step_s);
    let last_sec = if scope.to.subsec_nanosecond() == 0 {
        scope.to.as_second().saturating_sub(1)
    } else {
        floor_epoch_secs(scope.to)
    };
    let end_bucket = last_sec.div_euclid(step_s);
    let slots =
        usize::try_from(end_bucket.saturating_sub(start_bucket).saturating_add(1).max(1)).unwrap_or(1);
    let start = start_bucket.saturating_mul(step_s);
    let mut acc = SummaryAcc {
        slots,
        start_bucket,
        track_seen_on: matches!(subject, Subject::Profile(_)),
        per: BTreeMap::new(),
        queries: 0,
        blocked: 0,
        devices: HashMap::new(),
        seen_on: HashSet::new(),
    };
    let top_tmp = agg_table()?;
    let blocked_tmp = agg_table()?;
    let blocked_cond = format!("{cond} AND decision = 'block'");
    let all_hours = partitions_between(store, scope.from, scope.to)?;
    let truncated = all_hours.len() > SUMMARY_MAX_PARTITIONS;
    for hour in all_hours.into_iter().take(SUMMARY_MAX_PARTITIONS) {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        if is_pre_epoch_or_signed(hour, scope) {
            aggregate_into_dedup(&top_tmp, store, hour, &p, scope, cond, "qname", &[&val])?;
            aggregate_into_dedup(
                &blocked_tmp,
                store,
                hour,
                &p,
                scope,
                &blocked_cond,
                "qname",
                &[&val],
            )?;
            summary_scan_partition_dedup(store, hour, &p, scope, cond, &val, &mut acc)?;
        } else {
            aggregate_into(&top_tmp, &p, scope, cond, "qname", &[&val])?;
            aggregate_into(&blocked_tmp, &p, scope, &blocked_cond, "qname", &[&val])?;
            summary_scan_partition_fast(&p, scope, cond, &val, &mut acc)?;
        }
    }
    let SummaryAcc {
        per,
        queries,
        blocked,
        devices,
        seen_on,
        ..
    } = acc;
    let decisions = per
        .into_iter()
        .map(|(d, pts)| crate::metrics::query::Line {
            name: "decisions".into(),
            labels: crate::metrics::labels("", &[("decision", &d)]),
            edge: scope.edge.clone(),
            points: pts
                .into_iter()
                .enumerate()
                .map(|(i, v)| (start + crate::util::sat_i64(i) * scope.step_s, Some(v)))
                .collect(),
        })
        .collect();
    let top = agg_top(&top_tmp, 10)?;
    let top_blocked = agg_top(&blocked_tmp, 10)?;
    let keys: Vec<EdgeDevice> = seen_on.into_iter().map(|(e, d)| (Some(e), d)).collect();
    let mut devs: Vec<DeviceCount> = match subject {
        Subject::Profile(_) => devices
            .into_iter()
            .map(|(key, (queries, blocked))| DeviceCount {
                key,
                queries,
                blocked,
            })
            .collect(),
        Subject::Device(_) => Vec::new(),
    };
    devs.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.key.cmp(&b.key)));
    devs.truncate(100);
    Ok((
        Summary {
            queries,
            blocked,
            decisions,
            step_s: scope.step_s,
            top,
            top_blocked,
            temporary_allows,
            devices: devs,
            range: None,
        },
        keys,
        truncated,
    ))
}

/// One name a trial bundle would have blocked.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TrialName {
    pub name: String,
    pub count: i64,
    /// The stage of its first hit (`query`, `cname`, `answer_ip`, `svcb`).
    pub stage: Option<String>,
    /// The feeds and rules that matched (roles `would_block` or `overridden`), at most 32.
    pub matches: Vec<TrialRule>,
}

#[derive(Clone, Debug, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrialRule {
    pub feed: String,
    pub rule: String,
    pub role: String,
}

/// Would-blocks one hourly partition's pass reads for the names and devices (README §2 Bounded):
/// `total` counts every one (#128).
pub const TRIAL_ROWS_PER_HOUR: i64 = 200_000;
/// Distinct names a trial's results track.
pub const TRIAL_NAMES: usize = 10_000;
/// Rules kept per name.
pub const TRIAL_RULES_PER_NAME: usize = 32;

/// A part of the trial's results that holds only some of the matches, and why (#128).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TrialPartial {
    /// `names` (the names list, its counts and `names_total`) or `devices` (the devices list,
    /// its counts and `devices_total`). `total` is never partial.
    pub what: String,
    /// `row_cap`: an hour held more matches than one pass reads (`limit` per hourly partition);
    /// those past it are in `total` only. `name_cap`: more distinct names than are tracked
    /// (`limit`); the matches of the names past it are in `total` and the devices only.
    /// `device_cap`: more distinct devices than are tracked (`limit`); their matches are in
    /// `total` and the names only.
    pub reason: String,
    pub limit: i64,
}

/// What reaches the trial at all (#128): the profile's query log now. Only logged records are
/// checked, so an empty result under `blocked_and_problems` or `none` doesn't say the
/// bundle would block nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TrialCoverage {
    /// The profile's `query_log` now: `all` (every query is logged), `blocked_and_problems` (blocks, rewrites,
    /// REFUSED, firewall SERVFAILs, and allowed queries only after a lookup failure or an unchecked cold lookup: a
    /// selective subset of allowed traffic), `none` (no new query records). `null`: no such
    /// profile (records already stored are still checked).
    pub query_log: Option<picket_api::edge_config::QueryLog>,
    /// Records of the profile in the range core hasn't checked against the bundle yet (A-19):
    /// not analysed yet, or waiting for the bundle's first build. Filled by the API.
    pub records_pending: i64,
    /// `complete` (every record of the range was checked), `pending` (`records_pending` wait),
    /// or `unavailable` (the bundle has no build to check against). Filled by the API.
    pub state: String,
}

/// `GET trial-results` (core.md §12 Profiles → Trial bundles): would-blocks over the window, in
/// total, by name with the matching feeds and rules, and the devices affected.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TrialResults {
    /// Every would-block core holds for the profile and bundle in the window (never cut short).
    pub total: i64,
    /// The 100 names with the most would-blocks.
    pub names: Vec<TrialName>,
    /// The 100 devices (else client addresses) with the most would-blocks; not a breakdown of
    /// `total` (see `unattributed` and `partial`).
    pub devices: Vec<TopItem>,
    /// True when no count is partial (`partial` is empty).
    pub complete: bool,
    /// The parts that hold only some of the matches; empty when `complete`.
    pub partial: Vec<TrialPartial>,
    /// Distinct names matched, before the 100-row cut; `null` when `names` is partial.
    pub names_total: Option<i64>,
    /// Distinct devices (else client addresses) matched, before the 100-row cut; `null` when
    /// `devices` is partial.
    pub devices_total: Option<i64>,
    /// Would-blocks of records that name neither a device nor a client address: in `total`, under
    /// no device (of the matches read, see `partial`).
    pub unattributed: i64,
    pub coverage: TrialCoverage,
    /// What the check can't see (core.md §6 "Limits"), worded for the profile's query log.
    pub limits: Vec<String>,
    /// When the bundle last joined the profile's trial bundles, from the change journal (A-19):
    /// records from before were checked only if core had not checked them yet. Null when the
    /// journal doesn't say: it keeps `retention.config_changes` (72 h by default), so a trial
    /// that began before that has none.
    pub observing_since: Option<String>,
    /// The range read (A-1). Filled by the API.
    pub range: Option<crate::web::range::RangeUsed>,
}

/// The bounds of one [`trial_results`] pass.
#[derive(Clone, Copy, Debug)]
struct TrialCaps {
    rows: i64,
    names: usize,
    devices: usize,
}

const TRIAL_CAPS: TrialCaps = TrialCaps {
    rows: TRIAL_ROWS_PER_HOUR,
    names: TRIAL_NAMES,
    devices: MAX_DEVICES,
};

type TrialMatchRow = (String, Option<String>, Option<String>, Option<String>);

#[expect(
    clippy::too_many_arguments,
    reason = "per-partition deduplicated trial scan parameters"
)]
fn trial_partition_dedup_rows(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    scope: &Scope,
    profile: &str,
    bundle: &str,
    dev_key: Option<&str>,
    row_limit: i64,
) -> Result<(i64, Vec<TrialMatchRow>)> {
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&profile, &bundle];
    let mut filter = String::from(
        " FROM would_blocks w
          JOIN events e ON e.edge_id = w.edge_id AND e.boot = w.boot AND e.seq = w.seq
          WHERE e.profile = ?1 AND w.bundle_id = ?2",
    );
    if let Some(e) = &scope.edge {
        args.push(e);
        filter.push_str(&format!(" AND e.edge_id = ?{}", args.len()));
    }
    if let Some(d) = &dev_key {
        args.push(d);
        filter.push_str(&format!(" AND coalesce(e.device, e.client_ip) = ?{}", args.len()));
    }
    let sql = format!(
        "SELECT e.edge_id, e.boot, e.seq, e.ts, e.qname, coalesce(e.device, e.client_ip), w.stage, w.matches_json{filter}"
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    let mut shadow = super::record::LegacyShadowCheck::new(store, hour);
    let mut in_hour = 0i64;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let edge: String = r.get(0)?;
        let boot: String = r.get(1)?;
        let seq: i64 = r.get(2)?;
        let ts: String = r.get(3)?;
        let Some(parsed) = crate::util::parse_stored_ts(&ts) else {
            continue;
        };
        if parsed < scope.from || parsed >= scope.to || shadow.is_shadowed_event(&edge, &boot, seq, &ts)? {
            continue;
        }
        in_hour += 1;
        if crate::util::sat_i64(out.len()) < row_limit {
            out.push((r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?));
        }
    }
    Ok((in_hour, out))
}

/// `GET trial-results?profile&bundle&window&edge`; `query_log` is the profile's query log now.
pub fn trial_results(
    store: &LogStore,
    profile: &str,
    bundle: &str,
    scope: &Scope,
    device: Option<&str>,
    log: Option<picket_api::edge_config::QueryLog>,
) -> Result<TrialResults> {
    trial_results_capped(store, profile, bundle, scope, device, log, TRIAL_CAPS)
}

fn trial_partition_rows(
    store: &LogStore,
    hour: Timestamp,
    p: &Partition,
    scope: &Scope,
    target: (&str, &str, Option<&str>),
    row_limit: i64,
) -> Result<(i64, Vec<TrialMatchRow>)> {
    let (profile, bundle, device) = target;
    let dev_key = device.map(str::to_string);
    if is_pre_epoch_or_signed(hour, scope) {
        return trial_partition_dedup_rows(
            store,
            hour,
            p,
            scope,
            profile,
            bundle,
            dev_key.as_deref(),
            row_limit,
        );
    }
    let (lo_op, hi_op) = fast_ts_bounds(scope.from, scope.to);
    let from = crate::util::ts(&scope.from);
    let to = crate::util::ts(&scope.to);
    let mut args: Vec<&dyn rusqlite::ToSql> = vec![&from, &to, &profile, &bundle];
    let mut filter = format!(
        " FROM would_blocks w
         JOIN events e ON e.edge_id = w.edge_id AND e.boot = w.boot AND e.seq = w.seq
         WHERE e.ts {lo_op} ?1 AND e.ts {hi_op} ?2 AND e.profile = ?3 AND w.bundle_id = ?4"
    );
    if let Some(e) = &scope.edge {
        args.push(e);
        filter.push_str(&format!(" AND e.edge_id = ?{}", args.len()));
    }
    // A-19: one device's share, by the key `/devices` lists it under.
    if let Some(d) = &dev_key {
        args.push(d);
        filter.push_str(&format!(" AND coalesce(e.device, e.client_ip) = ?{}", args.len()));
    }
    // The whole hour's count, then a bounded pass for the names and devices.
    let in_hour: i64 = p
        .conn
        .query_row(&format!("SELECT count(*){filter}"), args.as_slice(), |r| r.get(0))?;
    let sql = format!(
        "SELECT e.qname, coalesce(e.device, e.client_ip), w.stage, w.matches_json{filter} LIMIT {row_limit}"
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args.as_slice())?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
    }
    Ok((in_hour, out))
}

fn trial_results_capped(
    store: &LogStore,
    profile: &str,
    bundle: &str,
    scope: &Scope,
    device: Option<&str>,
    log: Option<picket_api::edge_config::QueryLog>,
    caps: TrialCaps,
) -> Result<TrialResults> {
    let mut total = 0i64;
    let mut unattributed = 0i64;
    let (mut row_cap, mut name_cap, mut device_cap) = (false, false, false);
    let mut names: HashMap<String, (i64, Option<String>, std::collections::BTreeSet<TrialRule>)> =
        HashMap::new();
    let mut devices: HashMap<String, i64> = HashMap::new();
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        if !p.has_table("would_blocks") {
            continue;
        }
        let (in_hour, hour_rows) =
            trial_partition_rows(store, hour, &p, scope, (profile, bundle, device), caps.rows)?;
        total += in_hour;
        row_cap |= in_hour > caps.rows;
        for (name, dev, stage, mj) in hour_rows {
            match dev {
                Some(d) if devices.contains_key(&d) || devices.len() < caps.devices => {
                    *devices.entry(d).or_insert(0) += 1;
                }
                Some(_) => device_cap = true,
                None => unattributed += 1,
            }
            if !names.contains_key(&name) && names.len() >= caps.names {
                name_cap = true;
                continue;
            }
            let e = names
                .entry(name)
                .or_insert((0, stage.clone(), Default::default()));
            e.0 += 1;
            if e.2.len() < TRIAL_RULES_PER_NAME {
                let ms: Vec<Match> = mj.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
                for m in ms {
                    e.2.insert(TrialRule {
                        feed: m.feed,
                        rule: m.text,
                        role: m.role,
                    });
                }
            }
        }
    }
    let mut partial = Vec::new();
    let mut part = |what: &str, reason: &str, limit: usize| {
        partial.push(TrialPartial {
            what: what.into(),
            reason: reason.into(),
            limit: crate::util::sat_i64(limit),
        });
    };
    if row_cap {
        let rows = usize::try_from(caps.rows).unwrap_or(usize::MAX);
        part("names", "row_cap", rows);
        part("devices", "row_cap", rows);
    }
    if name_cap {
        part("names", "name_cap", caps.names);
    }
    if device_cap {
        part("devices", "device_cap", caps.devices);
    }
    let names_partial = partial.iter().any(|p| p.what == "names");
    let devices_partial = partial.iter().any(|p| p.what == "devices");
    let names_total = (!names_partial).then(|| crate::util::sat_i64(names.len()));
    let devices_total = (!devices_partial).then(|| crate::util::sat_i64(devices.len()));
    let mut names: Vec<TrialName> = names
        .into_iter()
        .map(|(name, (count, stage, rules))| TrialName {
            name,
            count,
            stage,
            matches: rules.into_iter().collect(),
        })
        .collect();
    names.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    names.truncate(100);
    let mut devs: Vec<TopItem> = devices
        .into_iter()
        .map(|(key, count)| TopItem {
            key,
            count,
            bundle: None,
        })
        .collect();
    devs.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
    devs.truncate(100);
    Ok(TrialResults {
        total,
        names,
        devices: devs,
        complete: partial.is_empty(),
        partial,
        names_total,
        devices_total,
        unattributed,
        coverage: TrialCoverage {
            query_log: log,
            records_pending: 0,
            state: "complete".into(),
        },
        limits: trial_limits(log),
        observing_since: None,
        range: None,
    })
}

/// The trial's limits, worded for the profile's query log (#128: `blocked_and_problems` and `none` give
/// different coverage).
fn trial_limits(log: Option<picket_api::edge_config::QueryLog>) -> Vec<String> {
    use picket_api::edge_config::QueryLog;
    let coverage = match log {
        Some(QueryLog::All) => {
            "Query log is All queries: every query is logged, so every query a trial takes is checked."
        }
        Some(QueryLog::BlockedAndProblems) => {
            "Query log is Blocked and problem queries: core logs blocks, rewrites, REFUSED and firewall SERVFAILs, and allowed queries only after a lookup failure or an unchecked cold lookup, so the trial sees a selective subset of allowed traffic. Few or no matches don't mean the bundle would block little."
        }
        Some(QueryLog::None) => {
            "Query log is No queries: core logs none of the profile's new queries, so the trial observes nothing new. No matches don't mean the bundle would block nothing."
        }
        None => "No such profile: only records already stored are checked.",
    };
    vec![
        coverage.into(),
        "Results arrive after ingest; records core checked before the bundle went on trial aren't checked again, so the results cover the time it has been on trial.".into(),
        "The ladder isn't replayed with the bundle added: a name response checks would still let through counts too, and before-answer lookups are approximated from the logged verdicts.".into(),
    ]
}

/// One sync lookup's result on an evidence copy, as the edge logged it (api.md §5 `lookups[]`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceLookup {
    pub provider: String,
    /// `clean`, `block` or `unknown`.
    pub verdict: String,
    pub score: Option<f64>,
    pub reason: Option<String>,
    /// From the edge's RAM tier or verdict set.
    pub cached: bool,
    /// When the provider answered (a provider's answer only).
    pub obtained_at: Option<String>,
    /// The provider's `cache_generation` it was obtained under.
    #[serde(rename = "gen")]
    pub generation: String,
    pub ms: u64,
    pub timed_out: bool,
    pub rejected: Option<bool>,
    pub retry: bool,
    /// The module's detail: a small JSON object (providers.md §4 "Detail"; ingest refuses
    /// anything else), or null.
    #[schemars(with = "Option<serde_json::Map<String, Json>>")]
    pub detail: Option<Json>,
}

/// One evidence copy (core.md §9 "full copies of its related log records, `response`
/// included"): the record as the log search shows it, plus what the copy keeps beside it. The
/// type of `EvidenceView.items`; copies are served as stored (a copy made by an older release
/// lacks the fields it didn't write).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceRecord {
    #[serde(flatten)]
    pub record: LogRecord,
    /// Each provider's verdict, reason and detail (api.md §5).
    pub lookups: Vec<EvidenceLookup>,
    /// The record's version block (api.md §5 `versions`).
    pub versions: Option<Json>,
    /// The client's OPT, when it sent one (`{udp, pad}`).
    pub edns: Option<Json>,
    /// The reply the edge made (base64), when it logged one: captured as the edge sent it.
    pub response: Option<String>,
    /// `response` decoded (A-30), added when the copy is read.
    pub response_decoded: Option<DecodedMessage>,
}

/// `GET alerts/{id}/evidence?cursor&limit` (core.md §9, §12; api.md §7 cursor pagination).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceView {
    /// One page of the copied records, newest stored first (by the order core stored them, not
    /// their event times: a backfill or an edge's late spool stores older records later, and
    /// they come first here; the next pages hold the copies stored before): each the whole logged
    /// record, as the log search shows it plus `lookups` (each provider's verdict, reason and detail, api.md §5),
    /// `versions` (the record's version block), `edns` (the client's OPT, when it sent one) and
    /// `response` (base64, when the edge made the reply).
    #[schemars(with = "Vec<EvidenceRecord>")]
    pub items: Vec<Json>,
    /// Pass as `cursor` for the next page: the copies stored before this page's. Null on the
    /// last page. Copies stored while paging come on a fresh first page, never behind a cursor.
    pub next_cursor: Option<String>,
    /// Copies the alert keeps in all, as this page was read (the same snapshot as its items).
    pub total: i64,
    /// A `wire_mismatch` alert's examples: each record's logged fields, the kind, the answer's
    /// wire (base64: **Download as fuzz case** saves it) and `domain`'s decode or error. First
    /// page only (empty with a `cursor`).
    pub examples: Vec<WireExample>,
    /// Exact counts per client and per name; `client_other` and `name_other` hold the rest.
    /// First page only (empty with a `cursor`).
    pub counts: BTreeMap<String, BTreeMap<String, i64>>,
    /// More than 1,000 distinct clients or names: the breakdown is incomplete.
    pub incomplete: bool,
    /// The upstream answers this page's copies reference, once each (base64); on the first page
    /// also the answers no copy references (the validator's DNSKEY and DS answers, the
    /// cross-check resolver's).
    pub answers: Vec<EvidenceAnswer>,
    /// What capture copies for this alert, if it keeps evidence.
    pub rule: Option<super::evidence::EvidenceRule>,
}

/// Copies one evidence page holds by default, and at most.
pub const EVIDENCE_PAGE: usize = 100;
pub const EVIDENCE_PAGE_MAX: usize = 500;

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WireExample {
    pub kind: String,
    pub record: Json,
    pub wire: Option<String>,
    pub decoded: Option<Json>,
    pub at: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceAnswer {
    pub answer_id: String,
    /// `log`, `validator` or `crosscheck`: an upstream answer as received (captured, never
    /// rebuilt).
    pub source: String,
    pub wire: String,
    pub records: Vec<String>,
    /// The answer decoded (A-30).
    pub decoded: Option<DecodedMessage>,
}

/// Reads one page of alert `id`'s evidence (newest stored copies first, before `cursor`: the
/// `next_cursor` of the page before; at most `limit` copies); `None` when there is no such alert.
/// The examples, counts, rule and the answers no copy references come with the first page.
///
/// Pages go by the copies' ids, which only grow (core.md §9 Evidence: copies are added "as
/// [records are] ingested", whatever their event times), so a copy stored while the UI pages
/// lands before its first page, never behind its cursor, and refreshing needs only the first
/// page. The page and `total` are read in one snapshot.
pub fn evidence(c: &Connection, id: i64, cursor: Option<&str>, limit: usize) -> Result<Option<EvidenceView>> {
    // One read transaction: every statement below sees the same snapshot (WAL).
    let tx = c.unchecked_transaction()?;
    let c: &Connection = &tx;
    let exists = c.prepare("SELECT 1 FROM alerts WHERE id = ?1")?.exists([id])?;
    if !exists {
        return Ok(None);
    }
    let limit = limit.clamp(1, EVIDENCE_PAGE_MAX);
    let first = cursor.is_none();
    // The cursor: the last copy's id.
    let before: Option<i64> = match cursor {
        None => None,
        Some(c) => Some(
            crate::web::api::decode_cursor(c)
                .and_then(|k| k.parse::<i64>().ok())
                .ok_or_else(|| bad("bad cursor"))?,
        ),
    };
    let total: i64 = c.query_row(
        "SELECT count(*) FROM alert_evidence WHERE alert_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    let mut st = c.prepare(
        "SELECT id, record_json FROM alert_evidence
         WHERE alert_id = ?1 AND (?2 IS NULL OR id < ?2)
         ORDER BY id DESC LIMIT ?3",
    )?;
    let rows: Vec<(i64, String)> = st
        .query_map(params![id, before, limit + 1], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let more = rows.len() > limit;
    let rows = &rows[..rows.len().min(limit)];
    let next_cursor = more
        .then(|| rows.last())
        .flatten()
        .map(|(row, _)| crate::web::api::encode_cursor(&row.to_string()));
    let items: Vec<Json> = rows
        .iter()
        .filter_map(|(_, s)| serde_json::from_str(s).ok())
        .map(with_decoded_response)
        .collect();
    // The answers this page references.
    let referenced: Vec<&str> = items
        .iter()
        .filter_map(|v| v.get("answer_id").and_then(Json::as_str))
        .collect();
    let referenced = serde_json::to_string(&referenced)?;
    if !first {
        let mut st = c.prepare(
            "SELECT answer_id, source, wire FROM alert_evidence_answers
             WHERE alert_id = ?1 AND source = 'log' AND answer_id IN (SELECT value FROM json_each(?2))
             ORDER BY answer_id LIMIT 2000",
        )?;
        let answers = st
            .query_map(params![id, referenced], answer_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(Some(EvidenceView {
            items,
            next_cursor,
            total,
            examples: Vec::new(),
            counts: BTreeMap::new(),
            incomplete: false,
            answers,
            rule: None,
        }));
    }
    let mut st = c.prepare(
        "SELECT kind, record_json, wire, decoded_json, at FROM wire_examples WHERE alert_id = ?1 ORDER BY id LIMIT 100",
    )?;
    let examples = st
        .query_map([id], |r| {
            Ok(WireExample {
                kind: r.get(0)?,
                record: r
                    .get::<_, String>(1)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(Json::Null),
                wire: r.get::<_, Option<Vec<u8>>>(2)?.map(|w| b64(&w)),
                decoded: r
                    .get::<_, Option<String>>(3)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
                at: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut counts: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    let mut st =
        c.prepare("SELECT kind, key, count FROM alert_evidence_counts WHERE alert_id = ?1 LIMIT 5000")?;
    let mut rows = st.query([id])?;
    let mut incomplete = false;
    while let Some(r) = rows.next()? {
        let kind: String = r.get(0)?;
        let key: String = r.get(1)?;
        let n: i64 = r.get(2)?;
        if kind.ends_with("_other") {
            incomplete = true;
        }
        counts.entry(kind).or_default().insert(key, n);
    }
    let mut st = c.prepare(
        "SELECT answer_id, source, wire FROM alert_evidence_answers
         WHERE alert_id = ?1 AND (source <> 'log' OR answer_id IN (SELECT value FROM json_each(?2)))
         ORDER BY answer_id LIMIT 2000",
    )?;
    let answers = st
        .query_map(params![id, referenced], answer_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let rule = c
        .query_row(
            "SELECT rule_json FROM alert_evidence_rules WHERE alert_id = ?1",
            [id],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    Ok(Some(EvidenceView {
        items,
        next_cursor,
        total,
        examples,
        counts,
        incomplete,
        answers,
        rule,
    }))
}

/// One evidence copy of alert `id` (A-61): the copy whose record id is `record` ([`record_id`],
/// as the copy's `id`), with the upstream answers it references. `Ok(None)` when the alert keeps
/// no such copy (or there is no such alert).
///
/// [`record_id`]: super::record::record_id
pub fn evidence_copy(c: &Connection, id: i64, record: &str) -> Result<Option<EvidenceCopy>> {
    let Some((_, edge, boot, seq)) = super::record::parse_record_id(record) else {
        return Ok(None);
    };
    let tx = c.unchecked_transaction()?;
    let c: &Connection = &tx;
    let row: Option<String> = c
        .query_row(
            "SELECT record_json FROM alert_evidence WHERE alert_id = ?1 AND edge_id = ?2 AND boot = ?3 AND seq = ?4",
            params![id, edge, boot, seq],
            |r| r.get(0),
        )
        .optional()?;
    let Some(item) = row
        .and_then(|s| serde_json::from_str::<Json>(&s).ok())
        .map(with_decoded_response)
    else {
        return Ok(None);
    };
    let referenced = serde_json::to_string(
        &item
            .get("answer_id")
            .and_then(Json::as_str)
            .into_iter()
            .collect::<Vec<_>>(),
    )?;
    let mut st = c.prepare(
        "SELECT answer_id, source, wire FROM alert_evidence_answers
         WHERE alert_id = ?1 AND source = 'log' AND answer_id IN (SELECT value FROM json_each(?2))",
    )?;
    let answers = st
        .query_map(params![id, referenced], answer_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(EvidenceCopy { item, answers }))
}

/// `GET alerts/{id}/evidence/{record}`: one copy and the answers it references.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceCopy {
    /// The copy, as an item of `EvidenceView.items`.
    #[schemars(with = "EvidenceRecord")]
    pub item: Json,
    /// The upstream answer the copy references, if core keeps it (base64).
    pub answers: Vec<EvidenceAnswer>,
}

/// An evidence copy with its `response` decoded beside it (`response_decoded`, A-30).
fn with_decoded_response(mut item: Json) -> Json {
    use base64::Engine;
    let decoded = item
        .get("response")
        .and_then(Json::as_str)
        .and_then(|r| base64::engine::general_purpose::STANDARD.decode(r).ok())
        .and_then(|w| decode_message(&w));
    if let Some(o) = item.as_object_mut() {
        o.insert(
            "response_decoded".into(),
            decoded
                .and_then(|d| serde_json::to_value(d).ok())
                .unwrap_or(Json::Null),
        );
    }
    item
}

/// One `alert_evidence_answers` row as the evidence view shows it.
fn answer_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EvidenceAnswer> {
    let w: Vec<u8> = r.get(2)?;
    Ok(EvidenceAnswer {
        answer_id: r.get(0)?,
        source: r.get(1)?,
        records: records_text(&w),
        decoded: decode_message(&w),
        wire: b64(&w),
    })
}

/// The partition holding a record, for callers that only need the store (tests).
pub fn open(store: &LogStore, hour: &Timestamp) -> Result<Option<Partition>> {
    store.open(hour, false)
}

#[cfg(test)]
mod decode_tests {
    /// A-30: a reply decodes into its header, question and records; a cut one says it is
    /// incomplete; bytes that aren't a message decode to nothing.
    #[test]
    fn a_reply_decodes_and_a_cut_one_says_so() {
        let mut w: Vec<u8> = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let name = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];
        w.extend_from_slice(&name);
        w.extend_from_slice(&[0, 1, 0, 1]);
        w.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]);
        let d = super::decode_message(&w).unwrap();
        assert_eq!(d.id, 0x1234);
        assert_eq!(d.rcode, "NOERROR");
        assert_eq!(d.flags, ["qr", "rd", "ra"]);
        assert_eq!(d.question[0].name, "example.com");
        assert_eq!(d.question[0].qtype, "A");
        assert_eq!(d.answer.len(), 1);
        assert_eq!(
            (
                d.answer[0].rtype.as_str(),
                d.answer[0].ttl,
                d.answer[0].data.as_str()
            ),
            ("A", 300, "93.184.216.34")
        );
        assert!(d.complete && d.authority.is_empty() && d.additional.is_empty());
        let cut = super::decode_message(&w[..w.len() - 3]).unwrap();
        assert!(!cut.complete);
        assert!(cut.answer.is_empty());
        assert!(super::decode_message(&[1, 2, 3]).is_none());
    }
}

#[cfg(test)]
mod trial_tests {
    use super::*;

    /// #128: `total` counts every would-block; a part cut short by a cap says so (`partial`,
    /// `complete`, a `null` distinct total), and a capped name no longer hides its device.
    #[test]
    fn trial_results_say_which_counts_are_partial() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = Timestamp::now();
        let p = store.open(&hour_start(&now), true).unwrap().unwrap();
        let ts = crate::util::ts(&now);
        // Six would-blocks: names a, b, c, d (a twice), devices d1, d2, d3, one without either.
        let rows: [(i64, &str, Option<&str>); 6] = [
            (1, "a.example", Some("d1")),
            (2, "a.example", Some("d1")),
            (3, "b.example", Some("d2")),
            (4, "c.example", Some("d3")),
            (5, "d.example", Some("d1")),
            (6, "e.example", None),
        ];
        for (seq, name, dev) in rows {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, device) VALUES ('e', 'b', ?1, ?2, 'p', ?3, ?4)",
                    params![seq, ts, name, dev],
                )
                .unwrap();
            p.conn
                .execute(
                    "INSERT INTO would_blocks(edge_id, boot, seq, bundle_id, head_id, stage) VALUES ('e', 'b', ?1, 't', 'h', 'query')",
                    [seq],
                )
                .unwrap();
        }
        drop(p);
        let scope = Scope {
            from: now - SignedDuration::from_mins(5),
            to: now + SignedDuration::from_mins(5),
            step_s: 60,
            edge: None,
        };
        let full = Some(picket_api::edge_config::QueryLog::All);
        let r = trial_results(&store, "p", "t", &scope, None, full).unwrap();
        assert!(r.complete && r.partial.is_empty());
        assert_eq!(
            (r.total, r.names_total, r.devices_total, r.unattributed),
            (6, Some(5), Some(3), 1)
        );

        // Three names and two devices tracked: both partial, the total whole; the name past the
        // cap still counts for its device.
        let caps = TrialCaps {
            rows: 100,
            names: 3,
            devices: 2,
        };
        let r = trial_results_capped(&store, "p", "t", &scope, None, full, caps).unwrap();
        assert!(!r.complete);
        assert_eq!(r.total, 6);
        assert_eq!((r.names_total, r.devices_total), (None, None));
        let reasons: Vec<(&str, &str, i64)> = r
            .partial
            .iter()
            .map(|p| (p.what.as_str(), p.reason.as_str(), p.limit))
            .collect();
        assert_eq!(reasons, [("names", "name_cap", 3), ("devices", "device_cap", 2)]);
        let d1 = r.devices.iter().find(|d| d.key == "d1").unwrap();
        assert_eq!(
            d1.count, 3,
            "d.example is past the name cap and still counts for d1"
        );

        // An hour past the row cap: names and devices partial, the total still whole.
        let caps = TrialCaps {
            rows: 4,
            names: 100,
            devices: 100,
        };
        let r = trial_results_capped(&store, "p", "t", &scope, None, full, caps).unwrap();
        assert_eq!(r.total, 6);
        let reasons: Vec<(&str, &str)> = r
            .partial
            .iter()
            .map(|p| (p.what.as_str(), p.reason.as_str()))
            .collect();
        assert_eq!(reasons, [("names", "row_cap"), ("devices", "row_cap")]);

        // The limits name what the profile's query log lets through.
        use picket_api::edge_config::QueryLog;
        let blocked =
            trial_results(&store, "p", "t", &scope, None, Some(QueryLog::BlockedAndProblems)).unwrap();
        assert!(
            blocked.limits[0].contains("selective subset"),
            "{:?}",
            blocked.limits
        );
        let off = trial_results(&store, "p", "t", &scope, None, Some(QueryLog::None)).unwrap();
        assert!(off.limits[0].contains("observes nothing new"), "{:?}", off.limits);
        assert_eq!(off.coverage.query_log, Some(QueryLog::None));
    }
}

#[cfg(test)]
mod totals_tests {
    use super::*;

    /// A range of more hourly partitions than totals count is cut to the newest, and says so
    /// (`complete: false`, `from` where counting began); the range's end is exclusive.
    #[test]
    fn totals_are_bounded_and_say_so() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = hour_start(&Timestamp::now());
        let hours = TOTALS_MAX_PARTITIONS + 2;
        for i in 0..hours {
            let hour = now - SignedDuration::from_hours(crate::util::sat_i64(i));
            let p = store.open(&hour, true).unwrap().unwrap();
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision) VALUES ('e', 'b', ?1, ?2, 'a.example', 'block')",
                    params![crate::util::sat_i64(i), crate::util::ts(&(hour + SignedDuration::from_mins(1)))],
                )
                .unwrap();
        }
        let retention = std::time::Duration::from_secs(400 * 3600);
        let end = now + SignedDuration::from_hours(1);
        let q = |from: Timestamp, to: Timestamp| LogQuery {
            from: Some(crate::util::ts(&from)),
            to: Some(crate::util::ts(&to)),
            ..LogQuery::default()
        };
        let oldest = now - SignedDuration::from_hours(crate::util::sat_i64(hours));
        let t = totals(&store, &q(oldest, end), retention, end).unwrap();
        assert!(!t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        assert_eq!(t.by_decision["block"], t.total);
        let first = now - SignedDuration::from_hours(crate::util::sat_i64(TOTALS_MAX_PARTITIONS - 1));
        assert_eq!(t.from, crate::util::ts(&first), "where counting began");
        // Within the bound: whole.
        let t = totals(&store, &q(first, end), retention, end).unwrap();
        assert!(t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        assert_eq!(t.from, crate::util::ts(&first));
        // Half-open: a record at `to` is not counted, nor listed.
        let at = now + SignedDuration::from_mins(1);
        let t = totals(&store, &q(now, at), retention, end).unwrap();
        assert_eq!(t.total, 0);
        let page = search(&store, &q(now, at), retention, end).unwrap();
        assert!(page.items.is_empty());
        let t = totals(
            &store,
            &q(now, at + SignedDuration::from_micros(1)),
            retention,
            end,
        )
        .unwrap();
        assert_eq!(t.total, 1);
    }
}

#[cfg(test)]
mod legacy_overlap_tests {
    use super::*;

    fn test_core_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut conn, &crate::db::schema::CORE).unwrap();
        conn
    }

    fn seed_row(
        store: &LogStore,
        part_hour: &str,
        key: (&str, &str, i64),
        ts: &str,
        qname: &str,
        decision: &str,
    ) {
        let (edge, boot, seq) = key;
        let ph: Timestamp = part_hour.parse().unwrap();
        let p = store.open(&ph, true).unwrap().unwrap();
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, qname, qtype, rcode, decision)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'A', 'NOERROR', ?6)",
                params![edge, boot, seq, ts, qname, decision],
            )
            .unwrap();
    }

    fn page_all(
        store: &LogStore,
        base: &LogQuery,
        retention: std::time::Duration,
        now: Timestamp,
        limit: usize,
    ) -> Vec<LogRecord> {
        let mut out = Vec::new();
        let mut cursor = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            assert!(pages <= 64, "cursor pagination did not terminate");
            let mut q = base.clone();
            q.limit = Some(limit);
            q.cursor = cursor;
            let page = search(store, &q, retention, now).unwrap();
            assert!(page.items.len() <= limit);
            out.extend(page.items);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        out
    }

    /// Across adjacent legacy/corrected pre-epoch partitions (`1969-12-31T23.db` and
    /// `1970-01-01T00.db`), `search` must globally order rows newest-first, paginate without
    /// skips or duplicates at `limit = 1..`, honour tie keys and time filters, and emit `id`s
    /// that `detail` resolves to each exact physical row.
    #[test]
    fn adjacent_legacy_and_corrected_partitions_order_paginate_and_resolve_detail() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let core = test_core_db();
        let retention = std::time::Duration::from_secs(72 * 3600);
        let now: Timestamp = "1970-01-01T00:10:00Z".parse().unwrap();

        // Corrected `1969-12-31T23.db` holds rows 4, 3 and earlier row 0;
        // legacy neighbour `1970-01-01T00.db` holds misfiled rows 2, 1 (plus normal row 5).
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e1", "b1", 5),
            "1970-01-01T00:00:01.000000Z",
            "five.example",
            "allow",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 4),
            "1969-12-31T23:59:59.900000Z",
            "four.example",
            "block",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 3),
            "1969-12-31T23:59:59.700000Z",
            "three.example",
            "allow",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e1", "b1", 2),
            "1969-12-31T23:59:59.500000Z",
            "two.example",
            "block",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e1", "b1", 1),
            "1969-12-31T23:59:59.000000Z",
            "one.example",
            "allow",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 0),
            "1969-12-31T23:10:00.000000Z",
            "zero.example",
            "allow",
        );

        let full_q = LogQuery {
            from: Some("1969-12-31T23:00:00Z".into()),
            to: Some("1970-01-01T00:10:00Z".into()),
            ..LogQuery::default()
        };
        let want_seqs = vec![5, 4, 3, 2, 1, 0];
        for limit in [1, 2, 3, 6, 100] {
            let items = page_all(&store, &full_q, retention, now, limit);
            let seqs: Vec<i64> = items.iter().map(|r| r.seq).collect();
            assert_eq!(
                seqs, want_seqs,
                "limit={limit} must globally order without skips/dups"
            );
            for item in &items {
                let det = detail(&store, &core, &item.id)
                    .unwrap()
                    .unwrap_or_else(|| panic!("detail missing for seq {}", item.seq));
                assert_eq!(det.record.id, item.id);
                assert_eq!(det.record.seq, item.seq);
                assert_eq!(det.record.qname, item.qname);
                assert_eq!(det.record.ts, item.ts);
            }
        }
        let tot = totals(&store, &full_q, retention, now).unwrap();
        assert_eq!(tot.total, 6);

        // Fabricated id claiming hour `1969-12-31T23` for row 5 (`1970-01-01T00:00:01Z`) must NOT
        // falsely resolve through the legacy fallback.
        let bogus_id = record::record_id("1969-12-31T23:00:00.000000Z", "e1", "b1", 5);
        assert!(detail(&store, &core, &bogus_id).unwrap().is_none());

        // Narrow time filters across both partitions (including half-open `to` at row 3's exact ts).
        let slice_q = LogQuery {
            from: Some("1969-12-31T23:59:59.000000Z".into()),
            to: Some("1969-12-31T23:59:59.700000Z".into()),
            ..LogQuery::default()
        };
        let slice_seqs: Vec<i64> = page_all(&store, &slice_q, retention, now, 1)
            .into_iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(slice_seqs, vec![2, 1]);
        assert_eq!(totals(&store, &slice_q, retention, now).unwrap().total, 2);

        let mid_q = LogQuery {
            from: Some("1969-12-31T23:59:59.300000Z".into()),
            to: Some("1969-12-31T23:59:59.800000Z".into()),
            ..LogQuery::default()
        };
        let mid_seqs: Vec<i64> = page_all(&store, &mid_q, retention, now, 1)
            .into_iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(mid_seqs, vec![3, 2]);
        assert_eq!(totals(&store, &mid_q, retention, now).unwrap().total, 2);
    }

    /// Interleaved timestamps and identical-timestamp tie keys `(ts, edge_id, boot, seq)` across
    /// adjacent legacy and corrected partitions paginate in exact descending total order.
    #[test]
    fn interleaved_and_tied_keys_across_adjacent_legacy_partitions() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let core = test_core_db();
        let retention = std::time::Duration::from_secs(72 * 3600);
        let now: Timestamp = "1970-01-01T00:05:00Z".parse().unwrap();

        // Interleaved across `00.db` and `23.db`, including four rows with identical `ts`
        // differing in `edge_id`, `boot`, and `seq`.
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e-a", "b1", 10),
            "1969-12-31T23:59:59.900000Z",
            "top-legacy.example",
            "allow",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e-a", "b1", 9),
            "1969-12-31T23:59:59.700000Z",
            "mid-corrected.example",
            "allow",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e-b", "b1", 20),
            "1969-12-31T23:59:59.500000Z",
            "tie-1.example",
            "block",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e-b", "b1", 10),
            "1969-12-31T23:59:59.500000Z",
            "tie-2.example",
            "block",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e-a", "b2", 5),
            "1969-12-31T23:59:59.500000Z",
            "tie-3.example",
            "block",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e-a", "b1", 99),
            "1969-12-31T23:59:59.500000Z",
            "tie-4.example",
            "block",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e-a", "b1", 1),
            "1969-12-31T23:59:59.200000Z",
            "bottom-corrected.example",
            "allow",
        );

        let q = LogQuery {
            from: Some("1969-12-31T23:00:00Z".into()),
            to: Some("1970-01-01T00:00:00Z".into()),
            ..LogQuery::default()
        };
        let want = vec![
            "top-legacy.example",
            "mid-corrected.example",
            "tie-1.example",
            "tie-2.example",
            "tie-3.example",
            "tie-4.example",
            "bottom-corrected.example",
        ];
        for limit in [1, 2, 3, 7] {
            let items = page_all(&store, &q, retention, now, limit);
            let names: Vec<&str> = items.iter().map(|r| r.qname.as_str()).collect();
            assert_eq!(names, want, "limit={limit} tie/interleave order");
            for item in &items {
                let det = detail(&store, &core, &item.id).unwrap().unwrap();
                assert_eq!(det.record.qname, item.qname);
                assert_eq!(det.record.edge, item.edge);
                assert_eq!(det.record.boot, item.boot);
                assert_eq!(det.record.seq, item.seq);
            }
        }
    }

    /// Negative-year adjacent partitions (`-6/-5` and `-1/0000`) order temporally across year
    /// boundaries, paginate cleanly with negative-year cursors, and resolve `detail` IDs, while
    /// post-epoch partitions stay on the isolated single-partition fast path.
    #[test]
    fn negative_year_adjacent_partitions_and_post_epoch_fast_path() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let core = test_core_db();
        let retention = std::time::Duration::from_secs(72 * 3600);

        // Case A: `-006-12-31T23.db` + `-005-01-01T00.db` (different negative years where lexical
        // `e.ts` order inverts `-6` vs `-5`).
        seed_row(
            &store,
            "-000005-01-01T00:00:00Z",
            ("e1", "b1", 5),
            "-000005-01-01T00:00:01.000000Z",
            "neg5-normal.example",
            "allow",
        );
        seed_row(
            &store,
            "-000006-12-31T23:00:00Z",
            ("e1", "b1", 4),
            "-000006-12-31T23:59:59.900000Z",
            "neg6-corr-hi.example",
            "block",
        );
        seed_row(
            &store,
            "-000005-01-01T00:00:00Z",
            ("e1", "b1", 3),
            "-000006-12-31T23:59:59.500000Z",
            "neg6-legacy-mid.example",
            "block",
        );
        seed_row(
            &store,
            "-000006-12-31T23:00:00Z",
            ("e1", "b1", 2),
            "-000006-12-31T23:59:59.200000Z",
            "neg6-corr-lo.example",
            "allow",
        );

        let now_neg5: Timestamp = "-000005-01-01T00:10:00Z".parse().unwrap();
        let q_neg = LogQuery::default();
        let want_neg = vec![5, 4, 3, 2];
        for limit in [1, 2, 10] {
            let items = page_all(&store, &q_neg, retention, now_neg5, limit);
            let seqs: Vec<i64> = items.iter().map(|r| r.seq).collect();
            assert_eq!(seqs, want_neg, "negative-year limit={limit}");
            for item in &items {
                let det = detail(&store, &core, &item.id).unwrap().unwrap();
                assert_eq!(det.record.seq, item.seq);
                assert_eq!(det.record.qname, item.qname);
            }
        }
        assert_eq!(totals(&store, &q_neg, retention, now_neg5).unwrap().total, 4);

        // Case B: `-001-12-31T23.db` + `0000-01-01T00.db`.
        seed_row(
            &store,
            "0000-01-01T00:00:00Z",
            ("e1", "b2", 30),
            "0000-01-01T00:00:01.000000Z",
            "y0-normal.example",
            "allow",
        );
        seed_row(
            &store,
            "-000001-12-31T23:00:00Z",
            ("e1", "b2", 29),
            "-000001-12-31T23:59:59.800000Z",
            "neg1-corr.example",
            "block",
        );
        seed_row(
            &store,
            "0000-01-01T00:00:00Z",
            ("e1", "b2", 28),
            "-000001-12-31T23:59:59.400000Z",
            "neg1-legacy.example",
            "block",
        );
        let now_y0: Timestamp = "0000-01-01T00:10:00Z".parse().unwrap();
        let items_y0 = page_all(&store, &LogQuery::default(), retention, now_y0, 1);
        let seqs_y0: Vec<i64> = items_y0.iter().map(|r| r.seq).collect();
        assert_eq!(seqs_y0, vec![30, 29, 28]);
        for item in &items_y0 {
            let det = detail(&store, &core, &item.id).unwrap().unwrap();
            assert_eq!(det.record.seq, item.seq);
            assert_eq!(det.record.qname, item.qname);
        }

        // Case C: Normal non-overlapping post-epoch path (`2026-11-13T10..11`) keeps isolated
        // single-partition buckets with `clamp_to_hour == false`.
        seed_row(
            &store,
            "2026-11-13T11:00:00Z",
            ("e1", "b3", 102),
            "2026-11-13T11:05:00.000000Z",
            "post-hi.example",
            "allow",
        );
        seed_row(
            &store,
            "2026-11-13T10:00:00Z",
            ("e1", "b3", 101),
            "2026-11-13T10:59:59.900000Z",
            "post-lo.example",
            "block",
        );
        let from_post: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let to_post: Timestamp = "2026-11-13T12:00:00Z".parse().unwrap();
        let buckets = search_buckets(&store, from_post, to_post, None).unwrap();
        assert_eq!(buckets.len(), 2);
        assert!(
            buckets
                .iter()
                .all(|b| !b.clamp_to_hour && b.partitions.len() == 1)
        );
        let post_q = LogQuery {
            from: Some("2026-11-13T10:00:00Z".into()),
            to: Some("2026-11-13T12:00:00Z".into()),
            ..LogQuery::default()
        };
        let post_items = page_all(&store, &post_q, retention, to_post, 1);
        let post_seqs: Vec<i64> = post_items.iter().map(|r| r.seq).collect();
        assert_eq!(post_seqs, vec![102, 101]);
        for item in &post_items {
            let det = detail(&store, &core, &item.id).unwrap().unwrap();
            assert_eq!(det.record.seq, item.seq);
            assert_eq!(det.record.qname, item.qname);
        }
    }

    /// Group 3 + Group 4 regressions:
    /// - Duplicate `(edge, boot, seq)` present in both adjacent pre-epoch partitions is counted
    ///   once in `totals` (matching `search`).
    /// - Capped `totals` over 75 distinct pre-epoch partitions never counts a legacy row before
    ///   advertised `totals.from` and matches `search` over `[totals.from, totals.to)`.
    /// - Valid pre-upgrade cursors (`h` pointing at the legacy neighbour hour) advance past the
    ///   cursor row without repeating it, while inconsistent cursors fail with `BadQuery`.
    /// - Sub-microsecond `+100ns` half-open `to` / `from` bounds include/exclude stored microsecond
    ///   rows honestly across pre-epoch, negative-year, and post-epoch ranges.
    /// - Wrong-logical-hour IDs are rejected even when the record lives in that direct physical
    ///   partition.
    /// - Ordinary post-epoch queries still use `events_ts` and cross-partition dedup checks use
    ///   the `events` primary key.
    #[test]
    fn totals_cap_duplicates_pre_upgrade_cursor_sub_us_precision_wrong_id_and_index_plans() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let core = test_core_db();
        let retention = std::time::Duration::from_secs(400 * 3600);
        let now: Timestamp = "1970-01-01T00:10:00Z".parse().unwrap();

        // 1. Seed rows 4, 3 in `1969-12-31T23.db`, rows 2, 1 in `1970-01-01T00.db`, PLUS an
        // identical duplicate copy of row 2 in `1969-12-31T23.db`.
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 4),
            "1969-12-31T23:59:59.900000Z",
            "four.example",
            "block",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 3),
            "1969-12-31T23:59:59.700000Z",
            "three.example",
            "allow",
        );
        seed_row(
            &store,
            "1969-12-31T23:00:00Z",
            ("e1", "b1", 2),
            "1969-12-31T23:59:59.500000Z",
            "two.example",
            "block",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e1", "b1", 2),
            "1969-12-31T23:59:59.500000Z",
            "two.example",
            "block",
        );
        seed_row(
            &store,
            "1970-01-01T00:00:00Z",
            ("e1", "b1", 1),
            "1969-12-31T23:59:59.200000Z",
            "one.example",
            "allow",
        );

        let q_23 = LogQuery {
            from: Some("1969-12-31T23:00:00Z".into()),
            to: Some("1970-01-01T00:00:00Z".into()),
            ..LogQuery::default()
        };
        let search_items = page_all(&store, &q_23, retention, now, 1);
        let search_seqs: Vec<i64> = search_items.iter().map(|r| r.seq).collect();
        assert_eq!(search_seqs, vec![4, 3, 2, 1]);
        let tot = totals(&store, &q_23, retention, now).unwrap();
        assert_eq!(
            tot.total, 4,
            "duplicate row 2 across both partitions counted once"
        );
        assert_eq!(tot.by_decision["block"], 2);
        assert_eq!(tot.by_decision["allow"], 2);

        // 2. Valid pre-upgrade cursor on row 2 (`h` was pre-fix `hour_start` = `1970-01-01T00`,
        // `ts` = `1969-12-31T23:59:59.500000Z`) must advance directly to row 1 without repeating 2.
        let old_cursor = crate::web::api::encode_cursor(
            &serde_json::to_string(&Cursor {
                h: "1970-01-01T00:00:00.000000Z".into(),
                ts: "1969-12-31T23:59:59.500000Z".into(),
                e: "e1".into(),
                b: "b1".into(),
                s: 2,
            })
            .unwrap(),
        );
        let page_after_old = search(
            &store,
            &LogQuery {
                cursor: Some(old_cursor),
                limit: Some(1),
                ..q_23.clone()
            },
            retention,
            now,
        )
        .unwrap();
        let after_seqs: Vec<i64> = page_after_old.items.iter().map(|r| r.seq).collect();
        assert_eq!(
            after_seqs,
            vec![1],
            "pre-upgrade cursor must reach seq 1, never repeat seq 2"
        );
        assert!(page_after_old.next_cursor.is_none());

        // Inconsistent cursor (`h` not matching `ts`'s hour or legacy neighbour) is rejected.
        let bad_cursor = crate::web::api::encode_cursor(
            &serde_json::to_string(&Cursor {
                h: "1970-01-01T00:00:00.000000Z".into(),
                ts: "1969-12-31T23:10:00.000000Z".into(),
                e: "e1".into(),
                b: "b1".into(),
                s: 2,
            })
            .unwrap(),
        );
        let err = search(
            &store,
            &LogQuery {
                cursor: Some(bad_cursor),
                ..q_23.clone()
            },
            retention,
            now,
        )
        .unwrap_err();
        assert!(
            err.downcast_ref::<BadQuery>().is_some(),
            "expected BadQuery: {err}"
        );

        // 3. Wrong-logical-hour ID naming the direct physical partition (`1970-01-01T00`) for
        // misfiled row 1 (`ts = 1969-12-31T23:59:59.200000Z`) must NOT resolve, while its true
        // logical-hour ID (`1969-12-31T23`) resolves to row 1 in `1970-01-01T00.db`.
        let wrong_direct_id = record::record_id("1970-01-01T00:00:00.000000Z", "e1", "b1", 1);
        assert!(
            detail(&store, &core, &wrong_direct_id).unwrap().is_none(),
            "wrong logical hour must not resolve misfiled row in direct physical partition"
        );
        let good_id = record::record_id("1969-12-31T23:59:59.200000Z", "e1", "b1", 1);
        assert_eq!(detail(&store, &core, &good_id).unwrap().unwrap().record.seq, 1);

        // 4. Honest half-open precision at +100ns across pre-epoch, negative-year, and post-epoch.
        let q_to_exact = LogQuery {
            from: Some("1969-12-31T23:59:59.200000Z".into()),
            to: Some("1969-12-31T23:59:59.500000Z".into()),
            ..LogQuery::default()
        };
        assert_eq!(
            page_all(&store, &q_to_exact, retention, now, 10)
                .into_iter()
                .map(|r| r.seq)
                .collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(totals(&store, &q_to_exact, retention, now).unwrap().total, 1);

        let q_to_100ns = LogQuery {
            from: Some("1969-12-31T23:59:59.200000Z".into()),
            to: Some("1969-12-31T23:59:59.500000100Z".into()),
            ..LogQuery::default()
        };
        assert_eq!(
            page_all(&store, &q_to_100ns, retention, now, 10)
                .into_iter()
                .map(|r| r.seq)
                .collect::<Vec<_>>(),
            vec![2, 1],
            "upper-exclusive to +100ns after stored row 2 must include row 2"
        );
        assert_eq!(totals(&store, &q_to_100ns, retention, now).unwrap().total, 2);

        let q_from_100ns = LogQuery {
            from: Some("1969-12-31T23:59:59.200000100Z".into()),
            to: Some("1969-12-31T23:59:59.500000100Z".into()),
            ..LogQuery::default()
        };
        assert_eq!(
            page_all(&store, &q_from_100ns, retention, now, 10)
                .into_iter()
                .map(|r| r.seq)
                .collect::<Vec<_>>(),
            vec![2],
            "lower-inclusive from +100ns after stored row 1 must exclude row 1"
        );
        assert_eq!(totals(&store, &q_from_100ns, retention, now).unwrap().total, 1);

        // Signed-year pre-upgrade cursor + +100ns precision.
        seed_row(
            &store,
            "0000-01-01T00:00:00Z",
            ("e1", "bn", 2),
            "-000001-12-31T23:59:59.500000Z",
            "neg-two.example",
            "block",
        );
        seed_row(
            &store,
            "0000-01-01T00:00:00Z",
            ("e1", "bn", 1),
            "-000001-12-31T23:59:59.200000Z",
            "neg-one.example",
            "allow",
        );
        let neg_now_exact: Timestamp = "-000001-12-31T23:59:59.500000Z".parse().unwrap();
        let neg_now_100ns: Timestamp = "-000001-12-31T23:59:59.500000100Z".parse().unwrap();
        assert_eq!(
            page_all(&store, &LogQuery::default(), retention, neg_now_exact, 10)
                .into_iter()
                .map(|r| r.seq)
                .collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(
            page_all(&store, &LogQuery::default(), retention, neg_now_100ns, 10)
                .into_iter()
                .map(|r| r.seq)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );
        assert_eq!(
            totals(&store, &LogQuery::default(), retention, neg_now_100ns)
                .unwrap()
                .total,
            2
        );
        let neg_old_cursor = crate::web::api::encode_cursor(
            &serde_json::to_string(&Cursor {
                h: "0000-01-01T00:00:00.000000Z".into(),
                ts: "-000001-12-31T23:59:59.500000Z".into(),
                e: "e1".into(),
                b: "bn".into(),
                s: 2,
            })
            .unwrap(),
        );
        let neg_page = search(
            &store,
            &LogQuery {
                cursor: Some(neg_old_cursor),
                limit: Some(1),
                ..LogQuery::default()
            },
            retention,
            neg_now_100ns,
        )
        .unwrap();
        assert_eq!(neg_page.items.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1]);

        // 5. Capped `totals` over 75 distinct pre-epoch partitions (`TOTALS_MAX_PARTITIONS = 74`):
        // never counts a legacy misfiled row before advertised `totals.from` and matches `search`.
        let d75 = tempfile::tempdir().unwrap();
        let store75 = LogStore::new(d75.path());
        let top_hour: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        for i in 0..75i64 {
            let h = top_hour - SignedDuration::from_hours(i);
            seed_row(
                &store75,
                &crate::util::ts(&h),
                ("e75", "b75", 1000 - i),
                &crate::util::ts(&(h + SignedDuration::from_mins(5))),
                "h.example",
                "block",
            );
        }
        // In the 74th newest partition (`top_hour - 73h`), seed a legacy misfiled row belonging to
        // the 75th hour (`top_hour - 73h - 0.5s` < advertised `totals.from = top_hour - 73h`).
        let h_74 = top_hour - SignedDuration::from_hours(73);
        let before_from_ts = h_74 - SignedDuration::from_millis(500);
        seed_row(
            &store75,
            &crate::util::ts(&h_74),
            ("e75", "b75", 9999),
            &crate::util::ts(&before_from_ts),
            "before-from-legacy.example",
            "allow",
        );
        let range_from = top_hour - SignedDuration::from_hours(75);
        let range_to = top_hour + SignedDuration::from_hours(1);
        let q75 = LogQuery {
            from: Some(crate::util::ts(&range_from)),
            to: Some(crate::util::ts(&range_to)),
            ..LogQuery::default()
        };
        let t75 = totals(&store75, &q75, retention, range_to).unwrap();
        assert!(!t75.complete);
        assert_eq!(t75.from, crate::util::ts(&h_74));
        assert_eq!(t75.total, 74, "must not count legacy row before advertised from");
        assert_eq!(t75.by_decision["block"], 74);
        assert_eq!(t75.by_decision["allow"], 0);
        let s75 = page_all(
            &store75,
            &LogQuery {
                from: Some(t75.from.clone()),
                to: Some(t75.to.clone()),
                ..LogQuery::default()
            },
            retention,
            range_to,
            50,
        );
        assert_eq!(s75.len() as u64, t75.total);
        assert!(s75.iter().all(|r| r.seq != 9999));

        // 6. Verify ordinary post-epoch indexed reads use `events_ts` (both microsecond and +100ns)
        // and overlapping-partition dedup probes use the `events` primary key.
        let p_post_h: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        seed_row(
            &store,
            "2026-11-13T10:00:00Z",
            ("e1", "bp", 1),
            "2026-11-13T10:00:00.500000Z",
            "idx.example",
            "allow",
        );
        let p_post = store.open(&p_post_h, false).unwrap().unwrap();
        let f_post = Filters::of(
            &LogQuery {
                from: Some("2026-11-13T10:00:00.000000Z".into()),
                to: Some("2026-11-13T10:00:00.500000100Z".into()),
                ..LogQuery::default()
            },
            retention,
            "2026-11-13T11:00:00Z".parse().unwrap(),
        )
        .unwrap();
        let (clause, args) = f_post.clause_in_range(&p_post, f_post.from, f_post.to).unwrap();
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let plan: Vec<String> = p_post
            .conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN SELECT e.decision, count(*) FROM events e {clause} GROUP BY e.decision"
            ))
            .unwrap()
            .query_map(refs.as_slice(), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|line| line.contains("events_ts")),
            "ordinary post-epoch query must use events_ts index: {plan:?}"
        );
        let mut pk_refs: Vec<&dyn rusqlite::ToSql> = refs.clone();
        let pk_edge = "e1";
        let pk_boot = "bp";
        let pk_seq = 1i64;
        pk_refs.push(&pk_edge);
        pk_refs.push(&pk_boot);
        pk_refs.push(&pk_seq);
        let pk_plan: Vec<String> = p_post
            .conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN SELECT 1 FROM events e {clause} AND e.edge_id = ?3 AND e.boot = ?4 AND e.seq = ?5 LIMIT 1"
            ))
            .unwrap()
            .query_map(pk_refs.as_slice(), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            pk_plan
                .iter()
                .any(|line| line.contains("PRIMARY KEY") || line.contains("sqlite_autoindex_events_1")),
            "cross-partition dedup check must use events primary key: {pk_plan:?}"
        );
    }

    /// Regressions for:
    /// - Conflicting cross-partition duplicate (`7/allow` in canonical vs `7/block` in legacy +
    ///   `8/refused`, and reverse): wide page, 1-by-1 pagination, filtered/unfiltered `totals`,
    ///   and `detail` all agree unconditionally on the canonical row.
    /// - 38 populated pre-epoch hours in 38 spaced files: `search` returns 38 and `totals` returns
    ///   `38` with `complete == true`.
    /// - `+100 ns` upper bound in `totals`: searching `[totals.from, totals.to)` finds the same 1 row.
    /// - Signed-year neighbour query with 4,096 unrelated rows uses `events_ts` index with
    ///   `FullscanStep == 0` and bounded VM steps (`< 500`, down from ~241k).
    #[test]
    fn conflicting_duplicate_parity_spaced_38_files_totals_roundtrip_and_signed_year_vm_steps() {
        let retention = std::time::Duration::from_secs(400 * 3600);
        let core = test_core_db();

        // 1. Conflicting cross-partition duplicate: canonical has `7/allow` at `.200`, legacy has
        // `7/block` at `.800` and `8/refused` at `.500`.
        {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let now: Timestamp = "1970-01-01T00:10:00Z".parse().unwrap();
            seed_row(
                &store,
                "1969-12-31T23:00:00Z",
                ("e1", "b1", 7),
                "1969-12-31T23:59:59.200000Z",
                "seven-canon.example",
                "allow",
            );
            seed_row(
                &store,
                "1970-01-01T00:00:00Z",
                ("e1", "b1", 7),
                "1969-12-31T23:59:59.800000Z",
                "seven-legacy.example",
                "block",
            );
            seed_row(
                &store,
                "1970-01-01T00:00:00Z",
                ("e1", "b1", 8),
                "1969-12-31T23:59:59.500000Z",
                "eight-legacy.example",
                "refused",
            );
            let q_all = LogQuery {
                from: Some("1969-12-31T23:00:00Z".into()),
                to: Some("1970-01-01T00:00:00Z".into()),
                ..LogQuery::default()
            };
            let wide: Vec<(i64, String)> = page_all(&store, &q_all, retention, now, 10)
                .into_iter()
                .map(|r| (r.seq, r.decision))
                .collect();
            let one_by_one: Vec<(i64, String)> = page_all(&store, &q_all, retention, now, 1)
                .into_iter()
                .map(|r| (r.seq, r.decision))
                .collect();
            let want = vec![(8, "refused".to_string()), (7, "allow".to_string())];
            assert_eq!(
                wide, want,
                "wide page must drop canonical-shadowed legacy 7/block"
            );
            assert_eq!(one_by_one, want, "1-by-1 pagination must match wide page exactly");

            let tot = totals(&store, &q_all, retention, now).unwrap();
            assert_eq!(tot.total, 2);
            assert_eq!(tot.by_decision["allow"], 1);
            assert_eq!(tot.by_decision["refused"], 1);
            assert_eq!(tot.by_decision["block"], 0);

            let q_block = LogQuery {
                decision: Some("block".into()),
                ..q_all.clone()
            };
            assert!(
                page_all(&store, &q_block, retention, now, 10).is_empty(),
                "decision=block search must not surface shadowed legacy 7/block"
            );
            assert_eq!(totals(&store, &q_block, retention, now).unwrap().total, 0);

            let id7 = super::record::record_id("1969-12-31T23:59:59.200000Z", "e1", "b1", 7);
            let det7 = detail(&store, &core, &id7).unwrap().unwrap();
            assert_eq!(det7.record.decision, "allow");

            // `top("blocked")` must also skip the shadowed legacy `7/block` in `1970-01-01T00.db`,
            // while keeping an unshadowed duplicate-key check accurate.
            let scope = Scope {
                from: "1969-12-31T23:00:00Z".parse().unwrap(),
                to: "1970-01-01T00:00:00Z".parse().unwrap(),
                step_s: 60,
                edge: None,
            };
            let blocked_top = top(&store, "blocked", &scope, 10).unwrap();
            assert!(
                blocked_top.items.is_empty(),
                "top(blocked) must not count shadowed legacy 7/block: {blocked_top:?}"
            );
            let allowed_top = top(&store, "allowed", &scope, 10).unwrap();
            assert_eq!(allowed_top.items.len(), 1);
            assert_eq!(allowed_top.items[0].key, "seven-canon.example");
            assert_eq!(allowed_top.items[0].count, 1);
        }

        // Reverse orientation: canonical has `7/block` at `.800`, legacy has `7/allow` at `.200`
        // and `8/refused` at `.500`.
        {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let now: Timestamp = "1970-01-01T00:10:00Z".parse().unwrap();
            seed_row(
                &store,
                "1969-12-31T23:00:00Z",
                ("e1", "b1", 7),
                "1969-12-31T23:59:59.800000Z",
                "seven-canon.example",
                "block",
            );
            seed_row(
                &store,
                "1970-01-01T00:00:00Z",
                ("e1", "b1", 7),
                "1969-12-31T23:59:59.200000Z",
                "seven-legacy.example",
                "allow",
            );
            seed_row(
                &store,
                "1970-01-01T00:00:00Z",
                ("e1", "b1", 8),
                "1969-12-31T23:59:59.500000Z",
                "eight-legacy.example",
                "refused",
            );
            let q_all = LogQuery {
                from: Some("1969-12-31T23:00:00Z".into()),
                to: Some("1970-01-01T00:00:00Z".into()),
                ..LogQuery::default()
            };
            let wide: Vec<(i64, String)> = page_all(&store, &q_all, retention, now, 10)
                .into_iter()
                .map(|r| (r.seq, r.decision))
                .collect();
            let one_by_one: Vec<(i64, String)> = page_all(&store, &q_all, retention, now, 1)
                .into_iter()
                .map(|r| (r.seq, r.decision))
                .collect();
            let want = vec![(7, "block".to_string()), (8, "refused".to_string())];
            assert_eq!(wide, want);
            assert_eq!(
                one_by_one, want,
                "1-by-1 pagination must not append shadowed legacy 7/allow"
            );
            let tot = totals(&store, &q_all, retention, now).unwrap();
            assert_eq!(tot.total, 2);
            assert_eq!(tot.by_decision["block"], 1);
            assert_eq!(tot.by_decision["refused"], 1);
            assert_eq!(tot.by_decision["allow"], 0);
        }

        // 2. 38 spaced pre-epoch populated hours in 38 files (`<= 74` physical files): both
        // `search` and `totals` must return 38 with `complete == true`.
        {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let top: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
            for i in 0..38i64 {
                let h = top - SignedDuration::from_hours(i * 2);
                seed_row(
                    &store,
                    &crate::util::ts(&h),
                    ("e38", "b38", i + 1),
                    &crate::util::ts(&(h + SignedDuration::from_mins(10))),
                    "spaced.example",
                    "block",
                );
            }
            let from = top - SignedDuration::from_hours(38 * 2);
            let to = top + SignedDuration::from_hours(1);
            let q38 = LogQuery {
                from: Some(crate::util::ts(&from)),
                to: Some(crate::util::ts(&to)),
                ..LogQuery::default()
            };
            let s38 = page_all(&store, &q38, retention, to, 20);
            let t38 = totals(&store, &q38, retention, to).unwrap();
            assert_eq!(s38.len(), 38);
            assert!(t38.complete, "38 physical files must not hit 74-partition cap");
            assert_eq!(t38.total, 38);
            assert_eq!(t38.by_decision["block"], 38);
        }

        // 3. `+100 ns` upper bound round-trip via `totals.from` / `totals.to`: searching the
        // bounds returned by `totals` must return the exact 1 row counted by `totals`.
        {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let now: Timestamp = "2026-11-13T11:00:00Z".parse().unwrap();
            seed_row(
                &store,
                "2026-11-13T10:00:00Z",
                ("e1", "b1", 1),
                "2026-11-13T10:00:00.500000Z",
                "ns.example",
                "block",
            );
            let q_ns = LogQuery {
                from: Some("2026-11-13T10:00:00.000000Z".into()),
                to: Some("2026-11-13T10:00:00.500000100Z".into()),
                ..LogQuery::default()
            };
            let t_ns = totals(&store, &q_ns, retention, now).unwrap();
            assert_eq!(t_ns.total, 1);
            assert_eq!(t_ns.to, "2026-11-13T10:00:00.500000100Z");
            let s_roundtrip = page_all(
                &store,
                &LogQuery {
                    from: Some(t_ns.from.clone()),
                    to: Some(t_ns.to.clone()),
                    ..LogQuery::default()
                },
                retention,
                now,
                10,
            );
            assert_eq!(
                s_roundtrip.len(),
                1,
                "searching [totals.from, totals.to) must return the same 1 row"
            );

            // Signed-year `LogTotals` bounds (`-YYYYYY-...Z`) also round-trip cleanly through `search`.
            let neg_now: Timestamp = "-000001-12-31T23:30:00Z".parse().unwrap();
            seed_row(
                &store,
                "-000001-12-31T23:00:00Z",
                ("e1", "b1", 2),
                "-000001-12-31T23:00:00.500000Z",
                "neg-ns.example",
                "block",
            );
            let q_neg = LogQuery {
                from: Some("-000001-12-31T23:00:00.000000Z".into()),
                to: Some("-000001-12-31T23:00:00.500000100Z".into()),
                ..LogQuery::default()
            };
            let t_neg = totals(&store, &q_neg, retention, neg_now).unwrap();
            assert_eq!(t_neg.total, 1);
            assert_eq!(t_neg.to, "-000001-12-31T23:00:00.500000100Z");
            let s_neg = page_all(
                &store,
                &LogQuery {
                    from: Some(t_neg.from.clone()),
                    to: Some(t_neg.to.clone()),
                    ..LogQuery::default()
                },
                retention,
                neg_now,
                10,
            );
            assert_eq!(
                s_neg.len(),
                1,
                "signed-year [totals.from, totals.to) round-trip must succeed and return the same 1 row"
            );
        }

        // 4. Signed-year neighbour query with 4,096 unrelated rows must use `events_ts` index
        // with `FullscanStep == 0` and low VM steps (`< 500`, not ~241k).
        {
            let d = tempfile::tempdir().unwrap();
            let store = LogStore::new(d.path());
            let h_neg4: Timestamp = "-000004-01-01T00:00:00Z".parse().unwrap();
            {
                let p = store.open(&h_neg4, true).unwrap().unwrap();
                let tx = p.conn.unchecked_transaction().unwrap();
                for seq in 1..=4096i64 {
                    let ts_s = crate::util::ts(&(h_neg4 + SignedDuration::from_millis(seq)));
                    tx.execute(
                        "INSERT INTO events(edge_id, boot, seq, ts, qname, decision)
                         VALUES ('e1', 'b-unrel', ?1, ?2, 'unrelated.example', 'allow')",
                        rusqlite::params![seq, ts_s],
                    )
                    .unwrap();
                }
                tx.execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision)
                     VALUES ('e1', 'b-leg', 1, '-000005-12-31T23:59:59.500000Z', 'leg.example', 'block')",
                    [],
                )
                .unwrap();
                tx.commit().unwrap();
            }
            let p = store.open(&h_neg4, false).unwrap().unwrap();
            let q_from: Timestamp = "-000005-12-31T23:00:00Z".parse().unwrap();
            let q_to: Timestamp = "-000004-01-01T00:00:00Z".parse().unwrap();
            let f_neg = Filters::of(
                &LogQuery::default(),
                retention,
                "-000004-01-01T00:10:00Z".parse().unwrap(),
            )
            .unwrap();
            let (clause, args) = f_neg.clause_in_range(&p, q_from, q_to).unwrap();
            let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
            let plan: Vec<String> = p
                .conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN SELECT e.decision, count(*) FROM events e {clause} GROUP BY e.decision"
                ))
                .unwrap()
                .query_map(refs.as_slice(), |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            assert!(
                plan.iter().any(|line| line.contains("events_ts"))
                    && !plan.iter().any(|line| line.contains("SCAN events")),
                "signed-year neighbour query must use events_ts index, not full scan: {plan:?}"
            );
            let mut st = p
                .conn
                .prepare(&format!(
                    "SELECT e.decision, count(*) FROM events e {clause} GROUP BY e.decision"
                ))
                .unwrap();
            let counted: Vec<(String, i64)> = st
                .query_map(refs.as_slice(), |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let fullscan = st.get_status(rusqlite::StatementStatus::FullscanStep);
            let vm_steps = st.get_status(rusqlite::StatementStatus::VmStep);
            assert_eq!(counted, vec![("block".into(), 1)]);
            assert_eq!(
                fullscan, 0,
                "signed-year neighbour query must do 0 fullscan steps"
            );
            assert!(
                vm_steps < 500,
                "signed-year neighbour query with 4,096 unrelated rows must stay indexed (got {vm_steps} VM steps)"
            );
        }
    }

    #[test]
    fn summary_floors_fractional_pre_epoch_timestamps_to_prior_bucket() {
        let frac_pre: Timestamp = "1969-12-31T23:58:59.500000Z".parse().unwrap();
        let exact_pre: Timestamp = "1969-12-31T23:59:00.000000Z".parse().unwrap();
        let post: Timestamp = "1970-01-01T00:00:59.500000Z".parse().unwrap();
        assert_eq!(floor_epoch_secs(frac_pre).div_euclid(60), -2);
        assert_eq!(floor_epoch_secs(exact_pre).div_euclid(60), -1);
        assert_eq!(floor_epoch_secs(post).div_euclid(60), 0);

        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        {
            let p = store.open(&h23, true).unwrap().unwrap();
            for (seq, ts_s, qname, decision) in [
                (1i64, "1969-12-31T23:58:59.500000Z", "frac.example", "allow"),
                (2, "1969-12-31T23:59:00.000000Z", "exact.example", "block"),
            ] {
                p.conn
                    .execute(
                        "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision)
                         VALUES ('e1', 'b1', ?1, ?2, 'p1', ?3, 'A', 'NOERROR', ?4)",
                        params![seq, ts_s, qname, decision],
                    )
                    .unwrap();
            }
        }
        let scope = Scope {
            from: "1969-12-31T23:58:00Z".parse().unwrap(),
            to: "1970-01-01T00:00:00Z".parse().unwrap(),
            step_s: 60,
            edge: None,
        };
        let (sum, _) = summary(&store, &Subject::Profile("p1".into()), &scope, Vec::new()).unwrap();
        assert_eq!(sum.queries, 2);
        assert_eq!(sum.blocked, 1);
        assert_eq!(sum.decisions.len(), 2);
        assert_eq!(sum.decisions[0].points, vec![(-120, Some(1.0)), (-60, Some(0.0))]);
        assert_eq!(sum.decisions[1].points, vec![(-120, Some(0.0)), (-60, Some(1.0))]);

        // Regression: spanning the epoch with sub-second bounds (`[23:59:29.500Z, 00:00:00.100Z)`
        // at 30s step) aligns origin to `23:59:00Z` (-60) and must size through `00:00:00Z` (0)
        // so an event at the epoch receives its chart point rather than being dropped.
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        {
            let p23 = store.open(&h23, false).unwrap().unwrap();
            p23.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision)
                     VALUES ('e1', 'b1', 3, '1969-12-31T23:59:29.500000Z', 'p-span', 'pre.example', 'A', 'NOERROR', 'allow')",
                    [],
                )
                .unwrap();
            let p00 = store.open(&h00, true).unwrap().unwrap();
            p00.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision)
                     VALUES ('e1', 'b1', 4, '1970-01-01T00:00:00.000000Z', 'p-span', 'epoch.example', 'A', 'NOERROR', 'allow')",
                    [],
                )
                .unwrap();
        }
        let span_scope = Scope {
            from: "1969-12-31T23:59:29.500Z".parse().unwrap(),
            to: "1970-01-01T00:00:00.100Z".parse().unwrap(),
            step_s: 30,
            edge: None,
        };
        let (span_sum, _) = summary(
            &store,
            &Subject::Profile("p-span".into()),
            &span_scope,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(span_sum.queries, 2);
        assert_eq!(span_sum.decisions.len(), 1);
        assert_eq!(
            span_sum.decisions[0].points,
            vec![(-60, Some(1.0)), (-30, Some(0.0)), (0, Some(1.0))]
        );
    }

    #[test]
    fn devices_profile_filter_applies_canonical_shadow_and_keeps_legacy_only_rows() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let h00: Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
        let ts_in = "1969-12-31T23:59:59.500000Z";
        let ts_at_end = "1969-12-31T23:59:59.750000Z";
        {
            let p23 = store.open(&h23, true).unwrap().unwrap();
            // Canonical row for dev-conflict under profile p2.
            p23.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, device, client_ip)
                     VALUES ('e1', 'b1', 1, ?1, 'p2', 'a.example', 'A', 'NOERROR', 'allow', 'dev-conflict', '10.0.0.1')",
                    [ts_in],
                )
                .unwrap();
        }
        {
            let p00 = store.open(&h00, true).unwrap().unwrap();
            // Shadowed legacy duplicate of seq 1 with conflicting profile p1 -> must NOT qualify dev-conflict for p1.
            p00.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, device, client_ip)
                     VALUES ('e1', 'b1', 1, ?1, 'p1', 'a.example', 'A', 'NOERROR', 'allow', 'dev-conflict', '10.0.0.1')",
                    [ts_in],
                )
                .unwrap();
            // Genuine legacy-only row in T00 for dev-legacy under profile p1 -> MUST qualify dev-legacy for p1.
            p00.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, device, client_ip)
                     VALUES ('e1', 'b1', 2, ?1, 'p1', 'b.example', 'A', 'NOERROR', 'block', 'dev-legacy', '10.0.0.2')",
                    [ts_in],
                )
                .unwrap();
            // Legacy-only row at exact upper endpoint `to` -> must be excluded by half-open `[from, to)`.
            p00.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, device, client_ip)
                     VALUES ('e1', 'b1', 3, ?1, 'p1', 'end.example', 'A', 'NOERROR', 'block', 'dev-end', '10.0.0.3')",
                    [ts_at_end],
                )
                .unwrap();
            p00.conn
                .execute(
                    "INSERT INTO would_blocks(edge_id, boot, seq, bundle_id, head_id, stage)
                     VALUES ('e1', 'b1', 2, 'tb', 'h1', 'query'), ('e1', 'b1', 3, 'tb', 'h1', 'query')",
                    [],
                )
                .unwrap();
        }

        let from: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
        let to: Timestamp = ts_at_end.parse().unwrap();
        let model = crate::config::Model::default();
        let (devs_p1, _) = devices(
            &store,
            &model,
            &DeviceFilter {
                profile: Some("p1".into()),
                from: Some(from),
                to: Some(to),
                ..Default::default()
            },
        )
        .unwrap();
        let keys_p1: Vec<&str> = devs_p1.iter().map(|d| d.key.as_str()).collect();
        assert_eq!(
            keys_p1,
            vec!["dev-legacy"],
            "shadowed p1 duplicate must not qualify dev-conflict and half-open upper bound must exclude dev-end"
        );

        let (devs_p2, _) = devices(
            &store,
            &model,
            &DeviceFilter {
                profile: Some("p2".into()),
                from: Some(from),
                to: Some(to),
                ..Default::default()
            },
        )
        .unwrap();
        let keys_p2: Vec<&str> = devs_p2.iter().map(|d| d.key.as_str()).collect();
        assert_eq!(keys_p2, vec!["dev-conflict"]);

        // Aggregate scans (top, summary, trial_results) must all exclude the exact upper endpoint `to`.
        let scope = Scope {
            from,
            to,
            step_s: 60,
            edge: None,
        };
        let top_blk = top(&store, "blocked", &scope, 10).unwrap();
        assert_eq!(top_blk.items.len(), 1);
        assert_eq!(top_blk.items[0].key, "b.example");
        let (sum, _, _) =
            summary_with_truncation(&store, &Subject::Profile("p1".into()), &scope, Vec::new()).unwrap();
        assert_eq!(sum.queries, 1);
        let tr = trial_results(&store, "p1", "tb", &scope, None, None).unwrap();
        assert_eq!(tr.total, 1);
        assert_eq!(tr.names.len(), 1);
        assert_eq!(tr.names[0].name, "b.example");

        // Post-epoch fast scans must preserve sub-microsecond bounds: an event at `.500000Z` is
        // included when `to = .500000100Z` and excluded when `to = .500000Z` or `from = .500000100Z`.
        let post_h: Timestamp = "2026-01-01T10:00:00Z".parse().unwrap();
        let post_ts = "2026-01-01T10:00:00.500000Z";
        {
            let pp = store.open(&post_h, true).unwrap().unwrap();
            pp.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, device, client_ip)
                     VALUES ('e1', 'b1', 10, ?1, 'p1', 'subus.example', 'A', 'NOERROR', 'block', 'dev-sub', '10.0.0.9')",
                    [post_ts],
                )
                .unwrap();
            pp.conn
                .execute(
                    "INSERT INTO would_blocks(edge_id, boot, seq, bundle_id, head_id, stage)
                     VALUES ('e1', 'b1', 10, 'tb', 'h1', 'query')",
                    [],
                )
                .unwrap();
        }
        let sub_to: Timestamp = "2026-01-01T10:00:00.500000100Z".parse().unwrap();
        let exact_to: Timestamp = post_ts.parse().unwrap();
        let sc_inc = Scope {
            from: post_h,
            to: sub_to,
            step_s: 60,
            edge: None,
        };
        assert_eq!(top(&store, "blocked", &sc_inc, 10).unwrap().items.len(), 1);
        assert_eq!(
            summary_with_truncation(&store, &Subject::Profile("p1".into()), &sc_inc, Vec::new())
                .unwrap()
                .0
                .queries,
            1
        );
        assert_eq!(
            trial_results(&store, "p1", "tb", &sc_inc, None, None)
                .unwrap()
                .total,
            1
        );

        let sc_exc = Scope {
            from: post_h,
            to: exact_to,
            step_s: 60,
            edge: None,
        };
        assert_eq!(top(&store, "blocked", &sc_exc, 10).unwrap().items.len(), 0);
        assert_eq!(
            summary_with_truncation(&store, &Subject::Profile("p1".into()), &sc_exc, Vec::new())
                .unwrap()
                .0
                .queries,
            0
        );
        assert_eq!(
            trial_results(&store, "p1", "tb", &sc_exc, None, None)
                .unwrap()
                .total,
            0
        );
    }

    #[test]
    fn summary_reports_truncation_when_legacy_neighbor_exceeds_partition_cap() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let to: Timestamp = "1969-12-31T23:59:59.500000Z".parse().unwrap();
        let from = to - SignedDuration::from_hours(73);
        let start_h = hour_start(&from);
        // Create all 74 in-range hourly files plus the 75th T00 legacy neighbour.
        for i in 0..=SUMMARY_MAX_PARTITIONS {
            let h = start_h + SignedDuration::from_hours(i as i64);
            let _ = store.open(&h, true).unwrap().unwrap();
        }
        let scope = Scope {
            from,
            to,
            step_s: 3600,
            edge: None,
        };
        assert_eq!(scope.secs(), (SUMMARY_MAX_PARTITIONS as i64 - 1) * 3600);
        let (_, _, truncated) =
            summary_with_truncation(&store, &Subject::Profile("p1".into()), &scope, Vec::new()).unwrap();
        assert!(
            truncated,
            "73h pre-epoch range plus T00 legacy neighbour (75 partitions > 74) must report truncation"
        );
    }
}
