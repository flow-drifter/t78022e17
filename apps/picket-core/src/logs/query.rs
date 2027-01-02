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
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result};
use base64::Engine;
use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::attribution::{Attribution, Match, MatchRole};
use super::partition::{LogStore, Partition, hour_start};
use super::protection::is_mac_key;
use super::record::{self, Rec};

/// Records one search page holds at most.
pub const MAX_LIMIT: usize = 500;
/// Devices `GET devices` lists at most, and addresses per device.
pub const MAX_DEVICES: usize = 5000;
const MAX_ADDRESSES: usize = 32;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// One query record as the log search returns it.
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
    /// The device's MAC, else null.
    pub device: Option<String>,
    pub profile: Option<String>,
    /// How the edge chose `profile`:
    /// `network_profile`, `group_profile`, `groups_include_network`, `device_tag`,
    /// `routed_network`, `named_network`, `named_group` or `named_tag`; null when not recorded
    /// (a record without a profile).
    pub selected: Option<String>,
    /// Why the edge refused to choose a profile (`network_unassigned`,
    /// `group_conflict`, `tag_conflict`, `device_untagged`, `pending_adoption`,
    /// `adoption_unknown`, `unknown_network`, `unresolved_identity`, `assignment_expired`,
    /// `assignment_missing`, `named_not_permitted`); null otherwise.
    pub refusal: Option<String>,
    /// The link-layer address the edge saw for the source on its ingress link.
    pub mac: Option<String>,
    /// The UniFi network (its controller id) the query arrived from.
    pub network: Option<String>,
    /// The UniFi assignment (its id) the profile was chosen under: the exact revision replay
    /// reads.
    pub assignment: Option<String>,
    /// The device's edge-scoped stable key (`mac:…` or `addr:…`): limits,
    /// temporary allows and alert grouping use it.
    pub device_key: Option<String>,
    /// The `$ctag` value rules saw: the profile's. Null without a profile.
    pub ctag: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    /// `allow`, `block`, `rewrite`, `refused` or `servfail`.
    pub decision: String,
    /// What decided.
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
    /// Core's check of unchecked cold lookups: `ok`, `missed`, `refused_listed` or `unavailable`.
    pub cold_check: Option<String>,
    /// Only the preview is known: core doesn't hold the answer whole.
    pub incomplete: bool,
    /// True when the edge captured this query solely because it matched an active trial while the
    /// profile's `query_log` did not keep ordinary allowed queries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trial_only: bool,
    /// Trial bundle ids that matched this query.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trial_bundles: Vec<String>,
    /// Recorded lookup results for the `lookup_provider` filter on `GET logs`; omitted otherwise
    /// and when the record has no lookup entry for any provider the filter names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_lookups: Vec<LookupView>,
    /// True when the edge retained a request trace for this query. Background lookup activity is
    /// only linked to queries that kept a trace.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_trace: bool,
    /// True when at least one inline lookup (`before_answer`) ran or decided this query.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_inline_lookups: bool,
    /// True when at least one recorded background lookup trace (`after_answer`) is linked to this
    /// query.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_background_lookups: bool,
    /// Recorded background lookup spans for the `lookup_provider` filter on `GET logs`; omitted
    /// otherwise and when this record has no background lookup trace for any provider the filter names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_async_lookups: Vec<crate::lookups::waterfall::AsyncLookup>,
}

fn parse_json(s: &Option<String>) -> Option<Json> {
    s.as_deref().and_then(|s| serde_json::from_str(s).ok())
}

/// The API shape of a record.
pub fn record_view(r: &Rec) -> LogRecord {
    record_with_timings(r, parse_json(&r.timings_json))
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
        refusal: r.refusal.clone(),
        mac: r.mac.clone(),
        network: r.network.clone(),
        assignment: r.assignment.clone(),
        device_key: r.device_key.clone(),
        ctag: r.profile.as_deref().map(picket_api::unifi::profile_ctag),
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
        trial_only: r.trial_only,
        trial_bundles: {
            let mut out = Vec::new();
            for t in &r.trials {
                if !out.contains(&t.bundle) {
                    out.push(t.bundle.clone());
                }
            }
            out
        },
        provider_lookups: Vec::new(),
        has_trace: r.has_trace,
        has_inline_lookups: has_inline_lookup(r),
        has_background_lookups: false,
        provider_async_lookups: Vec::new(),
    }
}

fn has_inline_lookup(r: &Rec) -> bool {
    if r.reason.as_ref().is_some_and(|x| x.provider.is_some()) {
        return true;
    }
    r.lookups_json
        .as_deref()
        .is_some_and(|s| serde_json::from_str::<Vec<serde::de::IgnoredAny>>(s).is_ok_and(|v| !v.is_empty()))
}

fn attach_would_block_trials(p: &Partition, items: &mut [LogRecord]) -> Result<()> {
    if items.is_empty() || !p.has_table("would_blocks") {
        return Ok(());
    }
    let mut st = p.conn.prepare_cached(
        "SELECT bundle_id FROM would_blocks WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3 ORDER BY bundle_id",
    )?;
    for item in items {
        let rows = st.query_map(params![item.edge, item.boot, item.seq], |r| r.get::<_, String>(0))?;
        for row in rows {
            let b = row?;
            if !item.trial_bundles.contains(&b) {
                item.trial_bundles.push(b);
            }
        }
    }
    Ok(())
}

/// A page of records.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogPage {
    pub items: Vec<LogRecord>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
}

/// `GET logs/export`: the file.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct LogExport {
    pub exported_at: String,
    /// The filters, as asked for.
    #[serde(serialize_with = "set_filters")]
    pub filter: LogFilters,
    pub totals: LogTotals,
    /// Always false: a file that can't hold every record isn't finished.
    pub truncated: bool,
    /// Every record the filters match, newest first.
    pub items: Vec<LogRecord>,
    /// How many of `items` in the range of `totals` came in after it was counted. Left out when none did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub late: Option<u64>,
}

/// `filters` as they are read: without blanks around them, and without those left out or of blanks only.
fn set_filters<S: serde::Serializer>(filters: &LogFilters, out: S) -> Result<S::Ok, S::Error> {
    let mut all = serde_json::to_value(filters).map_err(serde::ser::Error::custom)?;
    if let Some(all) = all.as_object_mut() {
        all.retain(|_, v| {
            let read = v.as_str().map_or("", str::trim).to_owned();
            *v = serde_json::Value::from(read);
            *v != ""
        });
    }
    all.serialize(out)
}

/// A decision value accepted by query-log filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogDecision {
    Allow,
    Block,
    Rewrite,
    Refused,
    Servfail,
}

impl LogDecision {
    const ALL: [Self; 5] = [
        Self::Allow,
        Self::Block,
        Self::Rewrite,
        Self::Refused,
        Self::Servfail,
    ];

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "block" => Some(Self::Block),
            "rewrite" => Some(Self::Rewrite),
            "refused" => Some(Self::Refused),
            "servfail" => Some(Self::Servfail),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::Rewrite => "rewrite",
            Self::Refused => "refused",
            Self::Servfail => "servfail",
        }
    }
}

/// Parse a comma-separated list of decision tokens, preserving order and dropping duplicates.
fn parse_decisions(raw: Option<&str>) -> Result<Vec<LogDecision>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let Some(decision) = LogDecision::parse(part) else {
            return Err(bad("decision: allow, block, rewrite, refused or servfail"));
        };
        if !out.contains(&decision) {
            out.push(decision);
        }
    }
    Ok(out)
}

/// The longest values the query-log filters take.
const MAX_EDGE_ID: usize = 256;
const MAX_SOURCE_ADDR: usize = 64;
const MAX_QNAME: usize = 253;
/// Of a profile, bundle or lookup provider id.
pub const MAX_ID: usize = 128;
const MAX_DEVICE: usize = 256;
/// The most values `profile`, `device`, `network` and `lookup_provider` take each; their descriptions state it.
const MAX_VALUES: usize = 32;
/// The longest comma-separated list of ids.
const MAX_IDS: usize = MAX_VALUES * (MAX_ID + 1) - 1;

/// The filters of `GET logs`, `GET logs/totals` and `GET logs/export`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct LogFilters {
    /// Oldest event time (RFC 3339); default the retention window's start.
    #[schemars(extend("format" = "date-time"))]
    pub from: Option<String>,
    /// End of the range, exclusive (RFC 3339); default now. After `from` (else 400); 422
    /// `range_not_retained` when at or before the retention window's start.
    #[schemars(extend("format" = "date-time"))]
    pub to: Option<String>,
    /// An edge id (all or absent: every edge).
    #[schemars(length(max = MAX_EDGE_ID))]
    pub edge: Option<String>,
    /// The client's address.
    #[schemars(length(max = MAX_SOURCE_ADDR))]
    pub source_addr: Option<String>,
    /// Comma-separated controller's IDs of clients or UniFi devices, at most 32 (400 when no
    /// edge's controller lists one of them now): the records that name the MAC of any of them.
    /// `source_addr` finds the rest by their address.
    pub device: Option<String>,
    /// Exclude the controller's ID of a client or UniFi device (for example a gateway's own
    /// requests when viewing client traffic served by that gateway); not with `device`.
    pub exclude_device: Option<String>,
    /// A query name. An international one can be given as it is written; for a substring, whole
    /// labels of it.
    #[schemars(length(max = MAX_QNAME))]
    pub qname: Option<String>,
    /// How qname matches: exact, suffix (default: the name and every name below it) or
    /// substring.
    #[serde(rename = "match")]
    #[schemars(extend("enum" = ["exact", "suffix", "substring"]))]
    pub match_: Option<String>,
    /// Comma-separated decisions: allow, block, rewrite, refused or servfail.
    pub decision: Option<String>,
    /// Comma-separated profile ids, at most 32: the records of any of them.
    #[schemars(length(max = MAX_IDS))]
    pub profile: Option<String>,
    /// Comma-separated controller's IDs of UniFi networks, at most 32: the records of queries that
    /// arrived from any of them, as recorded. Without `edge`, on every gateway that uses the ID. One
    /// that no controller lists (any more) isn't refused.
    #[schemars(length(max = MAX_IDS))]
    pub network: Option<String>,
    /// The deciding bundle.
    #[schemars(length(max = MAX_ID))]
    pub bundle: Option<String>,
    /// The records a trial of this bundle counted (a would-block of it; with `profile=`, those
    /// profiles' trials): the queries behind a trial's figures.
    #[schemars(length(max = MAX_ID))]
    pub would_block: Option<String>,
    /// Comma-separated lookup provider ids, at most 32: the records decided by or checked against
    /// any of them (inline or background trace).
    #[schemars(length(max = MAX_IDS))]
    pub lookup_provider: Option<String>,
}

impl LogFilters {
    /// The device IDs of the `device` filter.
    pub(super) fn devices(&self) -> Result<Vec<String>> {
        list("device", &self.device, MAX_DEVICE)
    }

    /// The provider ids of the `lookup_provider` filter.
    pub(super) fn lookup_providers(&self) -> Result<Vec<String>> {
        list("lookup_provider", &self.lookup_provider, MAX_ID)
    }
}

/// `GET logs`: query log search.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct LogQuery {
    #[serde(flatten)]
    pub filters: LogFilters,
    /// The `next_cursor` of the previous page.
    #[schemars(length(min = 1))]
    pub cursor: Option<String>,
    /// Items per page (default 100, 1 to 500; else 400).
    #[schemars(range(min = 1, max = MAX_LIMIT))]
    pub limit: Option<usize>,
}

/// The filters of `GET logs`, read and checked once; `devices` are the MACs their IDs named. An
/// empty list filters nothing.
struct Filters {
    from: Timestamp,
    to: Timestamp,
    edge: Option<String>,
    source_addr: Option<String>,
    devices: Vec<String>,
    exclude_device: Option<String>,
    qname: Option<String>,
    mode: String,
    decisions: Vec<LogDecision>,
    profiles: Vec<String>,
    networks: Vec<String>,
    bundle: Option<String>,
    would_block: Option<String>,
    lookup_providers: Vec<String>,
}

/// Matching background lookup trace keys (`edge\x1fboot\x1fseq`) grouped by partition hour.
#[derive(Clone, Debug, Default)]
pub struct BgTraceIndex {
    by_hour: HashMap<Timestamp, Vec<String>>,
}

impl BgTraceIndex {
    fn keys_for(&self, hour: &Timestamp) -> Option<&[String]> {
        self.by_hour
            .get(hour)
            .filter(|v| !v.is_empty())
            .map(Vec::as_slice)
    }
}

fn has_bg_trace_row(core: &Connection, edge: &str, boot: &str, seq: i64) -> Result<bool> {
    let mut st = core.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM lookup_trace_queries WHERE edge = ?1 AND boot = ?2 AND seq = ?3)",
    )?;
    Ok(st.query_row(params![edge, boot, seq], |r| r.get(0))?)
}

/// Loads matching background lookup trace keys from `core.db` for `q`, grouped by partition hour.
/// Returns `Ok(None)` without a `lookup_provider` filter.
pub fn load_bg_traces(
    core: &Connection,
    q: &LogFilters,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<Option<BgTraceIndex>> {
    let f = Filters::of(q, retention, now)?;
    if f.lookup_providers.is_empty() {
        return Ok(None);
    }
    let sql_from = crate::util::ts(&hour_start(&f.from));
    let sql_to = crate::util::ts(&(f.to.checked_add(SignedDuration::from_secs(1)).unwrap_or(f.to)));
    let mut args: Vec<Box<dyn rusqlite::ToSql>> =
        vec![Box::new(sql_from), Box::new(sql_to), Box::new(f.edge.clone())];
    let providers = places(&f.lookup_providers, &mut args);
    let mut st = core.prepare(&format!(
        "SELECT DISTINCT query_ts, edge || char(31) || boot || char(31) || seq
         FROM lookup_trace_queries
         WHERE query_ts >= ?1 AND query_ts < ?2
           AND (?3 IS NULL OR edge = ?3)
           AND provider IN ({providers})"
    ))?;
    let mut by_hour: HashMap<Timestamp, Vec<String>> = HashMap::new();
    let mut rows = st.query(rusqlite::params_from_iter(args))?;
    while let Some(r) = rows.next()? {
        let ts_raw: String = r.get(0)?;
        let key: String = r.get(1)?;
        let Ok(ts) = picket_api::time::parse(&ts_raw) else {
            continue;
        };
        if ts < f.from || ts >= f.to {
            continue;
        }
        by_hour.entry(hour_start(&ts)).or_default().push(key);
    }
    for keys in by_hour.values_mut() {
        keys.sort_unstable();
        keys.dedup();
    }
    Ok(Some(BgTraceIndex { by_hour }))
}

/// Attaches recorded background lookup flags and, when `lookup_providers` are given, their
/// background waterfall spans to a page of log records.
pub fn enrich_page_async_lookups(
    core: &Connection,
    items: &mut [LogRecord],
    lookup_providers: &[String],
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    let mut has_bg_st = core.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM lookup_trace_queries WHERE edge = ?1 AND boot = ?2 AND seq = ?3)",
    )?;
    for item in items {
        if !item.has_trace {
            continue;
        }
        let has_bg: bool = has_bg_st.query_row(params![item.edge, item.boot, item.seq], |r| r.get(0))?;
        item.has_background_lookups = has_bg;
        if has_bg
            && !lookup_providers.is_empty()
            && let Some(wf) = crate::lookups::waterfall::best_effort(crate::lookups::waterfall::read(
                core, &item.edge, &item.boot, item.seq,
            ))
            .flatten()
        {
            item.provider_async_lookups = wf
                .spans
                .into_iter()
                .filter(|s| lookup_providers.contains(&s.provider))
                .collect();
        }
    }
    Ok(())
}

/// `name` as the log has names: in lowercase without the last dot, an international one in its
/// `xn--` form.
fn logged_name(name: &str) -> String {
    let name = name.trim_end_matches('.');
    if !name.is_ascii()
        && let Ok(n) = picket_rules::name::RuleName::parse(name)
    {
        return n.as_str().to_owned();
    }
    name.to_ascii_lowercase()
}

impl Filters {
    fn of(q: &LogFilters, retention: std::time::Duration, now: Timestamp) -> Result<Self> {
        let oldest = crate::util::window_start(now, retention);
        // Left out: the default; present: one of the values, never empty (#413).
        let mode = match q.match_.as_deref() {
            None => "suffix",
            Some(m @ ("exact" | "suffix" | "substring")) => m,
            Some(_) => return Err(bad("match: exact, suffix or substring")),
        }
        .to_string();
        let decisions = parse_decisions(q.decision.as_deref())?;
        let devices = q.devices()?;
        let exclude_device = short("exclude_device", &q.exclude_device, MAX_DEVICE)?;
        if !devices.is_empty() && exclude_device.is_some() {
            return Err(bad("send either device or exclude_device, not both"));
        }
        let from = time("from", &q.from)?;
        let f = Self {
            from: from.unwrap_or(oldest).max(oldest),
            to: time("to", &q.to)?.unwrap_or(now),
            edge: short("edge", &q.edge, MAX_EDGE_ID)?.filter(|e| e != "all"),
            source_addr: short("source_addr", &q.source_addr, MAX_SOURCE_ADDR)?,
            devices,
            exclude_device,
            qname: short("qname", &q.qname, MAX_QNAME)?.map(|n| logged_name(&n)),
            mode,
            decisions,
            profiles: list("profile", &q.profile, MAX_ID)?,
            networks: list("network", &q.network, MAX_ID)?,
            bundle: short("bundle", &q.bundle, MAX_ID)?,
            would_block: short("would_block", &q.would_block, MAX_ID)?,
            lookup_providers: q.lookup_providers()?,
        };
        // Half-open `[from, to)`: an explicit range must not be empty or reversed, and one that
        // ends at or before the oldest record kept has nothing to read (decision 0070, A-1).
        if from.is_some_and(|from| f.to <= from) {
            return Err(bad("from must be before to"));
        }
        if f.to <= oldest {
            return Err(anyhow::Error::new(RangeNotRetained(oldest)));
        }
        Ok(f)
    }

    /// What goes before the columns that match far more records than a few devices do: a gateway, a
    /// decision or a bundle. SQLite can take their index for narrower than the device index; a `+`
    /// leaves the column without its index.
    fn wide(&self, p: &super::partition::Partition) -> &'static str {
        if !self.devices.is_empty() && p.has_closed_index("device") {
            "+"
        } else {
            ""
        }
    }

    /// The `WHERE` clause of these filters on partition `p` and its arguments; `None` when no
    /// record of `p` can match (a would-block filter on a partition without would-blocks).
    fn clause(
        &self,
        p: &super::partition::Partition,
        hour: &Timestamp,
        bg: Option<&BgTraceIndex>,
    ) -> Option<(String, Vec<Box<dyn rusqlite::ToSql>>)> {
        if self.would_block.is_some() && !p.has_table("would_blocks") {
            return None;
        }
        // Half-open, as every range is (A-1): a record at `to` belongs to the next range.
        let mut clause = String::from("WHERE e.ts >= ?1 AND e.ts < ?2");
        if self.would_block.is_none() && p.has_column("events", "trial_only") {
            clause.push_str(" AND e.trial_only = 0");
        }
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![
            Box::new(crate::util::ts(&self.from)),
            Box::new(crate::util::ts(&self.to)),
        ];
        let mut add = |cond: &str, v: Box<dyn rusqlite::ToSql>, clause: &mut String| {
            args.push(v);
            clause.push_str(&cond.replace('?', &format!("?{}", args.len())));
        };
        let wide = self.wide(p);
        if let Some(e) = &self.edge {
            add(
                &format!(" AND {wide}e.edge_id = ?"),
                Box::new(e.clone()),
                &mut clause,
            );
        }
        if let Some(c) = &self.source_addr {
            add(" AND e.client_ip = ?", Box::new(c.clone()), &mut clause);
        }
        any_of("e.device", &self.devices, &mut add, &mut clause);
        if let Some(d) = &self.exclude_device {
            add(
                " AND (e.device IS NULL OR e.device != ?)",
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
        let decisions: Vec<String> = self.decisions.iter().map(|d| d.as_str().to_owned()).collect();
        any_of(&format!("{wide}e.decision"), &decisions, &mut add, &mut clause);
        any_of("e.profile", &self.profiles, &mut add, &mut clause);
        any_of("e.network", &self.networks, &mut add, &mut clause);
        if let Some(b) = &self.bundle {
            add(
                &format!(" AND {wide}e.bundle = ?"),
                Box::new(b.clone()),
                &mut clause,
            );
        }
        if let Some(b) = &self.would_block {
            add(
                " AND EXISTS (SELECT 1 FROM would_blocks w WHERE w.edge_id = e.edge_id AND w.boot = e.boot AND w.seq = e.seq AND w.bundle_id = ?)",
                Box::new(b.clone()),
                &mut clause,
            );
        }
        self.append_lookup_clause(p, hour, bg, &mut clause, &mut args);
        Some((clause, args))
    }

    /// Adds the condition that one of the lookup providers decided or checked the record, inline or
    /// in the background.
    fn append_lookup_clause(
        &self,
        p: &super::partition::Partition,
        hour: &Timestamp,
        bg: Option<&BgTraceIndex>,
        clause: &mut String,
        args: &mut Vec<Box<dyn rusqlite::ToSql>>,
    ) {
        if self.lookup_providers.is_empty() {
            return;
        }
        let ids = places(&self.lookup_providers, args);
        clause.push_str(&format!(" AND (({}) OR {}", decided_by(&ids), checked_by(&ids)));
        if let Some(keys) = bg.and_then(|idx| idx.keys_for(hour))
            && let Ok(keys) = serde_json::to_string(keys)
        {
            args.push(Box::new(keys));
            clause.push_str(&format!(
                " OR ({} AND (e.edge_id || char(31) || e.boot || char(31) || e.seq) IN (SELECT value FROM json_each(?{})))",
                record::trace_present_sql(p, "events"),
                args.len()
            ));
        }
        clause.push(')');
    }
}

/// The names, devices and profiles with the most of the records counted (top 10 for names and
/// devices, up to 100 for profiles).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct MostOf {
    pub names: Vec<TopItem>,
    /// By the records that were blocked.
    pub blocked_names: Vec<TopItem>,
    /// By the device's MAC, else the source address.
    pub devices: Vec<TopItem>,
    /// Up to 100 profiles with the most queries (omitting records with no profile).
    pub profiles: Vec<TopItem>,
}

/// `GET logs/totals`: how many records the filters match, by decision and over time.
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
    /// The records of each decision in steps of `step_s`: at most about a hundred.
    pub over_time: Vec<crate::metrics::query::Line>,
    pub step_s: i64,
    /// Null unless asked for (`most`).
    pub most: Option<MostOf>,
    /// The records that the lookup provider blocked, also where it didn't answer and
    /// `fail_mode: closed` blocked the name. A record it checked that something else blocked isn't
    /// one. Null unless `lookup_provider` names exactly one.
    pub blocked_by_lookup: Option<u64>,
}

/// `GET logs/totals`: the filters of `GET logs`, without paging.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct LogTotalsQuery {
    #[serde(flatten)]
    pub filters: LogFilters,
    /// Also the names and devices with the most of them.
    pub most: Option<bool>,
}

/// Hourly partitions `GET logs/totals` counts at most, newest first: as many as a summary reads,
/// so the default retention (72 h) is counted whole and a longer range is cut, with
/// `complete: false` (README §2 Bounded).
pub const TOTALS_MAX_PARTITIONS: usize = SUMMARY_MAX_PARTITIONS;
// The descriptions that state it say 74.
const _: () = assert!(TOTALS_MAX_PARTITIONS == 74);

/// The totals of the records `q` matches, over the newest
/// [`TOTALS_MAX_PARTITIONS`] partitions of the range.
pub fn totals(
    store: &LogStore,
    q: &LogFilters,
    most: bool,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<LogTotals> {
    totals_with_bg(store, q, most, retention, now, None)
}

/// [`totals`] using a pre-loaded background trace index so callers do not hold a `core.db` reader
/// while scanning hourly log partitions.
pub fn totals_with_bg(
    store: &LogStore,
    q: &LogFilters,
    most: bool,
    retention: std::time::Duration,
    now: Timestamp,
    bg: Option<&BgTraceIndex>,
) -> Result<LogTotals> {
    let f = Filters::of(q, retention, now)?;
    let mut by: BTreeMap<String, u64> = LogDecision::ALL
        .into_iter()
        .map(|d| (d.as_str().to_string(), 0))
        .collect();
    let mut total = 0u64;
    // An hour starting at `to` holds no record of the range: it takes no partition's place.
    let hours: Vec<Timestamp> = partitions_between(store, f.from, f.to)?
        .into_iter()
        .filter(|h| *h < f.to)
        .collect();
    let complete = hours.len() <= TOTALS_MAX_PARTITIONS;
    // Newest first: the last one counted is where counting begins.
    let from = match hours.get(TOTALS_MAX_PARTITIONS - 1) {
        Some(oldest) if !complete => f.from.max(*oldest),
        _ => f.from,
    };
    // A third of the points a line chart has: each is drawn as a bar.
    let secs = f.to.as_second() - from.as_second();
    let step_s = crate::web::range::step_for(secs.saturating_mul(3), 60);
    let mut steps: BTreeMap<(String, i64), u64> = BTreeMap::new();
    let provider = match f.lookup_providers.as_slice() {
        [one] => Some(one),
        _ => None,
    };
    let mut blocked_by_lookup = provider.map(|_| 0u64);
    let tmp = if most {
        Some([agg_table()?, agg_table()?, agg_table()?, agg_table()?])
    } else {
        None
    };
    for hour in hours.into_iter().take(TOTALS_MAX_PARTITIONS) {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let Some((clause, args)) = f.clause(&p, &hour, bg) else {
            continue;
        };
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let mut counted = refs.clone();
        let by_lookup = match &provider {
            Some(id) => {
                counted.push(id);
                let decided = decided_by(&format!("?{}", counted.len()));
                format!("count(CASE WHEN e.decision = 'block' AND {decided} THEN 1 END)")
            }
            None => "0".into(),
        };
        // Not `AS step`: GROUP BY would take the column of that name, the rule step.
        let mut st = p.conn.prepare(&format!(
            "SELECT e.decision, count(*), CAST(strftime('%s', substr(e.ts, 1, 19)) AS INTEGER) / {step_s} AS time_step, {by_lookup}
             FROM events e {clause} GROUP BY e.decision, time_step"
        ))?;
        let mut rows = st.query(counted.as_slice())?;
        while let Some(r) = rows.next()? {
            let d: Option<String> = r.get(0)?;
            let n = crate::util::nonneg(r.get(1)?);
            total += n;
            if let Some(blocked) = &mut blocked_by_lookup {
                *blocked += crate::util::nonneg(r.get(3)?);
            }
            if let Some(d) = d {
                *by.entry(d.clone()).or_default() += n;
                *steps.entry((d, r.get(2)?)).or_default() += n;
            }
        }
        if let Some([names, blocked, devices, profiles]) = &tmp {
            count_into(names, &p, &clause, &refs, "qname")?;
            count_into(
                blocked,
                &p,
                &format!("{clause}{}", blocked_only(&f, &p)),
                &refs,
                "qname",
            )?;
            count_into(devices, &p, &clause, &refs, "coalesce(device, client_ip)")?;
            count_into(
                profiles,
                &p,
                &format!("{clause} AND e.profile IS NOT NULL AND e.profile != ''"),
                &refs,
                "profile",
            )?;
        }
    }
    let span = from.as_second() / step_s..=f.to.as_second() / step_s;
    let over_time = by
        .keys()
        .map(|d| crate::metrics::query::Line {
            overall: None,
            name: "decisions".into(),
            labels: crate::metrics::labels("", &[("decision", d)]),
            edge: q.edge.clone().filter(|e| e != "all"),
            points: span
                .clone()
                .map(|i| {
                    let n = steps.get(&(d.clone(), i)).copied().unwrap_or(0);
                    (i * step_s, Some(n as f64))
                })
                .collect(),
        })
        .collect();
    let most = match &tmp {
        Some([names, blocked, devices, profiles]) => Some(MostOf {
            names: agg_top(names, TOP_DEFAULT)?,
            blocked_names: agg_top(blocked, TOP_DEFAULT)?,
            devices: agg_top(devices, TOP_DEFAULT)?,
            profiles: agg_top(profiles, TOP_MAX)?,
        }),
        None => None,
    };
    Ok(LogTotals {
        total,
        by_decision: by,
        complete,
        from: crate::util::ts(&from),
        to: crate::util::ts(&f.to),
        over_time,
        step_s,
        most,
        blocked_by_lookup,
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

/// A range that ends at or before the oldest record the log keeps (`422 range_not_retained`,
/// with that instant).
#[derive(Debug, thiserror::Error)]
#[error("the range ends before the oldest record the query log keeps")]
pub struct RangeNotRetained(pub Timestamp);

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

/// The values of a comma-separated filter, each once; none when it is left out or empty.
fn list(field: &str, v: &Option<String>, max: usize) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let Some(raw) = v.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(out);
    };
    if raw.split(',').count() > MAX_VALUES {
        return Err(bad(format!("{field}: at most {MAX_VALUES} values")));
    }
    for part in raw.split(',') {
        let Some(value) = short(field, &Some(part.to_owned()), max)? else {
            return Err(bad(format!("{field}: an empty value in the list")));
        };
        if !out.contains(&value) {
            out.push(value);
        }
    }
    Ok(out)
}

/// The condition that narrows what `f` matches in `p` to the blocked records.
fn blocked_only(f: &Filters, p: &Partition) -> String {
    format!(" AND {}e.decision = 'block'", f.wide(p))
}

/// The placeholders of `values`, which go to the end of `args`.
fn places(values: &[String], args: &mut Vec<Box<dyn rusqlite::ToSql>>) -> String {
    let mut places = Vec::new();
    for v in values {
        args.push(Box::new(v.clone()));
        places.push(format!("?{}", args.len()));
    }
    places.join(", ")
}

/// The condition that one of the lookup providers `ids` (placeholders) decided the record.
fn decided_by(ids: &str) -> String {
    let named = may_name("e.reason_json", ids);
    format!(
        "({named}) AND json_valid(e.reason_json) AND json_extract(e.reason_json, '$.provider') IN ({ids})"
    )
}

/// The condition that one of the lookup providers `ids` (placeholders) checked the record inline.
/// Reading each record's JSON would take most of the time of a totals request. So the text comes
/// first: whether it can have the ID at all, and whether the first check is the provider's, whose ID
/// is the first thing that Core writes of a check. An ID that JSON writes otherwise goes the long way.
fn checked_by(ids: &str) -> String {
    let first = each_id(ids, |id| {
        format!(
            "(instr(e.lookups_json, '[{{\"provider\":\"' || {id} || '\"') = 1 \
             AND instr({id}, '\\') = 0)"
        )
    });
    let named = may_name("e.lookups_json", ids);
    format!(
        "(({first}) AND json_valid(e.lookups_json)) \
         OR (({named}) AND json_valid(e.lookups_json) AND json_type(e.lookups_json) = 'array' \
             AND EXISTS (SELECT 1 FROM json_each(e.lookups_json) j WHERE json_extract(j.value, '$.provider') IN ({ids})))"
    )
}

/// The condition that the JSON text in `column` can name one of `ids` (placeholders): it has the ID as it is, or an
/// escape, which any character can be written with.
fn may_name(column: &str, ids: &str) -> String {
    let named = each_id(ids, |id| format!("instr({column}, {id}) > 0"));
    format!("{named} OR instr({column}, '\\') > 0")
}

/// `condition` of any of `ids` (placeholders).
fn each_id(ids: &str, condition: impl Fn(&str) -> String) -> String {
    ids.split(", ").map(condition).collect::<Vec<_>>().join(" OR ")
}

/// Adds the condition that `column` is one of `values`; none when there are none.
fn any_of(
    column: &str,
    values: &[String],
    add: &mut impl FnMut(&str, Box<dyn rusqlite::ToSql>, &mut String),
    clause: &mut String,
) {
    for (i, v) in values.iter().enumerate() {
        clause.push_str(&if i == 0 {
            format!(" AND {column} IN (")
        } else {
            ", ".into()
        });
        add("?", Box::new(v.clone()), clause);
    }
    if !values.is_empty() {
        clause.push(')');
    }
}

fn time(field: &str, v: &Option<String>) -> Result<Option<Timestamp>> {
    match v.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => match picket_api::time::parse(s) {
            Ok(t) => Ok(Some(t)),
            // A real time past the timestamp range (the UI's date picker can send
            // 9999-12-31T23:59:00.000Z): the range's end, as a bound it means the same.
            Err(picket_api::time::ParseError::OutOfRange) => Ok(Some(Timestamp::MAX)),
            Err(picket_api::time::ParseError::Invalid) => Err(bad(format!("{field}: an RFC 3339 time"))),
        },
    }
}

/// The partitions in `[from, to]`, newest first.
pub(crate) fn partitions_between(store: &LogStore, from: Timestamp, to: Timestamp) -> Result<Vec<Timestamp>> {
    let lo = hour_start(&from);
    let mut v: Vec<Timestamp> = store
        .list()?
        .into_iter()
        .map(|(h, _)| h)
        .filter(|h| *h >= lo && *h <= to)
        .collect();
    v.reverse();
    Ok(v)
}

/// The hours the log holds of the range of `q`, newest first.
pub fn hours(
    store: &LogStore,
    q: &LogFilters,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<Vec<Timestamp>> {
    let f = Filters::of(q, retention, now)?;
    partitions_between(store, f.from, f.to)
}

/// `GET logs`: the records matching `q`, newest first, a page at a time.
pub fn search(
    store: &LogStore,
    q: &LogQuery,
    retention: std::time::Duration,
    now: Timestamp,
) -> Result<LogPage> {
    search_with_bg(store, q, retention, now, None)
}

/// [`search`] using a pre-loaded background trace index so callers do not hold a `core.db` reader
/// while scanning hourly log partitions. Call [`enrich_page_async_lookups`] afterward to populate
/// background lookup flags and spans.
pub fn search_with_bg(
    store: &LogStore,
    q: &LogQuery,
    retention: std::time::Duration,
    now: Timestamp,
    bg: Option<&BgTraceIndex>,
) -> Result<LogPage> {
    // Checked as every UI API `limit` is (`web::api::limit_param`).
    let limit = match q.limit {
        None => 100,
        Some(n) if (1..=MAX_LIMIT).contains(&n) => n,
        Some(_) => return Err(bad(format!("limit: 1 to {MAX_LIMIT}"))),
    };
    let f = Filters::of(&q.filters, retention, now)?;
    let (from, to) = (f.from, f.to);
    let cursor: Option<Cursor> = match q.cursor.as_deref() {
        None => None,
        Some(c) => Some(
            crate::web::api::decode_cursor(c)
                .and_then(|s| serde_json::from_str(&s).ok())
                .ok_or_else(|| bad("cursor: the next_cursor of a previous page"))?,
        ),
    };
    let mut items: Vec<LogRecord> = Vec::new();
    let mut last: Option<Rec> = None;
    for hour in partitions_between(store, from, to)? {
        let hs = crate::util::ts(&hour);
        if let Some(c) = &cursor
            && hs > c.h
        {
            continue;
        }
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let Some((mut clause, mut args)) = f.clause(&p, &hour, bg) else {
            continue;
        };
        if let Some(c) = cursor.as_ref().filter(|c| c.h == hs) {
            args.push(Box::new(c.ts.clone()));
            let a = args.len();
            args.push(Box::new(c.e.clone()));
            args.push(Box::new(c.b.clone()));
            args.push(Box::new(c.s));
            clause.push_str(&format!(
                " AND (e.ts, e.edge_id, e.boot, e.seq) < (?{}, ?{}, ?{}, ?{})",
                a,
                a + 1,
                a + 2,
                a + 3
            ));
        }
        args.push(Box::new(limit - items.len() + 1));
        clause.push_str(&format!(
            " ORDER BY e.ts DESC, e.edge_id DESC, e.boot DESC, e.seq DESC LIMIT ?{}",
            args.len()
        ));
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let recs = record::load(&p, &clause, &refs)?;
        let start = items.len();
        let mut hit_limit = false;
        let mut cursor_rec: Option<Rec> = None;
        for r in recs {
            if items.len() >= limit {
                hit_limit = true;
                cursor_rec = Some(last.as_ref().unwrap_or(&r).clone());
                break;
            }
            let mut rec = record_view(&r);
            if !f.lookup_providers.is_empty() {
                rec.provider_lookups = lookups_of(&r)
                    .into_iter()
                    .filter(|l| f.lookup_providers.contains(&l.provider))
                    .collect();
            }
            items.push(rec);
            last = Some(r);
        }
        attach_would_block_trials(&p, &mut items[start..])?;
        if hit_limit && let Some(l) = cursor_rec {
            let c = Cursor {
                h: crate::util::ts(&hour_start(&l.time().unwrap_or(hour))),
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
    }
    Ok(LogPage {
        items,
        next_cursor: None,
    })
}

/// The reply a client got.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Reply {
    /// `response` (the reply the edge made), `tc` (cut to the header, question and OPT),
    /// `answer` (the referenced answer as the edge served it) or `preview` (only the logged
    /// preview is known).
    pub source: String,
    /// Only the preview is known (a reply the edge made whose `response` was left out for size,
    /// or a record whose answer core doesn't hold whole).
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
    /// The Extended DNS Errors (RFC 8914) the upstream gave with it, at most eight: what the upstream says,
    /// which Picket hasn't checked.
    pub errors: Vec<UpstreamError>,
    /// The upstream blocked the name: one of `errors` says so (code 15, 16 or 17), or the answer's addresses
    /// are only `0.0.0.0`, `::` or a block page address that an upstream has now, unsigned.
    pub blocked: bool,
}

/// An Extended DNS Error an upstream gave with its answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UpstreamError {
    pub code: u16,
    /// The code's registered name; null for one this release doesn't know.
    pub name: Option<String>,
    /// The upstream's own text, cut at 256 characters, with spaces for control characters; empty when it gave none.
    pub text: String,
}

/// One lookup on the record. Every field is always sent, null where it
/// has no value.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(transform = crate::web::openapi::sent_always)]
pub struct LookupView {
    pub provider: String,
    pub verdict: Option<String>,
    pub score: Option<f64>,
    pub reason: Option<String>,
    /// The module's detail of the answer, a small JSON object as logged, null when the lookup has
    /// none (a cache hit, a timeout, a module that gives none): the same value an alert's
    /// `details.providers[].detail` and an evidence copy's `lookups[].detail` hold. The UI renders
    /// it as text only.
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
    /// `complete`, `incomplete` or `unavailable`.
    pub state: String,
    /// Every match with its feed, text, line, format and role.
    pub matches: Vec<Match>,
    /// The ladder step and bundle replay found decisive.
    pub decisive: Option<(u8, String)>,
    /// `ok`, `mismatch`, `unverified` or `skipped`.
    pub self_check: String,
    /// Why the self-check isn't `ok`: for `mismatch`, the check that failed (`ladder`,
    /// `decision`, `stage`, `key`, `cold`); for `unverified`, the evidence missing
    /// (`cold_unavailable`, `cold_listing`, `cold_bound`, `no_key`); for `skipped`,
    /// `unavailable` or `partial`. Null when `ok`, and for attributions stored before it.
    pub self_check_reason: Option<String>,
    /// The versions or feed runs that are gone (state `unavailable`).
    pub unavailable: Vec<super::attribution::UnavailableView>,
    /// For a block: what a change to the deciding feed alone would have done to the recorded
    /// answer (`docs/decisions/0320-overblocks-seen-in-traffic.md`). Empty where none applies.
    pub comparisons: Vec<super::overblock::Comparison>,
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
    /// The reply the client got.
    pub response: Reply,
    pub would_blocks: Vec<WouldBlockView>,
    /// What the record was decided with and what changed since (A-17), typed, with whole ids.
    pub context: RecordContext,
    /// Its device and where it was at the record's time, from the UniFi topology core still
    /// keeps; null for a record without the evidence to place one.
    pub device_context: Option<crate::unifi::topology::DeviceContext>,
    /// The controller's ID of `device` now; null when none lists it. Filled by the API.
    pub device_id: Option<String>,
    /// Live temporary-allow eligibility and governing profiles for a blocked query record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary_allow: Option<crate::edges::grants::TemporaryAllowEligibility>,
}

/// How the edge chose the record's profile (A-4's `selected`).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct ProfileSelection {
    /// As `LogRecord.selected`; null when the record names no profile.
    pub reason: Option<String>,
    /// The listener the query came in on.
    pub listener: String,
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
    let since = changes_since(core, model, rec, &policy)?;
    Ok(RecordContext {
        profile_selection: ProfileSelection {
            reason: rec.selected.clone(),
            listener: rec.listener.clone(),
        },
        policy,
        since,
    })
}

fn changes_since(
    core: &Connection,
    model: &crate::config::Model,
    rec: &LogRecord,
    policy: &Policy,
) -> Result<SinceRecord> {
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
            for b in uses {
                let now = crate::compiler::store::published_head(core, b)?;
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
    Ok(since)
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

/// The Extended DNS Errors in `msg`, at most [`picket_wire::answer::MAX_EDE`].
fn upstream_errors(msg: &[u8]) -> Vec<UpstreamError> {
    use domain::base::opt::ExtendedError;
    let Some(opt) = domain::base::Message::from_octets(msg).ok().and_then(|m| m.opt()) else {
        return Vec::new();
    };
    opt.opt()
        .iter::<ExtendedError<&[u8]>>()
        .flatten()
        .take(picket_wire::answer::MAX_EDE)
        .map(|e| {
            let code = e.code().to_int();
            let text = e.text_slice().map(String::from_utf8_lossy).unwrap_or_default();
            let printable = |c: char| if c.is_control() { ' ' } else { c };
            UpstreamError {
                code,
                name: picket_wire::types::ede_code::name(code).map(str::to_string),
                text: text.chars().take(256).map(printable).collect(),
            }
        })
        .collect()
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
    let clamp = profile.map(|p| p.ttl).unwrap_or_default().capped(r.ttl_cap);
    let upstream: Option<picket_api::logs::UpstreamInfo> = r
        .upstream_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let stale_ttl = cfg
        .and_then(|c| c.cache.as_ref())
        .map(|c| c.stale_ttl_s)
        .unwrap_or(30)
        .min(r.ttl_cap.unwrap_or(u32::MAX));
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
                source: "answer".into(),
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
pub fn detail(
    store: &LogStore,
    core: &Connection,
    id: &str,
    now: jiff::Timestamp,
    block_page: &[std::net::IpAddr],
    held: impl FnOnce(&str) -> Option<crate::edges::grants::HeldPolicy>,
) -> Result<Option<LogDetail>> {
    let now_s = crate::util::ts(&now);
    let Some((hour, edge, boot, seq)) = record::parse_record_id(id) else {
        return Err(bad("id: a record id from the log search"));
    };
    let Some(p) = store.open(&hour, false)? else {
        return Ok(None);
    };
    let recs = record::load(
        &p,
        "WHERE e.edge_id = ?1 AND e.boot = ?2 AND e.seq = ?3",
        &[&edge, &boot, &seq],
    )?;
    let Some(r) = recs.into_iter().next() else {
        return Ok(None);
    };
    let attribution: Option<AttributionView> = if p.has_table("attribution") {
        p.conn
            .query_row(
                "SELECT matches_json, status FROM attribution WHERE edge_id = ?1 AND boot = ?2 AND seq = ?3",
                params![edge, boot, seq],
                |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(j, status)| {
                let a: Attribution = j.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
                AttributionView {
                    state: status,
                    matches: a.matches,
                    decisive: a.decisive,
                    self_check: a.self_check,
                    self_check_reason: a.self_check_reason,
                    unavailable: a.unavailable,
                    comparisons: a.comparisons,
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
            errors: upstream_errors(w),
            blocked: super::record::upstream_blocked(w, block_page),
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
    let us = parse_json(&r.timings_json);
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
        None
    };
    let trace = value
        .and_then(|v| picket_api::logs::RequestTrace::from_json(v, us.as_ref()?.get("total")?.as_u64()?));
    let mut record = record_with_timings(&r, us);
    for wb in &would_blocks {
        if !record.trial_bundles.contains(&wb.bundle) {
            record.trial_bundles.push(wb.bundle.clone());
        }
    }
    let facts = crate::unifi::topology::Facts::of(&r);
    let model = crate::config::store::load_model(core)?;
    let context = context(core, &model, &record, &r.versions_json)?;
    let device_context = if facts.recorded() {
        Some(crate::unifi::topology::context_at(core, &facts, &now_s)?)
    } else {
        None
    };
    let temporary_allow = if r.decision == "block" {
        let raw = crate::unifi::store::load_inputs_from(core)?;
        let inputs = crate::unifi::inputs_from_raw(raw, now);
        Some(crate::edges::grants::eligibility_for_record(
            core,
            &model,
            &inputs,
            &r,
            held(&r.edge).as_ref(),
        ))
    } else {
        None
    };
    let async_waterfall = if trace.is_some() {
        crate::lookups::waterfall::best_effort(crate::lookups::waterfall::read(core, &edge, &boot, seq))
            .flatten()
    } else {
        None
    };
    record.has_trace = r.has_trace;
    record.has_inline_lookups =
        !lookups.is_empty() || r.reason.as_ref().is_some_and(|x| x.provider.is_some());
    record.has_background_lookups = r.has_trace
        && (async_waterfall.as_ref().is_some_and(|w| !w.spans.is_empty())
            || has_bg_trace_row(core, &edge, &boot, seq)?);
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
        device_context,
        device_id: None,
        temporary_allow,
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
    /// In a list of devices: the controller's ID of the one with this MAC now, when there is one.
    /// Filled by the API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub count: i64,
    /// The bundle that decided most of its blocks (device and profile views).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
}

/// `GET top`.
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
        "CREATE TEMP TABLE agg(key TEXT NOT NULL, bundle TEXT NOT NULL, n INTEGER NOT NULL, blocks INTEGER NOT NULL,
           PRIMARY KEY (key, bundle)) WITHOUT ROWID;",
    )?;
    Ok(tmp)
}

/// Counts one partition's records of the scope into `tmp`'s `agg`.
fn aggregate_into(
    tmp: &Connection,
    p: &Partition,
    scope: &Scope,
    sql_where: &str,
    key_expr: &str,
    extra: &[&dyn rusqlite::ToSql],
) -> Result<()> {
    // The range is half-open: a record at `to` belongs to the next range.
    let mut clause = format!("WHERE ts >= ?1 AND ts < ?2 {sql_where}");
    if p.has_column("events", "trial_only") {
        clause.push_str(" AND trial_only = 0");
    }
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
    count_into(tmp, p, &clause, &args, key_expr)
}

/// Counts the records of one partition that `clause` keeps, and the blocks among them, by
/// `key_expr` and bundle (empty: none), and adds the counts to `tmp`'s `agg`.
fn count_into(
    tmp: &Connection,
    p: &Partition,
    clause: &str,
    args: &[&dyn rusqlite::ToSql],
    key_expr: &str,
) -> Result<()> {
    let bundle_col = if p.has_column("events", "bundle") {
        "coalesce(bundle, '')"
    } else {
        "''"
    };
    let sql = format!(
        "SELECT {key_expr} AS k, {bundle_col} AS b, count(*), sum(decision IS 'block') FROM events e {clause} GROUP BY k, b"
    );
    let mut st = p.conn.prepare(&sql)?;
    let mut rows = st.query(args)?;
    let mut ins = tmp.prepare_cached(
        "INSERT INTO agg(key, bundle, n, blocks) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key, bundle) DO UPDATE SET n = n + excluded.n, blocks = blocks + excluded.blocks",
    )?;
    while let Some(r) = rows.next()? {
        let k: Option<String> = r.get(0)?;
        let Some(k) = k else { continue };
        let b: String = r.get(1)?;
        let n: i64 = r.get(2)?;
        let blocks: i64 = r.get(3)?;
        ins.execute(params![k, b, n, blocks])?;
    }
    Ok(())
}

/// The top `limit` of `tmp`'s `agg`, each with the bundle that decided most of its blocks.
fn agg_top(tmp: &Connection, limit: usize) -> Result<Vec<TopItem>> {
    let mut st = tmp.prepare(
        "SELECT key, total, (SELECT bundle FROM agg a WHERE a.key = t.key AND bundle <> '' AND blocks > 0
                             ORDER BY blocks DESC, bundle LIMIT 1)
         FROM (SELECT key, sum(n) AS total FROM agg GROUP BY key ORDER BY total DESC, key LIMIT ?1) t
         ORDER BY total DESC, key",
    )?;
    let v = st
        .query_map([limit], |r| {
            Ok(TopItem {
                key: r.get(0)?,
                id: None,
                count: r.get(1)?,
                bundle: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(v)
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
    for hour in partitions_between(store, scope.from, scope.to)? {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        aggregate_into(&tmp, &p, scope, sql_where, key_expr, extra)?;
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

/// One device the edges have seen.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Device {
    /// The device's key in logs: its MAC, else its address.
    pub key: String,
    /// The controller's ID of it now, which addresses its page; null for an address-keyed
    /// device, or a MAC no edge's controller lists. Filled by the API.
    pub id: Option<String>,
    /// The key when it is a MAC; null for an address-keyed device.
    pub mac: Option<String>,
    /// The MACs core knows for it (lowercase): the key when it is a MAC; for an address-keyed
    /// device, the MAC most recently logged as the device of the address it was last seen with,
    /// by the edge that saw it (at most one, and only a hint: that address may be shared or
    /// reused, so it is never the device's `mac`).
    pub macs: Vec<String>,
    /// Addresses it was seen with (most recent first, at most 32).
    pub addresses: Vec<String>,
    /// PTR and DHCP host names: core doesn't learn them yet (null).
    pub ptr: Option<String>,
    pub dhcp_name: Option<String>,
    /// The edge that saw it last.
    pub edge: Option<String>,
    pub last_seen: Option<String>,
    /// Logged queries in the range (else the retention window).
    pub queries: i64,
    /// Of those, the blocked ones.
    pub blocked: i64,
    /// Both over time, with `activity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<DeviceActivity>,
}

/// A device's queries in each step of the list's `activity`, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DeviceActivity {
    pub queries: Vec<i64>,
    /// Of those, the blocked ones.
    pub blocked: Vec<i64>,
}

/// The steps of each listed device's `activity`.
#[derive(Clone, Copy, Debug, Serialize, JsonSchema)]
pub struct ActivitySteps {
    /// When the first step starts (Unix seconds): at or before the range's start.
    pub start: i64,
    pub step_s: i64,
    #[serde(skip)]
    len: usize,
}

impl ActivitySteps {
    /// At most about 24 steps over the range: of 5 or 15 minutes, or of whole hours.
    pub fn over(from: Timestamp, to: Timestamp) -> Self {
        const STEPS: [i64; 8] = [300, 900, 3600, 7200, 10_800, 21_600, 43_200, 86_400];
        // `to` isn't in the range, but what came in the same second before it is.
        let last = (to.as_microsecond() - 1).div_euclid(1_000_000);
        let from = from.as_second();
        let secs = last - from;
        let step_s = STEPS
            .into_iter()
            .find(|s| secs <= s * 24)
            .unwrap_or_else(|| 86_400 * (secs / (86_400 * 24) + 1));
        let start = from.div_euclid(step_s) * step_s;
        Self {
            start,
            step_s,
            len: usize::try_from((last - start).max(0) / step_s + 1).unwrap_or(1),
        }
    }

    /// Which step of its hour a record is in. Nothing for whole hours, as each hour is read by itself.
    fn within_hour(&self) -> Option<String> {
        (self.step_s < 3600).then(|| format!("CAST(substr(ts, 15, 2) AS INTEGER) * 60 / {}", self.step_s))
    }

    fn index(&self, hour: &Timestamp, within: i64) -> usize {
        let at = hour.as_second() + within * self.step_s;
        usize::try_from((at - self.start) / self.step_s)
            .unwrap_or(0)
            .min(self.len - 1)
    }
}

/// The filters of `GET devices` (UI need A-28).
#[derive(Clone, Debug, Default)]
pub struct DeviceFilter {
    /// The one device with this MAC (`GET devices/{id}`).
    pub mac: Option<String>,
    /// Part of the key or an address (case-insensitive).
    pub q: Option<String>,
    /// Devices whose records in the range name this profile.
    pub profile: Option<String>,
    /// Records of this edge only.
    pub edge: Option<String>,
    /// Split MAC-identified devices into one row per gateway instead of combining counts across gateways.
    pub per_edge: bool,
    /// Client devices only: leave out the records of this UniFi equipment.
    pub equipment: Option<Equipment>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    /// Also each device's queries over time.
    pub activity: Option<ActivitySteps>,
}

/// The UniFi equipment (gateways, switches and access points) the edges' controllers list, which
/// `GET devices?clients_only=true` leaves out.
#[derive(Clone, Debug, Default)]
pub struct Equipment {
    /// Each one's (edge, MAC), the MAC lowercase. Equipment is matched on the edge whose
    /// controller lists it: the same MAC behind another gateway is that network's device.
    pub macs: HashSet<(String, String)>,
    /// Edges with a controller whose inventory core hasn't read yet: their equipment can't be
    /// told from their clients.
    pub unread: HashSet<String>,
}

impl Equipment {
    fn lists(&self, edge: &str, key: &str) -> bool {
        is_mac_key(key) && self.macs.contains(&(edge.to_owned(), key.to_ascii_lowercase()))
    }
}

/// What [`devices`] found.
#[derive(Debug)]
pub struct DeviceScan {
    pub items: Vec<Device>,
    /// False when the scan stopped at its bound ([`MAX_DEVICES`]).
    pub complete: bool,
    /// With [`DeviceFilter::equipment`]: false when a listed device has records by MAC on an
    /// edge whose inventory core hasn't read, so it may be equipment. Else true.
    pub inventory_complete: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceList {
    pub items: Vec<Device>,
    pub next_cursor: Option<String>,
    /// Devices the filters match in all (before paging).
    pub total: u64,
    /// False when the scan stopped at its bound (5,000 devices): `total` is then at least.
    pub complete: bool,
    /// With `clients_only`: false when an edge with a UniFi controller whose inventory core hasn't
    /// read yet has records of a listed device by MAC, so that device may be equipment and `total`
    /// may count it. Null without `clients_only`.
    pub inventory_complete: Option<bool>,
    /// The range read, when one was asked for.
    pub range: Option<crate::web::range::RangeUsed>,
    /// With `activity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<ActivitySteps>,
}

/// The condition of a device read's records and its arguments.
fn device_clause(f: &DeviceFilter) -> (String, Vec<String>) {
    let mut clause = String::from("WHERE 1");
    let mut args: Vec<String> = Vec::new();
    if let (Some(a), Some(b)) = (f.from, f.to) {
        args.push(crate::util::ts(&a));
        args.push(crate::util::ts(&b));
        clause.push_str(" AND ts >= ?1 AND ts < ?2");
    }
    if let Some(e) = &f.edge {
        args.push(e.clone());
        clause.push_str(&format!(" AND edge_id = ?{}", args.len()));
    }
    if let Some(m) = &f.mac {
        args.push(m.clone());
        clause.push_str(&format!(" AND device = ?{}", args.len()));
    }
    (clause, args)
}

/// The buckets of the devices with a record in `hours` that names `profile`: `(None, mac)` for
/// MAC-identified devices when `per_edge` is false, and `(Some(edge_id), key)` when `per_edge` is
/// true or for address-keyed rows so overlapping private IPs across gateways stay distinct.
fn keys_with_profile(
    store: &LogStore,
    hours: &[Timestamp],
    clause: &str,
    mut args: Vec<String>,
    profile: &str,
    per_edge: bool,
    equipment: Option<&Equipment>,
) -> Result<HashSet<(Option<String>, String)>> {
    args.push(profile.to_owned());
    let mut keys = HashSet::new();
    for hour in hours {
        let Some(part) = store.open(hour, false)? else {
            continue;
        };
        let extra = if part.has_column("events", "trial_only") {
            " AND trial_only = 0"
        } else {
            ""
        };
        let sql = format!(
            "SELECT DISTINCT edge_id, coalesce(device, client_ip) FROM events {clause}{extra} AND profile = ?{}",
            args.len()
        );
        let mut st = part.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params_from_iter(&args), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        for row in rows {
            let (edge, Some(key)) = row? else { continue };
            if equipment.is_some_and(|e| e.lists(&edge, &key)) {
                continue;
            }
            let bucket = (
                if !per_edge && is_mac_key(&key) {
                    None
                } else {
                    Some(edge)
                },
                key,
            );
            keys.insert(bucket);
        }
    }
    Ok(keys)
}

/// One device's records of an hour at one address on one edge.
struct Sighting {
    addr: Option<String>,
    edge: String,
    last: String,
    queries: i64,
    blocked: i64,
    /// Of [`DeviceFilter::activity`].
    step: Option<usize>,
}

/// What the records read so far say of one device.
#[derive(Default)]
struct Seen {
    addrs: Vec<(String, String)>,
    edge: Option<String>,
    last: String,
    /// Its newest sighting's address (on `edge`, at `last`).
    last_addr: Option<String>,
    queries: i64,
    blocked: i64,
    /// Records by MAC on an edge whose inventory core hasn't read ([`Equipment::unread`]).
    unread: bool,
    activity: Option<DeviceActivity>,
}

impl Seen {
    fn over(steps: Option<ActivitySteps>) -> Self {
        Self {
            activity: steps.map(|s| DeviceActivity {
                queries: vec![0; s.len],
                blocked: vec![0; s.len],
            }),
            ..Self::default()
        }
    }

    fn add(&mut self, s: Sighting) {
        self.queries += s.queries;
        self.blocked += s.blocked;
        if let (Some(a), Some(i)) = (self.activity.as_mut(), s.step) {
            a.queries[i] += s.queries;
            a.blocked[i] += s.blocked;
        }
        if s.last > self.last {
            self.last.clone_from(&s.last);
            self.edge = Some(s.edge);
            self.last_addr.clone_from(&s.addr);
        }
        let Some(addr) = s.addr else { return };
        if let Some((_, last)) = self.addrs.iter_mut().find(|(x, _)| *x == addr) {
            if s.last > *last {
                *last = s.last;
            }
        } else if self.addrs.len() < MAX_ADDRESSES {
            self.addrs.push((addr, s.last));
        }
    }

    fn into_device(mut self, key: String, hints: &AddressMacs) -> Device {
        self.addrs
            .sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
        let mac = is_mac_key(&key).then(|| key.to_ascii_lowercase());
        // A hint only: the MAC last logged at its address by its edge.
        let hint = || hints.0.get(&(self.edge.clone()?, self.last_addr.clone()?));
        let macs = mac.clone().or_else(|| hint().map(|(m, _)| m.clone()));
        Device {
            blocked: self.blocked,
            macs: macs.into_iter().collect(),
            mac,
            addresses: self.addrs.into_iter().map(|(x, _)| x).collect(),
            ptr: None,
            dhcp_name: None,
            edge: self.edge,
            last_seen: (!self.last.is_empty()).then_some(self.last),
            queries: self.queries,
            activity: self.activity,
            key,
            id: None,
        }
    }
}

/// (edge, address) → (MAC, newest time) from MAC-keyed records, bounded like the devices.
#[derive(Default)]
struct AddressMacs(HashMap<(String, String), (String, String)>);

impl AddressMacs {
    fn note(&mut self, key: &str, s: &Sighting) {
        let Some(addr) = s.addr.as_ref().filter(|_| is_mac_key(key)) else {
            return;
        };
        let at = (s.edge.clone(), addr.clone());
        if !self.0.contains_key(&at) && self.0.len() >= MAX_DEVICES * MAX_ADDRESSES {
            return;
        }
        let e = self.0.entry(at).or_default();
        if e.0.is_empty() || s.last > e.1 {
            *e = (key.to_ascii_lowercase(), s.last.clone());
        }
    }
}

/// `GET devices`: the devices in the logged records of the retention window, with the MAC core
/// knows for each: its key, or for an address-keyed device the MAC last logged at its address by
/// its edge (an address on another edge is another network). That one is a hint and never the
/// device's `mac`: the address may be shared or reused.
pub fn devices(store: &LogStore, f: &DeviceFilter) -> Result<DeviceScan> {
    // Newest first, so the bounds below keep the most recent devices, addresses and hints.
    let hours: Vec<Timestamp> = match (f.from, f.to) {
        (Some(a), Some(b)) => partitions_between(store, a, b)?,
        _ => store.list()?.into_iter().rev().map(|(h, _)| h).collect(),
    };
    let (clause, args) = device_clause(f);
    // A profile filter keeps the devices with a record naming it (any record of theirs counts).
    let with_profile = match &f.profile {
        None => None,
        Some(p) => Some(keys_with_profile(
            store,
            &hours,
            &clause,
            args.clone(),
            p,
            f.per_edge,
            f.equipment.as_ref(),
        )?),
    };
    let mut complete = true;
    // Key MAC-identified devices by MAC alone (`edge = None`) by default, or by `(Some(edge), mac)`
    // when `per_edge` is set; address-keyed rows (`device IS NULL`) always key by
    // `(Some(edge), client_ip)` so overlapping private IPs across different gateways stay distinct.
    let mut seen: HashMap<(Option<String>, String), Seen> = HashMap::new();
    let mut hints = AddressMacs::default();
    let within_hour = f.activity.and_then(|a| a.within_hour());
    let (step, by_step) = match &within_hour {
        Some(step) => (step.as_str(), ", 7"),
        None => ("0", ""),
    };
    for hour in hours {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        let extra = if p.has_column("events", "trial_only") {
            " AND trial_only = 0"
        } else {
            ""
        };
        let mut st = p.conn.prepare(&format!(
            "SELECT coalesce(device, client_ip), client_ip, edge_id, max(ts), count(*),
                    sum(decision = 'block'), {step} FROM events {clause}{extra}
             GROUP BY coalesce(device, client_ip), client_ip, edge_id{by_step}
             ORDER BY max(ts) DESC, coalesce(device, client_ip), client_ip, edge_id"
        ))?;
        let rows = st.query_map(rusqlite::params_from_iter(&args), |r| {
            let sighting = Sighting {
                addr: r.get(1)?,
                edge: r.get(2)?,
                last: r.get(3)?,
                queries: r.get(4)?,
                blocked: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                step: match f.activity {
                    Some(a) => Some(a.index(&hour, r.get(6)?)),
                    None => None,
                },
            };
            Ok((r.get::<_, Option<String>>(0)?, sighting))
        })?;
        for row in rows {
            let (Some(key), s) = row? else { continue };
            let bucket = (
                if !f.per_edge && is_mac_key(&key) {
                    None
                } else {
                    Some(s.edge.clone())
                },
                key.clone(),
            );
            if with_profile.as_ref().is_some_and(|k| !k.contains(&bucket)) {
                continue;
            }
            // Equipment's records are left out by the edge they came from, before they give
            // address hints, are combined across edges or are counted against the bound.
            let unread = match &f.equipment {
                Some(e) if e.lists(&s.edge, &key) => continue,
                Some(e) => is_mac_key(&key) && e.unread.contains(&s.edge),
                None => false,
            };
            hints.note(&key, &s);
            if !seen.contains_key(&bucket) && seen.len() >= MAX_DEVICES {
                complete = false;
                continue;
            }
            let entry = seen.entry(bucket).or_insert_with(|| Seen::over(f.activity));
            entry.unread |= unread;
            entry.add(s);
        }
    }
    let mut items: Vec<(bool, Device)> = seen
        .into_iter()
        .map(|((_, key), s)| (s.unread, s.into_device(key, &hints)))
        .collect();
    if let Some(q) = f.q.as_deref().map(str::to_lowercase).filter(|q| !q.is_empty()) {
        items.retain(|(_, d)| {
            d.key.to_lowercase().contains(&q)
                || d.addresses.iter().any(|a| a.contains(&q))
                || d.macs.iter().any(|m| m.contains(&q))
        });
    }
    items.sort_by(|(_, a), (_, b)| {
        b.last_seen
            .cmp(&a.last_seen)
            .then(a.key.cmp(&b.key))
            .then(a.edge.cmp(&b.edge))
    });
    Ok(DeviceScan {
        inventory_complete: !items.iter().any(|(unread, _)| *unread),
        items: items.into_iter().map(|(_, d)| d).collect(),
        complete,
    })
}

/// The device with this MAC, from every record the log keeps, or `edge`'s: without counts or addresses when
/// none names it.
pub fn device(store: &LogStore, mac: &str, edge: Option<String>) -> Result<Device> {
    let f = DeviceFilter {
        mac: Some(mac.to_owned()),
        edge,
        ..Default::default()
    };
    let mut items = devices(store, &f)?.items;
    Ok(items
        .pop()
        .unwrap_or_else(|| Seen::default().into_device(mac.to_owned(), &AddressMacs::default())))
}

/// One temporary allow on a device: those in force at some time in the window, newest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AllowView {
    pub allow_id: String,
    pub target: String,
    pub kind: String,
    pub expires_at: Option<String>,
    pub ended_at: Option<String>,
    pub edge: String,
    /// The device it is for (its MAC, else null: then `source_addr` names it).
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
/// ids are ids, keys are MACs or addresses from decoded records).
const PAIR_SEP: char = '\u{1f}';

/// Reads the allows of `devices` (each matched against an allow's `device` and `client`, on its
/// edge or on any edge) in force since `from`.
fn allows_of(core: &Connection, devices: &[EdgeDevice], from: &str, now: &str) -> Result<Vec<AllowView>> {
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
                    now,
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
    /// The controller's ID of the device with this MAC now, when there is one. Filled by the API.
    pub id: Option<String>,
    pub queries: i64,
    pub blocked: i64,
}

/// `GET query-summary` (a view per device, and per profile for its devices).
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
    /// By its MAC.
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
pub fn summary_allows(
    core: &Connection,
    subject: &Subject,
    scope: &Scope,
    now: &str,
) -> Result<Vec<AllowView>> {
    match subject {
        Subject::Device(d) => allows_of(
            core,
            &[(scope.edge.clone(), d.clone())],
            &crate::util::ts(&scope.from),
            now,
        ),
        Subject::Profile(_) => Ok(Vec::new()),
    }
}

/// A profile's view's temporary allows (core.md §12: "per profile for its devices ... and
/// temporary allows"): those of the devices its records in the window name (by their device
/// key, `device` else `client`, as the summary counts them), each on the edge whose records name
/// it, from core.db after the partition scan ([`summary`] returns the devices).
pub fn profile_allows(
    core: &Connection,
    devices: &[EdgeDevice],
    scope: &Scope,
    now: &str,
) -> Result<Vec<AllowView>> {
    if devices.is_empty() {
        return Ok(Vec::new());
    }
    allows_of(core, devices, &crate::util::ts(&scope.from), now)
}

/// `GET query-summary` over the log partitions (no core.db connection: the temporary allows come
/// from [`summary_allows`], or for a profile from [`profile_allows`] with the devices this
/// returns beside the summary: every (edge, device key) its records in the window name, at most
/// [`MAX_DEVICES`]). Each partition of the window is opened once, at most
/// [`SUMMARY_MAX_PARTITIONS`], newest first; the last value is false when older ones were left out.
pub fn summary(
    store: &LogStore,
    subject: &Subject,
    scope: &Scope,
    temporary_allows: Vec<AllowView>,
) -> Result<(Summary, Vec<EdgeDevice>, bool)> {
    let (cond, val) = match subject {
        Subject::Device(d) => ("AND device = ?3", d.clone()),
        Subject::Profile(p) => ("AND profile = ?3", p.clone()),
    };
    let start = scope.from.as_second() / scope.step_s * scope.step_s;
    // Every bucket the half-open range intersects, through the one holding its last instant
    // before `to` at the microseconds records store: a short first bucket still leaves room for
    // the last, and an aligned `to` adds none.
    let step_us = scope.step_s.saturating_mul(1_000_000);
    let end = -(-scope.to.as_microsecond()).div_euclid(step_us) * scope.step_s;
    let steps = ((end - start) / scope.step_s).max(1);
    let mut per: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut queries = 0i64;
    let mut blocked = 0i64;
    let mut devices: HashMap<String, (i64, i64)> = HashMap::new();
    // The (edge, device key) pairs of a profile's records, for their allows.
    let mut seen_on: HashSet<(String, String)> = HashSet::new();
    let top_tmp = agg_table()?;
    let blocked_tmp = agg_table()?;
    let blocked_cond = format!("{cond} AND decision = 'block'");
    // An hour starting at `to` holds no record of the range: it takes no partition's place.
    let hours: Vec<Timestamp> = partitions_between(store, scope.from, scope.to)?
        .into_iter()
        .filter(|h| *h < scope.to)
        .collect();
    let complete = hours.len() <= SUMMARY_MAX_PARTITIONS;
    for hour in hours.into_iter().take(SUMMARY_MAX_PARTITIONS) {
        let Some(p) = store.open(&hour, false)? else {
            continue;
        };
        aggregate_into(&top_tmp, &p, scope, cond, "qname", &[&val])?;
        aggregate_into(&blocked_tmp, &p, scope, &blocked_cond, "qname", &[&val])?;
        let mut clause = format!("WHERE ts >= ?1 AND ts < ?2 {cond}");
        if p.has_column("events", "trial_only") {
            clause.push_str(" AND trial_only = 0");
        }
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
            queries += n;
            blocked += nb;
            let idx = b * scope.step_s - start;
            if idx >= 0 {
                let i = usize::try_from(idx / scope.step_s).unwrap_or(usize::MAX);
                let line = per
                    .entry(d)
                    .or_insert_with(|| vec![0.0; usize::try_from(steps).unwrap_or(1)]);
                if let Some(slot) = line.get_mut(i) {
                    *slot += n as f64;
                }
            }
            if let Some(dev) = dev
                && (devices.contains_key(&dev) || devices.len() < MAX_DEVICES)
            {
                if matches!(subject, Subject::Profile(_))
                    && let Some(edge) = edge
                    && seen_on.len() < MAX_DEVICES
                {
                    seen_on.insert((edge, dev.clone()));
                }
                let e = devices.entry(dev).or_insert((0, 0));
                e.0 += n;
                e.1 += nb;
            }
        }
    }
    let decisions = per
        .into_iter()
        .map(|(d, pts)| crate::metrics::query::Line {
            overall: None,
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
                id: None,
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
        complete,
    ))
}

/// One name a trial bundle would have blocked.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct TrialName {
    pub name: String,
    pub count: i64,
    /// The stage of its first hit (`query`, `cname`, `answer_ip`, `svcb_hint`, `svcb`).
    pub stage: Option<String>,
    /// The feeds and rules that matched, at most 32.
    pub matches: Vec<TrialRule>,
}

#[derive(Clone, Debug, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrialRule {
    pub feed: String,
    pub rule: String,
    pub role: MatchRole,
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
/// checked, so an empty result under `blocked_and_problems` doesn't say the
/// bundle would block nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TrialCoverage {
    /// The profile's `query_log` now: `all` (every query is logged), `blocked_and_problems` (blocks, rewrites,
    /// REFUSED, SERVFAIL, and allowed queries only when the upstream blocked the name with an Extended DNS
    /// Error or a null address, or after a lookup failure or an unchecked cold lookup: a selective subset of allowed traffic). `null`: no such
    /// profile (records already stored are still checked).
    pub query_log: Option<picket_api::edge_config::QueryLog>,
    /// Records of the profile in the range core hasn't checked against the bundle yet (A-19):
    /// not analysed yet, or waiting for the bundle's first build. Filled by the API.
    pub records_pending: i64,
    /// `complete` (every record of the range was checked), `pending` (`records_pending` wait or an
    /// edge has not yet published the trial), `partial` (at least one edge omitted the trial due
    /// to budget), or `unavailable` (the bundle has no build to check against). Filled by the API.
    pub state: String,
}

/// `GET trial-results` (Profiles → Trial bundles): would-blocks over the window, in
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
    /// What the check can't see, worded for the profile's query log.
    pub limits: Vec<String>,
    /// When the bundle last joined the profile's trial bundles, from the change journal (A-19):
    /// records from before were checked only if core had not checked them yet. Null when the
    /// journal doesn't say: it keeps `retention.short_term` (72 h by default), so a trial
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

/// Empty trial results for a window that does not overlap the trial's observation period.
pub fn empty_trial_results(log: Option<picket_api::edge_config::QueryLog>) -> TrialResults {
    TrialResults {
        total: 0,
        names: Vec::new(),
        devices: Vec::new(),
        complete: true,
        partial: Vec::new(),
        names_total: Some(0),
        devices_total: Some(0),
        unattributed: 0,
        coverage: TrialCoverage {
            query_log: log,
            records_pending: 0,
            state: "complete".into(),
        },
        limits: trial_limits(log),
        observing_since: None,
        range: None,
    }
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

/// Adds the rules of one stored would-block, up to [`TRIAL_RULES_PER_NAME`] in all.
fn add_trial_rules(rules: &mut std::collections::BTreeSet<TrialRule>, matches_json: Option<&str>) {
    if rules.len() >= TRIAL_RULES_PER_NAME {
        return;
    }
    let matches: Vec<Match> = matches_json
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    for m in matches {
        if rules.len() == TRIAL_RULES_PER_NAME {
            break;
        }
        rules.insert(TrialRule {
            feed: m.feed,
            rule: m.text,
            role: m.role,
        });
    }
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
        let from = crate::util::ts(&scope.from);
        let to = crate::util::ts(&scope.to);
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&from, &to, &profile, &bundle];
        let mut filter = String::from(
            " FROM would_blocks w
             JOIN events e ON e.edge_id = w.edge_id AND e.boot = w.boot AND e.seq = w.seq
             WHERE e.ts >= ?1 AND e.ts < ?2 AND e.profile = ?3 AND w.bundle_id = ?4",
        );
        if let Some(e) = &scope.edge {
            args.push(e);
            filter.push_str(&format!(" AND e.edge_id = ?{}", args.len()));
        }
        // One device's share, by its MAC.
        let dev_key = device.map(str::to_string);
        if let Some(d) = &dev_key {
            args.push(d);
            filter.push_str(&format!(" AND e.device = ?{}", args.len()));
        }
        // The whole hour's count, then a bounded pass for the names and devices.
        let in_hour: i64 = p
            .conn
            .query_row(&format!("SELECT count(*){filter}"), args.as_slice(), |r| r.get(0))?;
        total += in_hour;
        row_cap |= in_hour > caps.rows;
        // Ordered: the first row of a name gives its stage, whichever index SQLite reads by.
        let sql = format!(
            "SELECT e.qname, coalesce(e.device, e.client_ip), w.stage, w.matches_json{filter} ORDER BY e.rowid LIMIT {}",
            caps.rows
        );
        let mut st = p.conn.prepare(&sql)?;
        let mut rows = st.query(args.as_slice())?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let dev: Option<String> = r.get(1)?;
            let stage: Option<String> = r.get(2)?;
            let mj: Option<String> = r.get(3)?;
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
            add_trial_rules(&mut e.2, mj.as_deref());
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
            id: None,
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

/// The trial's limits, worded for the profile's query log.
fn trial_limits(log: Option<picket_api::edge_config::QueryLog>) -> Vec<String> {
    use picket_api::edge_config::QueryLog;
    let coverage = match log {
        Some(QueryLog::All) => {
            "Query log is All queries: every query is logged, so every query a trial takes is checked."
        }
        Some(QueryLog::BlockedAndProblems) => {
            "Query log is Blocked and problem queries: edges still record queries matching active trial bundles once the trial bundle is built and loaded, without logging unrelated allowed queries, and stop extra collection when the trial ends."
        }
        None => "No such profile: only records already stored are checked.",
    };
    vec![
        coverage.into(),
        "Results arrive after ingest and expire under ordinary query-log retention; queries checked before the bundle went on trial aren't checked again, so results cover only the time it has been on trial.".into(),
        "The ladder isn't replayed with the bundle added: a name response checks would still let through counts too, and before-answer lookups are approximated from the logged verdicts.".into(),
    ]
}

/// One sync lookup's result on an evidence copy, as the edge logged it.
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
    /// The module's detail: a small JSON object (ingest refuses anything else), or null.
    #[schemars(with = "Option<serde_json::Map<String, Json>>")]
    pub detail: Option<Json>,
}

/// One evidence copy (a full copy of a related log record, `response` included): the record as the
/// log search shows it, plus what the copy keeps beside it. The type of `EvidenceView.items`;
/// copies are served as stored (a copy made by an older release lacks the fields it didn't write).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceRecord {
    #[serde(flatten)]
    pub record: LogRecord,
    /// Each provider's verdict, reason and detail.
    pub lookups: Vec<EvidenceLookup>,
    /// The record's version block.
    pub versions: Option<Json>,
    /// The client's OPT, when it sent one (`{udp, pad}`).
    pub edns: Option<Json>,
    /// The reply the edge made (base64), when it logged one: captured as the edge sent it.
    pub response: Option<String>,
    /// `response` decoded (A-30), added when the copy is read.
    pub response_decoded: Option<DecodedMessage>,
    /// The controller's ID of `device` now; null when none lists it. Added when the copy is read.
    pub device_id: Option<String>,
}

/// `GET alerts/{id}/evidence?cursor&limit` (cursor pagination).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EvidenceView {
    /// One page of the copied records, newest stored first (by the order core stored them, not
    /// their event times: a backfill or an edge's late spool stores older records later, and
    /// they come first here; the next pages hold the copies stored before): each the whole logged
    /// record, as the log search shows it plus `lookups` (each provider's verdict, reason and detail),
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

/// All retained evidence of an alert, read in one point-in-time snapshot
/// (`GET alerts/{id}/evidence/export`).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AlertEvidenceSnapshot {
    /// Every retained copy, newest stored first (the same order as `GET alerts/{id}/evidence`),
    /// each with its exact captured fields including optional base64 `response` when captured.
    #[schemars(with = "Vec<EvidenceRecord>")]
    pub items: Vec<Json>,
    /// Copies the alert keeps in all in this snapshot (`items.len()`), separate from total
    /// occurrences (`alert.alert.count`).
    pub total: i64,
    /// A `wire_mismatch` alert's examples, each with its captured base64 wire.
    pub examples: Vec<WireExample>,
    /// Exact counts per client and per name; `client_other` and `name_other` hold the rest.
    pub counts: BTreeMap<String, BTreeMap<String, i64>>,
    /// More than 1,000 distinct clients or names: the breakdown is incomplete.
    pub incomplete: bool,
    /// Every upstream answer kept for this alert (base64), both referenced by copies and
    /// validator/crosscheck answers.
    pub answers: Vec<EvidenceAnswer>,
    /// What capture copies for this alert, if it keeps evidence.
    pub rule: Option<super::evidence::EvidenceRule>,
}

/// `GET alerts/{id}/evidence/export`: a point-in-time snapshot of an alert and all its retained
/// evidence.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AlertEvidenceExport {
    /// When core took the snapshot (UTC RFC 3339).
    pub exported_at: String,
    /// The alert, its history (with `history_dropped`) and device context as of this snapshot.
    /// `alert.alert.count` is the total occurrences, separate from `evidence.total` (retained copies).
    pub alert: crate::web::api::AlertDetail,
    /// Every retained evidence copy, answer, count, wire example and rule as of this snapshot.
    pub evidence: AlertEvidenceSnapshot,
}

fn wire_example_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<WireExample> {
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
}

fn load_examples(c: &Connection, id: i64, limit: usize) -> rusqlite::Result<Vec<WireExample>> {
    let mut st = c.prepare(&format!(
        "SELECT kind, record_json, wire, decoded_json, at FROM wire_examples WHERE alert_id = ?1 ORDER BY id LIMIT {limit}"
    ))?;
    let rows = st.query_map([id], wire_example_row)?;
    rows.collect()
}

type EvidenceCounts = BTreeMap<String, BTreeMap<String, i64>>;

fn load_counts(c: &Connection, id: i64) -> rusqlite::Result<(EvidenceCounts, bool)> {
    let mut counts = EvidenceCounts::new();
    let mut st = c.prepare(
        "SELECT kind, key, count FROM alert_evidence_counts WHERE alert_id = ?1 ORDER BY kind, key LIMIT 5000",
    )?;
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
    Ok((counts, incomplete))
}

fn load_rule(c: &Connection, id: i64) -> Result<Option<super::evidence::EvidenceRule>> {
    let raw: Option<String> = c
        .query_row(
            "SELECT rule_json FROM alert_evidence_rules WHERE alert_id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|s| serde_json::from_str(&s).with_context(|| format!("decode evidence rule for alert {id}")))
        .transpose()
}

/// Reads one page of alert `id`'s evidence (newest stored copies first, before `cursor`: the
/// `next_cursor` of the page before; at most `limit` copies); `None` when there is no such alert.
/// The examples, counts, rule and the answers no copy references come with the first page.
///
/// Pages go by the copies' ids, which only grow as records are ingested regardless of event time,
/// so a copy stored while the UI pages lands before its first page, never behind its cursor, and
/// refreshing needs only the first page. The page and `total` are read in one snapshot.
pub fn evidence(c: &Connection, id: i64, cursor: Option<&str>, limit: usize) -> Result<Option<EvidenceView>> {
    // One read transaction: every statement below sees the same snapshot (WAL).
    let tx = c.unchecked_transaction()?;
    let c: &Connection = &tx;
    let limit = limit.clamp(1, EVIDENCE_PAGE_MAX);
    let first = cursor.is_none();
    // The cursor: the last copy's id. Read before the alert, so a bad one is refused whether or
    // not the alert exists, as a bad `limit` is.
    let before: Option<i64> = match cursor {
        None => None,
        Some(c) => Some(
            crate::web::api::decode_cursor(c)
                .and_then(|k| k.parse::<i64>().ok())
                .ok_or_else(|| bad("bad cursor"))?,
        ),
    };
    let exists = c.prepare("SELECT 1 FROM alerts WHERE id = ?1")?.exists([id])?;
    if !exists {
        return Ok(None);
    }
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
    let examples = load_examples(c, id, 100)?;
    let (counts, incomplete) = load_counts(c, id)?;
    let mut st = c.prepare(
        "SELECT answer_id, source, wire FROM alert_evidence_answers
         WHERE alert_id = ?1 AND (source <> 'log' OR answer_id IN (SELECT value FROM json_each(?2)))
         ORDER BY answer_id LIMIT 2000",
    )?;
    let answers = st
        .query_map(params![id, referenced], answer_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let rule = load_rule(c, id)?;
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

/// Adds `device_id` to an evidence copy using an exact gateway+MAC match whenever `edge` is set.
pub(crate) fn set_copy_device_id(known: &crate::unifi::KnownDevices, item: &mut Json) {
    let text = |k: &str| item.get(k).and_then(Json::as_str);
    let id = known.id(text("edge"), text("device"));
    if let Some(o) = item.as_object_mut() {
        o.insert("device_id".into(), id.into());
    }
}

/// Streams a consistent point-in-time snapshot of alert `id` and all its retained evidence as JSON
/// matching [`AlertEvidenceExport`] inside one SQLite WAL read transaction.
///
/// Returns `Ok(None)` without calling `on_ready` when alert `id` does not exist. Calls `on_ready`
/// after establishing the WAL snapshot and loading the alert header, then streams `items`,
/// `examples`, `counts`, `answers` and `rule` directly to `out` one row at a time so memory stays
/// bounded regardless of evidence volume.
pub fn write_evidence_export<W: std::io::Write>(
    c: &Connection,
    id: i64,
    now_ts: impl FnOnce() -> String,
    known_in: impl FnOnce(&Connection) -> Result<std::sync::Arc<crate::unifi::KnownDevices>>,
    on_ready: impl FnOnce(),
    out: &mut W,
) -> Result<Option<()>> {
    let tx = c.unchecked_transaction()?;
    let c: &Connection = &tx;
    let (alert, history, history_dropped) = match crate::alerts::Alerts::get_in(c, id) {
        Ok(v) => v,
        Err(crate::error::CoreError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(anyhow::Error::from(e)),
    };
    let exported_at = now_ts();
    let device_context = crate::unifi::topology::load(c, id)?;
    let known = known_in(c)?;
    let device_id = {
        let text = |k: &str| alert.details.get(k).and_then(Json::as_str);
        let edge = text("edge").or(alert.edge.as_deref());
        known.id(edge, text("device"))
    };
    let detail = crate::web::api::AlertDetail {
        alert,
        history,
        history_dropped,
        device_context,
        device_id,
    };
    on_ready();
    out.write_all(b"{\"exported_at\":")?;
    serde_json::to_writer(&mut *out, &exported_at)?;
    out.write_all(b",\"alert\":")?;
    serde_json::to_writer(&mut *out, &detail)?;
    out.write_all(b",\"evidence\":{\"items\":[")?;
    let mut total: i64 = 0;
    {
        let mut st = c.prepare(
            "SELECT record_json FROM alert_evidence
             WHERE alert_id = ?1
             ORDER BY id DESC",
        )?;
        let mut rows = st.query([id])?;
        while let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            let item = serde_json::from_str::<Json>(&raw)
                .with_context(|| format!("decode evidence copy for alert {id}"))?;
            let mut item = with_decoded_response(item);
            set_copy_device_id(&known, &mut item);
            if total > 0 {
                out.write_all(b",")?;
            }
            serde_json::to_writer(&mut *out, &item)?;
            total += 1;
        }
    }
    out.write_all(b"],\"total\":")?;
    serde_json::to_writer(&mut *out, &total)?;
    out.write_all(b",\"examples\":[")?;
    {
        let mut st = c.prepare(
            "SELECT kind, record_json, wire, decoded_json, at
             FROM wire_examples WHERE alert_id = ?1 ORDER BY id",
        )?;
        let mut rows = st.query([id])?;
        let mut first = true;
        while let Some(row) = rows.next()? {
            let example = wire_example_row(row)?;
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, &example)?;
        }
    }
    let (counts, incomplete) = load_counts(c, id)?;
    out.write_all(b"],\"counts\":")?;
    serde_json::to_writer(&mut *out, &counts)?;
    out.write_all(b",\"incomplete\":")?;
    serde_json::to_writer(&mut *out, &incomplete)?;
    out.write_all(b",\"answers\":[")?;
    {
        let mut st = c.prepare(
            "SELECT answer_id, source, wire FROM alert_evidence_answers
             WHERE alert_id = ?1
             ORDER BY answer_id, source",
        )?;
        let mut rows = st.query([id])?;
        let mut first = true;
        while let Some(row) = rows.next()? {
            let ans = answer_row(row)?;
            if !first {
                out.write_all(b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, &ans)?;
        }
    }
    let rule = load_rule(c, id)?;
    tx.commit()?;
    out.write_all(b"],\"rule\":")?;
    serde_json::to_writer(&mut *out, &rule)?;
    out.write_all(b"}}")?;
    out.flush()?;
    Ok(Some(()))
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

    /// One would-block with more matches than fit stops at the limit too.
    #[test]
    fn a_name_keeps_at_most_its_limit_of_rules() {
        let row = |rules: std::ops::Range<usize>| {
            let matches: Vec<Match> = rules
                .map(|i| Match {
                    bundle: "b".into(),
                    feed: "f".into(),
                    text: format!("||r{i}.example^"),
                    line: None,
                    format: None,
                    role: MatchRole::WouldBlock,
                    by: None,
                    rule_type: "dns".into(),
                    stage: "query".into(),
                    value: "r.example".into(),
                    entry: 1,
                })
                .collect();
            serde_json::to_string(&matches).unwrap()
        };
        let mut rules = std::collections::BTreeSet::new();
        add_trial_rules(&mut rules, None);
        add_trial_rules(&mut rules, Some(&row(0..20)));
        assert_eq!(rules.len(), 20);
        add_trial_rules(&mut rules, Some(&row(0..60)));
        assert_eq!(rules.len(), TRIAL_RULES_PER_NAME);
        add_trial_rules(&mut rules, Some(&row(60..70)));
        assert_eq!(rules.len(), TRIAL_RULES_PER_NAME);
    }

    /// A name shows the stage of its first would-block stored, with and without the indexes a
    /// partition gets at its hour's close.
    #[test]
    fn trial_results_show_the_first_stage_whatever_the_indexes() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = Timestamp::now();
        let p = store.open(&hour_start(&now), true).unwrap().unwrap();
        // Stored in the other order than their keys'.
        for (boot, stage) in [("b2", "cname"), ("b1", "query")] {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, device) VALUES ('e', ?1, 1, ?2, 'p', 'a.example', 'd1')",
                    params![boot, crate::util::ts(&now)],
                )
                .unwrap();
            p.conn
                .execute(
                    "INSERT INTO would_blocks(edge_id, boot, seq, bundle_id, head_id, stage) VALUES ('e', ?1, 1, 't', 'h', ?2)",
                    [boot, stage],
                )
                .unwrap();
        }
        let scope = Scope {
            from: now - SignedDuration::from_mins(5),
            to: now + SignedDuration::from_mins(5),
            step_s: 60,
            edge: Some("e".into()),
        };
        let stage = || {
            let r = trial_results(&store, "p", "t", &scope, Some("d1"), None).unwrap();
            r.names[0].stage.clone()
        };
        assert_eq!(stage().as_deref(), Some("cname"));
        for column in crate::logs::partition::CLOSED_INDEXES {
            p.conn
                .execute_batch(&crate::logs::partition::closed_index(column))
                .unwrap();
        }
        assert_eq!(stage().as_deref(), Some("cname"));
    }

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

        // The limits describe how active trials record matches under restricted logging.
        use picket_api::edge_config::QueryLog;
        let blocked =
            trial_results(&store, "p", "t", &scope, None, Some(QueryLog::BlockedAndProblems)).unwrap();
        assert!(
            blocked.limits[0].contains("active trial bundles"),
            "{:?}",
            blocked.limits
        );
        assert_eq!(blocked.coverage.query_log, Some(QueryLog::BlockedAndProblems));
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    /// The points of `decision`'s line: `(step start, count)`.
    fn line(s: &Summary, decision: &str) -> Vec<(i64, f64)> {
        let l = s
            .decisions
            .iter()
            .find(|l| l.labels.get("decision").map(String::as_str) == Some(decision))
            .unwrap();
        l.points.iter().map(|(t, v)| (*t, v.unwrap())).collect()
    }

    /// #1517: a summary's chart holds every 30-second bucket its half-open range intersects, so
    /// its decision counts add up to the totals, the devices and the top lists; a record at `to`
    /// is in none of them, and an aligned `to` adds no bucket.
    #[test]
    fn summary_buckets_cover_the_half_open_range() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let base = hour_start(&Timestamp::now());
        let p = store.open(&base, true).unwrap().unwrap();
        let at = |ms: i64| base + SignedDuration::from_millis(ms);
        let rows: [(i64, i64, &str); 6] = [
            (1, 20_000, "allow"),
            (2, 25_000, "allow"),
            (3, 40_000, "block"),
            (4, 60_000, "allow"),
            (5, 64_500, "allow"),
            (6, 65_000, "block"),
        ];
        for (seq, ms, decision) in rows {
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, device, decision) VALUES ('e', 'b', ?1, ?2, 'p', ?3, 'd1', ?4)",
                    params![seq, crate::util::ts(&at(ms)), format!("n{seq}.example"), decision],
                )
                .unwrap();
        }
        drop(p);
        let b = base.as_second();
        let scope = |from: i64, to: i64| Scope {
            from: at(from),
            to: at(to),
            step_s: 30,
            edge: None,
        };
        let profile = Subject::Profile("p".into());
        let run = |sc: &Scope| summary(&store, &profile, sc, Vec::new()).unwrap().0;
        let sum = |s: &Summary| -> f64 {
            s.decisions
                .iter()
                .flat_map(|l| l.points.iter().filter_map(|(_, v)| *v))
                .sum()
        };

        // 00:00:20.5 (a start clipped mid-second, as retention clips it) to 00:01:05 spans three
        // buckets; the record at 00:01:05 is left out.
        let sc = scope(20_500, 65_000);
        let s = run(&sc);
        assert_eq!((s.queries, s.blocked), (4, 1));
        assert_eq!(line(&s, "allow"), [(b, 1.0), (b + 30, 0.0), (b + 60, 2.0)]);
        assert_eq!(line(&s, "block"), [(b, 0.0), (b + 30, 1.0), (b + 60, 0.0)]);
        assert_eq!(sum(&s), 4.0, "the chart adds up to the totals");
        assert_eq!(s.devices.len(), 1);
        assert_eq!((s.devices[0].queries, s.devices[0].blocked), (4, 1));
        let names: Vec<&str> = s.top.iter().map(|t| t.key.as_str()).collect();
        assert_eq!(names, ["n2.example", "n3.example", "n4.example", "n5.example"]);
        assert!(s.top.iter().all(|t| t.count == 1), "{:?}", s.top);
        let blocked: Vec<&str> = s.top_blocked.iter().map(|t| t.key.as_str()).collect();
        assert_eq!(blocked, ["n3.example"]);
        // `GET top` shares the counting and the range.
        assert_eq!(top_blocked(&store, &sc), ["n3.example"]);

        // An aligned end adds no bucket, and its record belongs to the next range.
        let s = run(&scope(0, 60_000));
        assert_eq!((s.queries, s.blocked), (3, 1));
        assert_eq!(line(&s, "allow"), [(b, 2.0), (b + 30, 0.0)]);
        assert_eq!(line(&s, "block"), [(b, 0.0), (b + 30, 1.0)]);
        assert_eq!(sum(&s), 3.0);

        // An end just past a boundary reaches into the next bucket.
        let s = run(&scope(0, 60_500));
        assert_eq!((s.queries, s.blocked), (4, 1));
        assert_eq!(line(&s, "allow"), [(b, 2.0), (b + 30, 0.0), (b + 60, 1.0)]);
        assert_eq!(sum(&s), 4.0);

        // The end is read at the microseconds records store: one past a boundary reaches into
        // the next bucket.
        let s = run(&Scope {
            to: at(60_000) + SignedDuration::from_micros(1),
            ..scope(0, 0)
        });
        assert_eq!((s.queries, s.blocked), (4, 1));
        assert_eq!(line(&s, "allow"), [(b, 2.0), (b + 30, 0.0), (b + 60, 1.0)]);

        // A device's summary counts the same records.
        let s = summary(&store, &Subject::Device("d1".into()), &sc, Vec::new())
            .unwrap()
            .0;
        assert_eq!((s.queries, s.blocked), (4, 1));
        assert_eq!(sum(&s), 4.0);

        // The next range starts at the record the first one left out.
        let sc = scope(65_000, 90_000);
        let s = run(&sc);
        assert_eq!((s.queries, s.blocked), (1, 1));
        assert_eq!(line(&s, "block"), [(b + 60, 1.0)]);
        assert_eq!(top_blocked(&store, &sc), ["n6.example"]);
    }

    /// The bundle of a top item decided most of its blocks over the whole range, not in one hour.
    #[test]
    fn a_top_items_bundle_has_the_most_blocks_of_all_hours() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let base = hour_start(&Timestamp::from_second(1_800_000_000).unwrap());
        for h in 0..6 {
            let hour = base + SignedDuration::from_hours(h);
            let p = store.open(&hour, true).unwrap().unwrap();
            // `steady` blocks 10 an hour, `burst` 50 in one; `pass` allows more than either blocks.
            let burst = if h == 3 { 50 } else { 0 };
            for (bundle, decision, n) in [
                (Some("steady"), "block", 10),
                (Some("burst"), "block", burst),
                (Some("pass"), "allow", 20),
                (None, "allow", 30),
            ] {
                for i in 0..n {
                    p.conn
                        .execute(
                            "INSERT INTO events(edge_id, boot, seq, ts, profile, qname, decision, bundle) VALUES ('e', ?1, ?2, ?3, 'p', 'a.example', ?4, ?5)",
                            params![format!("{bundle:?}"), i, crate::util::ts(&hour), decision, bundle],
                        )
                        .unwrap();
                }
            }
        }
        let scope = Scope {
            from: base,
            to: base + SignedDuration::from_hours(6),
            step_s: 3600,
            edge: None,
        };
        let s = summary(&store, &Subject::Profile("p".into()), &scope, Vec::new())
            .unwrap()
            .0;
        for (top, count) in [(&s.top, 410), (&s.top_blocked, 110)] {
            assert_eq!(top.len(), 1);
            assert_eq!((top[0].count, top[0].bundle.as_deref()), (count, Some("steady")));
        }
    }

    /// The names `GET top?kind=blocked` lists for `sc`.
    fn top_blocked(store: &LogStore, sc: &Scope) -> Vec<String> {
        top(store, "blocked", sc, TOP_MAX)
            .unwrap()
            .items
            .into_iter()
            .map(|t| t.key)
            .collect()
    }
}

#[cfg(test)]
mod totals_tests {
    use super::*;

    /// The first page of what `filters` match.
    fn search(
        store: &LogStore,
        filters: &LogFilters,
        retention: std::time::Duration,
        now: Timestamp,
    ) -> Result<LogPage> {
        let q = LogQuery {
            filters: filters.clone(),
            ..LogQuery::default()
        };
        super::search(store, &q, retention, now)
    }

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
        let q = |from: Timestamp, to: Timestamp| LogFilters {
            from: Some(crate::util::ts(&from)),
            to: Some(crate::util::ts(&to)),
            ..LogFilters::default()
        };
        let oldest = now - SignedDuration::from_hours(crate::util::sat_i64(hours));
        let t = totals(&store, &q(oldest, end), false, retention, end).unwrap();
        assert!(!t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        assert_eq!(t.by_decision["block"], t.total);
        let first = now - SignedDuration::from_hours(crate::util::sat_i64(TOTALS_MAX_PARTITIONS - 1));
        assert_eq!(t.from, crate::util::ts(&first), "where counting began");
        // Within the bound: whole.
        let t = totals(&store, &q(first, end), false, retention, end).unwrap();
        assert!(t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        assert_eq!(t.from, crate::util::ts(&first));
        // A partition that starts at the range's end takes no hour's place.
        let t = totals(
            &store,
            &q(first - SignedDuration::from_hours(1), now),
            true,
            retention,
            end,
        )
        .unwrap();
        assert!(t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        assert_eq!(t.from, crate::util::ts(&(first - SignedDuration::from_hours(1))));
        assert_eq!(
            t.most.unwrap().names[0].count,
            crate::util::sat_i64(TOTALS_MAX_PARTITIONS)
        );
        // One hour more is cut, and says so.
        let t = totals(
            &store,
            &q(first - SignedDuration::from_hours(2), now),
            false,
            retention,
            end,
        )
        .unwrap();
        assert!(!t.complete);
        assert_eq!(t.total, u64::try_from(TOTALS_MAX_PARTITIONS).unwrap());
        // A summary of the same ranges says the same.
        let whole = |hours: i64| {
            let scope = Scope {
                from: now - SignedDuration::from_hours(hours),
                to: now,
                step_s: 3600,
                edge: None,
            };
            summary(&store, &Subject::Profile("p".into()), &scope, Vec::new())
                .unwrap()
                .2
        };
        assert!(whole(74));
        assert!(!whole(75));
        // Half-open: a record at `to` is not counted, nor listed.
        let at = now + SignedDuration::from_mins(1);
        let t = totals(&store, &q(now, at), false, retention, end).unwrap();
        assert_eq!(t.total, 0);
        let page = search(&store, &q(now, at), retention, end).unwrap();
        assert!(page.items.is_empty());
        let t = totals(
            &store,
            &q(now, at + SignedDuration::from_micros(1)),
            false,
            retention,
            end,
        )
        .unwrap();
        assert_eq!(t.total, 1);
    }

    /// A range wholly before the retention window is refused as not retained (with the window's
    /// start), by the list and the totals alike, an exclusive end at that start included; a
    /// reversed or empty range is refused; a range that overlaps the window is read from its
    /// start; and no totals answer counts an inverted interval.
    #[test]
    fn ranges_outside_retention_are_refused_not_inverted() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let end = hour_start(&Timestamp::now()) + SignedDuration::from_mins(30);
        let retention = std::time::Duration::from_secs(3600);
        let oldest = end - SignedDuration::from_hours(1);
        // One record before the window, one in it.
        for (seq, at) in [
            (1, oldest - SignedDuration::from_mins(10)),
            (2, oldest + SignedDuration::from_mins(10)),
        ] {
            let p = store.open(&hour_start(&at), true).unwrap().unwrap();
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision) VALUES ('e', 'b', ?1, ?2, 'a.example', 'block')",
                    params![seq, crate::util::ts(&at)],
                )
                .unwrap();
        }
        let q = |from: Option<Timestamp>, to: Option<Timestamp>| LogFilters {
            from: from.map(|t| crate::util::ts(&t)),
            to: to.map(|t| crate::util::ts(&t)),
            ..LogFilters::default()
        };
        let mins = |m: i64| SignedDuration::from_mins(m);
        let not_retained = |q: &LogFilters| {
            let e = search(&store, q, retention, end).unwrap_err();
            let r = e
                .downcast_ref::<RangeNotRetained>()
                .expect("search: not retained");
            assert_eq!(r.0, oldest);
            let e = totals(&store, q, true, retention, end).unwrap_err();
            let r = e
                .downcast_ref::<RangeNotRetained>()
                .expect("totals: not retained");
            assert_eq!(r.0, oldest);
        };
        // Wholly before the window, ending at its start (exclusive), or `to` alone before it.
        not_retained(&q(Some(oldest - mins(30)), Some(oldest - mins(5))));
        not_retained(&q(Some(oldest - mins(30)), Some(oldest)));
        not_retained(&q(None, Some(oldest)));
        // A bad filter is refused first.
        let bad_filter = LogFilters {
            qname: Some("a".repeat(300)),
            ..q(Some(oldest - mins(30)), Some(oldest))
        };
        let e = totals(&store, &bad_filter, false, retention, end).unwrap_err();
        assert!(e.downcast_ref::<BadQuery>().is_some(), "{e}");
        // An international name is searched in the form the log has.
        for (typed, logged) in [
            ("München.de.", "xn--mnchen-3ya.de"),
            ("münchen", "xn--mnchen-3ya"),
            ("Ads.Example.", "ads.example"),
            ("not a name ü", "not a name ü"),
        ] {
            let q = LogFilters {
                qname: Some(typed.into()),
                ..q(None, None)
            };
            let f = Filters::of(&q, retention, end).unwrap();
            assert_eq!(f.qname.as_deref(), Some(logged));
        }
        // Reversed or empty: refused, whether before the window or in it.
        for (from, to) in [
            (Some(oldest - mins(5)), Some(oldest - mins(30))),
            (Some(end - mins(5)), Some(end - mins(30))),
            (Some(end - mins(5)), Some(end - mins(5))),
            (Some(end + mins(5)), None),
        ] {
            for e in [
                search(&store, &q(from, to), retention, end).unwrap_err(),
                totals(&store, &q(from, to), false, retention, end).unwrap_err(),
            ] {
                assert!(e.downcast_ref::<BadQuery>().is_some(), "{from:?}..{to:?}: {e}");
            }
        }
        // Ending just past the window's start: read from it, nothing before it counted.
        let just = q(
            Some(oldest - mins(30)),
            Some(oldest + SignedDuration::from_micros(1)),
        );
        let t = totals(&store, &just, false, retention, end).unwrap();
        assert_eq!((t.total, t.from.as_str()), (0, crate::util::ts(&oldest).as_str()));
        assert!(search(&store, &just, retention, end).unwrap().items.is_empty());
        // Partly before the window: from its start, the retained record only.
        let partial = q(Some(oldest - mins(30)), Some(end));
        let t = totals(&store, &partial, false, retention, end).unwrap();
        assert_eq!(
            (t.total, t.from.clone(), t.to.clone()),
            (1, crate::util::ts(&oldest), crate::util::ts(&end))
        );
        let seqs: Vec<i64> = search(&store, &partial, retention, end)
            .unwrap()
            .items
            .iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(seqs, vec![2]);
        // In the window with nothing in it: an empty answer, not a refusal.
        let empty = q(Some(end - mins(5)), Some(end));
        let t = totals(&store, &empty, false, retention, end).unwrap();
        assert_eq!(t.total, 0);
        assert!(search(&store, &empty, retention, end).unwrap().items.is_empty());
        // The default range: the window, to now.
        let t = totals(&store, &q(None, None), false, retention, end).unwrap();
        assert_eq!(
            (t.total, t.from.clone(), t.to.clone()),
            (1, crate::util::ts(&oldest), crate::util::ts(&end))
        );
        // No successful totals answer reports from after to.
        for t in [
            totals(&store, &just, false, retention, end).unwrap(),
            totals(&store, &partial, false, retention, end).unwrap(),
            totals(&store, &empty, false, retention, end).unwrap(),
        ] {
            let at = |s: &str| picket_api::time::parse(s).unwrap();
            assert!(at(&t.from) < at(&t.to), "{} .. {}", t.from, t.to);
        }
    }

    #[test]
    fn devices_isolates_overlapping_source_ips_across_edges() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = hour_start(&Timestamp::now());
        let p = store.open(&now, true).unwrap().unwrap();
        let t1 = crate::util::ts(&(now + SignedDuration::from_mins(1)));
        let t2 = crate::util::ts(&(now + SignedDuration::from_mins(2)));
        // Same private IPv4 on two different gateways with different profiles must stay distinct.
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, client_ip, profile, qname, decision)
                 VALUES ('edge-a', 'b1', 1, ?1, '192.168.1.50', 'kids', 'a.example', 'allow'),
                        ('edge-b', 'b1', 1, ?2, '192.168.1.50', 'default', 'b.example', 'block')",
                params![t1, t2],
            )
            .unwrap();
        let DeviceScan {
            items: all, complete, ..
        } = devices(&store, &DeviceFilter::default()).unwrap();
        assert!(complete);
        assert_eq!(
            all.len(),
            2,
            "overlapping IPs on distinct edges must not merge: {all:?}"
        );
        assert_eq!(all[0].edge.as_deref(), Some("edge-b"));
        assert_eq!(all[0].queries, 1);
        assert_eq!(all[0].blocked, 1);
        assert_eq!(all[1].edge.as_deref(), Some("edge-a"));
        assert_eq!(all[1].queries, 1);
        assert_eq!(all[1].blocked, 0);

        // Filtering by profile only returns the gateway whose IP used that profile.
        let kids = devices(
            &store,
            &DeviceFilter {
                profile: Some("kids".into()),
                ..DeviceFilter::default()
            },
        )
        .unwrap()
        .items;
        assert_eq!(kids.len(), 1, "profile filter must stay edge-isolated: {kids:?}");
        assert_eq!(kids[0].edge.as_deref(), Some("edge-a"));
    }

    /// With `equipment`, equipment's records don't count against the scan's bound: the bound
    /// holds as many clients as without equipment, and a scan of more clients than it holds says
    /// it is incomplete.
    #[test]
    fn clients_only_scan_bounds_clients_alone() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = hour_start(&Timestamp::now());
        let p = store.open(&now, true).unwrap().unwrap();
        let mac = |kind: u32, n: usize| {
            format!(
                "02:{kind:02x}:00:{:02x}:{:02x}:{:02x}",
                n >> 16,
                (n >> 8) & 0xff,
                n & 0xff
            )
        };
        let insert = |seq: usize, device: &str| {
            let t = crate::util::ts(&(now + SignedDuration::from_secs(i64::try_from(seq % 3000).unwrap())));
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                     VALUES ('e1', 'b1', ?1, ?2, '192.0.2.1', ?3, 'a.example', 'allow')",
                    params![seq, t, device],
                )
                .unwrap();
        };
        p.conn.execute_batch("BEGIN").unwrap();
        let mut seq = 0;
        let mut equipment = Equipment::default();
        for n in 0..10 {
            seq += 1;
            insert(seq, &mac(0xee, n));
            equipment.macs.insert(("e1".to_owned(), mac(0xee, n)));
        }
        for n in 0..MAX_DEVICES {
            seq += 1;
            insert(seq, &mac(0xcc, n));
        }
        p.conn.execute_batch("COMMIT").unwrap();
        let clients_only = DeviceFilter {
            equipment: Some(equipment),
            ..DeviceFilter::default()
        };
        let scan = devices(&store, &clients_only).unwrap();
        assert!(scan.complete && scan.inventory_complete);
        assert_eq!(scan.items.len(), MAX_DEVICES);
        assert!(scan.items.iter().all(|d| d.key.starts_with("02:cc:")));
        // Unfiltered, equipment takes its share of the bound.
        assert!(!devices(&store, &DeviceFilter::default()).unwrap().complete);
        // One client more than the bound holds.
        seq += 1;
        insert(seq, &mac(0xcc, MAX_DEVICES));
        let scan = devices(&store, &clients_only).unwrap();
        assert!(!scan.complete);
        assert_eq!(scan.items.len(), MAX_DEVICES);
    }

    /// Each record counts at its own time, also when one rule step decided them all.
    #[test]
    fn totals_over_time_count_each_record_in_its_step() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let p = store.open(&hour, true).unwrap().unwrap();
        // The latest first, so that the order of storing isn't that of time.
        for (seq, min) in [(1, 45), (2, 5), (3, 20), (4, 20)] {
            let ts = crate::util::ts(&(hour + SignedDuration::from_mins(min)));
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, step) VALUES ('e', 'b', ?1, ?2, 'a.example', 'allow', 6)",
                    params![seq, ts],
                )
                .unwrap();
        }
        let end = hour + SignedDuration::from_hours(1);
        let q = LogFilters {
            from: Some(crate::util::ts(&hour)),
            to: Some(crate::util::ts(&end)),
            ..LogFilters::default()
        };
        let retention = std::time::Duration::from_secs(24 * 3600);
        let t = totals(&store, &q, false, retention, end).unwrap();
        let allowed = t
            .over_time
            .iter()
            .find(|l| l.labels["decision"] == "allow")
            .unwrap();
        let counted: Vec<(i64, f64)> = allowed
            .points
            .iter()
            .filter_map(|p| {
                p.1.filter(|n| *n > 0.0)
                    .map(|n| ((p.0 - hour.as_second()) / 60, n))
            })
            .collect();
        assert_eq!(counted, [(5, 1.0), (20, 2.0), (45, 1.0)]);
    }

    #[test]
    fn decision_filter_accepts_comma_separated_values_and_refuses_bad_lists() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now = hour_start(&Timestamp::now());
        let p = store.open(&now, true).unwrap().unwrap();
        for (seq, name, decision) in [
            (1, "a.example", "allow"),
            (2, "b.example", "block"),
            (3, "c.example", "rewrite"),
            (4, "d.example", "refused"),
            (5, "e.example", "servfail"),
        ] {
            let ts = crate::util::ts(&(now + SignedDuration::from_secs(seq * 10)));
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision) VALUES ('e', 'b', ?1, ?2, ?3, ?4)",
                    params![seq, ts, name, decision],
                )
                .unwrap();
        }
        drop(p);
        let retention = std::time::Duration::from_secs(24 * 3600);
        let end = now + SignedDuration::from_hours(1);
        let q = |decision: &str| LogFilters {
            from: Some(crate::util::ts(&now)),
            to: Some(crate::util::ts(&end)),
            decision: Some(decision.to_string()),
            ..LogFilters::default()
        };

        let page = search(&store, &q("block,servfail,block"), retention, end).unwrap();
        let seqs: Vec<i64> = page.items.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, vec![5, 2]);

        let t = totals(&store, &q("block,servfail"), false, retention, end).unwrap();
        assert_eq!(t.total, 2);
        assert_eq!(t.by_decision["block"], 1);
        assert_eq!(t.by_decision["servfail"], 1);
        assert_eq!(t.by_decision["allow"], 0);

        for bad in ["", "nope", "block,", ",block", "block,,servfail", "block,maybe"] {
            assert!(
                search(&store, &q(bad), retention, end).is_err(),
                "search should refuse decision={bad:?}"
            );
            assert!(
                totals(&store, &q(bad), false, retention, end).is_err(),
                "totals should refuse decision={bad:?}"
            );
        }
    }

    /// The quick look at a record's text finds what its JSON says, also where that isn't as Core writes it.
    #[test]
    fn a_lookup_providers_records_are_those_whose_json_names_it() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let p = store.open(&now, true).unwrap().unwrap();
        let rows = [
            (None, Some(r#"[{"provider":"lp-a","verdict":"clean"}]"#)),
            // Cut off.
            (None, Some(r#"[{"provider":"lp-a","verdict":"cle"#)),
            (Some(r#"{"kind":"lookup","provider":"lp-a"#), None),
            // Written with an escape.
            (None, Some(r#"[{"provider":"lp-\u0061"}]"#)),
            (Some(r#"{"kind":"lookup","provider":"lp-\u0061"}"#), None),
            (None, Some(r#"[{"provider":"x\"y"}]"#)),
        ];
        for (i, (reason, lookups)) in rows.iter().enumerate() {
            let ts = crate::util::ts(&(now + SignedDuration::from_secs(i as i64 + 1)));
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, reason_json, lookups_json, trace_json)
                     VALUES ('e', 'b', ?1, ?2, 'a.example', 'block', ?3, ?4, '{}')",
                    params![i, ts, reason, lookups],
                )
                .unwrap();
        }
        let of = |provider: &str| {
            let q = LogFilters {
                lookup_provider: Some(provider.into()),
                ..LogFilters::default()
            };
            let day = std::time::Duration::from_secs(24 * 3600);
            let t =
                totals_with_bg(&store, &q, false, day, now + SignedDuration::from_hours(1), None).unwrap();
            (t.total, t.blocked_by_lookup)
        };
        assert_eq!(of("lp-a"), (3, Some(1)));
        assert_eq!(of(r#"x"y"#), (1, Some(0)));
        // An ID that only the text has.
        assert_eq!(of(r"lp-\u0061"), (0, Some(0)));
    }

    /// A record counts for a lookup provider only where that provider blocked it: not where it was
    /// checked and something else blocked it, nor where its verdict came after the answer.
    #[test]
    fn totals_count_what_one_lookup_provider_blocked() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let retention = std::time::Duration::from_secs(24 * 3600);
        let by = |p: &str| Some(format!(r#"{{"step":4,"kind":"lookup","provider":"{p}"}}"#));
        let asked = |a: &str, b: &str| {
            Some(format!(
                r#"[{{"provider":"lp-a","verdict":"{a}"}},{{"provider":"lp-b","verdict":"{b}"}}]"#
            ))
        };
        let list = Some(r#"{"step":3,"kind":"exact","bundle":"ads"}"#.to_string());
        let rows = [
            ("block", by("lp-a"), asked("block", "clean")),
            // `fail_mode: closed`: no answer, so the name was blocked.
            ("block", by("lp-a"), asked("timeout", "clean")),
            ("block", by("lp-b"), asked("clean", "block")),
            ("block", list, asked("clean", "clean")),
            ("allow", None, asked("clean", "clean")),
            // A provider whose ID starts as the other's does.
            ("block", by("lp-a2"), None),
            // lp-a was asked after the answer, and its verdict blocks only later queries.
            ("allow", None, None),
        ];
        let p = store.open(&now, true).unwrap().unwrap();
        for (i, (decision, reason, lookups)) in rows.iter().enumerate() {
            let ts = crate::util::ts(&(now + SignedDuration::from_secs(10 * (i as i64 + 1))));
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, qname, decision, reason_json, lookups_json, trace_json)
                     VALUES ('e', 'b', ?1, ?2, 'a.example', ?3, ?4, ?5, '{}')",
                    params![i, ts, decision, reason, lookups],
                )
                .unwrap();
        }
        let after = BgTraceIndex {
            by_hour: HashMap::from([(now, vec!["e\u{1f}b\u{1f}6".to_string()])]),
        };
        let end = now + SignedDuration::from_hours(1);
        let counted = |providers: Option<&str>, decision: Option<&str>, bg: Option<&BgTraceIndex>| {
            let q = LogFilters {
                lookup_provider: providers.map(Into::into),
                decision: decision.map(Into::into),
                ..LogFilters::default()
            };
            let t = totals_with_bg(&store, &q, false, retention, end, bg).unwrap();
            (t.total, t.by_decision["block"], t.blocked_by_lookup)
        };
        assert_eq!(counted(Some("lp-a"), None, Some(&after)), (6, 4, Some(2)));
        assert_eq!(counted(Some("lp-b"), None, None), (5, 4, Some(1)));
        assert_eq!(counted(Some("lp-a"), Some("allow"), None), (1, 0, Some(0)));
        assert_eq!(counted(Some("unused"), None, None), (0, 0, Some(0)));
        assert_eq!(counted(Some("lp-a,lp-b"), None, None), (5, 4, None));
        assert_eq!(counted(None, None, None), (7, 5, None));
    }

    /// `profile`, `device`, `network` and `lookup_provider` take several values: any of them matches,
    /// and the filters still narrow each other. The pages and the totals hold the same records.
    #[test]
    fn list_filters_match_any_of_their_values() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let now: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let end = now + SignedDuration::from_hours(1);
        let retention = std::time::Duration::from_secs(24 * 3600);
        let by = |p: &str| format!(r#"{{"stage":"lookup","provider":"{p}"}}"#);
        let checked = |p: &str| format!(r#"[{{"provider":"other"}},{{"provider":"{p}"}}]"#);
        let rows = [
            ("kids", Some("d1"), "block", Some(by("lp-a")), None, Some("n1")),
            (
                "guests",
                Some("d2"),
                "allow",
                None,
                Some(checked("lp-b")),
                Some("n2"),
            ),
            (
                "adults",
                Some("d3"),
                "block",
                Some(r#"{"stage":"default"}"#.into()),
                None,
                Some("n1"),
            ),
            ("kids", None, "allow", None, None, None),
            (
                "guests",
                Some("d1"),
                "block",
                None,
                Some(checked("lp-c")),
                Some("n3"),
            ),
        ];
        // The same five records in two hours.
        for (h, hour) in [now - SignedDuration::from_hours(1), now].into_iter().enumerate() {
            let p = store.open(&hour, true).unwrap().unwrap();
            for (i, (profile, device, decision, reason, lookups, network)) in rows.iter().enumerate() {
                let ts = crate::util::ts(&(hour + SignedDuration::from_secs(10 * (i as i64 + 1))));
                p.conn
                    .execute(
                        "INSERT INTO events(edge_id, boot, seq, ts, qname, profile, device, decision, reason_json, lookups_json, network)
                         VALUES ('e', 'b', ?1, ?2, 'a.example', ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![h * 10 + i + 1, ts, profile, device, decision, reason, lookups, network],
                    )
                    .unwrap();
            }
        }
        let some = |v: &str| Some(v.to_string());
        let none = LogFilters::default;
        let seqs = |filters: LogFilters| {
            let (mut seqs, mut cursor) = (Vec::new(), None);
            loop {
                let q = LogQuery {
                    filters: filters.clone(),
                    cursor,
                    limit: Some(2),
                };
                let page = super::search(&store, &q, retention, end).unwrap();
                seqs.extend(page.items.iter().map(|r| r.seq));
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            let t = totals(&store, &filters, true, retention, end).unwrap();
            assert_eq!(t.total, seqs.len() as u64, "{filters:?}");
            let drawn: f64 = t
                .over_time
                .iter()
                .flat_map(|l| &l.points)
                .filter_map(|p| p.1)
                .sum();
            assert_eq!(drawn, seqs.len() as f64, "{filters:?}");
            let named: i64 = t.most.unwrap().names.iter().map(|n| n.count).sum();
            assert_eq!(named, seqs.len() as i64, "{filters:?}");
            seqs
        };
        let cases = [
            (
                LogFilters {
                    profile: some("kids"),
                    ..none()
                },
                vec![14, 11, 4, 1],
            ),
            (
                LogFilters {
                    profile: some("kids,guests,kids"),
                    ..none()
                },
                vec![15, 14, 12, 11, 5, 4, 2, 1],
            ),
            (
                LogFilters {
                    profile: some(""),
                    ..none()
                },
                vec![15, 14, 13, 12, 11, 5, 4, 3, 2, 1],
            ),
            (
                LogFilters {
                    device: some("d2, d3"),
                    ..none()
                },
                vec![13, 12, 3, 2],
            ),
            (
                LogFilters {
                    exclude_device: some("d1"),
                    profile: some("kids,guests"),
                    ..none()
                },
                vec![14, 12, 4, 2],
            ),
            (
                LogFilters {
                    profile: some("kids,guests"),
                    device: some("d1,d3"),
                    decision: some("block,refused"),
                    ..none()
                },
                vec![15, 11, 5, 1],
            ),
            (
                LogFilters {
                    lookup_provider: some("lp-a,lp-b"),
                    ..none()
                },
                vec![12, 11, 2, 1],
            ),
            (
                LogFilters {
                    network: some("n1,n2"),
                    ..none()
                },
                vec![13, 12, 11, 3, 2, 1],
            ),
            (
                LogFilters {
                    network: some("n1"),
                    profile: some("guests,adults"),
                    ..none()
                },
                vec![13, 3],
            ),
        ];
        for (filters, expected) in cases {
            assert_eq!(seqs(filters.clone()), expected, "{filters:?}");
        }

        let page = search(
            &store,
            &LogFilters {
                lookup_provider: some("other,lp-b"),
                ..none()
            },
            retention,
            end,
        )
        .unwrap();
        let shown: Vec<Vec<&str>> = page
            .items
            .iter()
            .map(|r| r.provider_lookups.iter().map(|l| l.provider.as_str()).collect())
            .collect();
        assert_eq!(shown[..2], [vec!["other"], vec!["other", "lp-b"]]);
    }

    /// A closed hour is read by its device index, however many devices are named and whatever else
    /// narrows them. The open hour has none yet, and is read by the others.
    #[test]
    fn several_devices_are_read_by_their_index() {
        const LIST: &str = "SELECT e.* FROM events e {} ORDER BY e.ts DESC, e.edge_id DESC, e.boot DESC, e.seq DESC LIMIT 101";
        const STEPS: &str = "SELECT e.decision, count(*), CAST(strftime('%s', substr(e.ts, 1, 19)) AS INTEGER) / 60 AS time_step
             FROM events e {} GROUP BY e.decision, time_step";
        const NAMES: &str = "SELECT qname AS k, bundle AS b, count(*) FROM events e {} GROUP BY k, b";
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
        let end = hour + SignedDuration::from_hours(1);
        let plan = |device: &str, [decision, bundle, edge]: [Option<&str>; 3], sql: &str| -> String {
            let q = LogFilters {
                device: Some(device.into()),
                decision: decision.map(Into::into),
                bundle: bundle.map(Into::into),
                edge: edge.map(Into::into),
                profile: Some("p1,p2".into()),
                ..LogFilters::default()
            };
            let p = store.open(&hour, false).unwrap().unwrap();
            let f = Filters::of(&q, std::time::Duration::from_secs(24 * 3600), end).unwrap();
            let (mut clause, args) = f.clause(&p, &hour, None).unwrap();
            if sql == NAMES {
                clause.push_str(&blocked_only(&f, &p));
            }
            p.conn
                .query_row(
                    &format!("EXPLAIN QUERY PLAN {}", sql.replace("{}", &clause)),
                    rusqlite::params_from_iter(args.iter()),
                    |r| r.get(3),
                )
                .unwrap()
        };
        let p = store.open(&hour, true).unwrap().unwrap();
        let open = plan("d1,d2", [None, Some("b1"), None], LIST);
        assert!(open.contains("events_bundle (bundle=?)"), "{open}");
        for column in crate::logs::partition::CLOSED_INDEXES {
            p.conn
                .execute_batch(&crate::logs::partition::closed_index(column))
                .unwrap();
        }
        for device in ["d1", "d1,d2", "d1,d2,d3,d4,d5"] {
            for others in [
                [None, None, None],
                [Some("allow"), None, None],
                [Some("block,refused"), None, None],
                [None, Some("b1"), None],
                [None, None, Some("e1")],
                [Some("block"), Some("b1"), Some("e1")],
            ] {
                for sql in [LIST, STEPS, NAMES] {
                    let got = plan(device, others, sql);
                    assert!(
                        got.contains("events_device (device=?)"),
                        "{device} {others:?}: {got}: {sql}"
                    );
                }
            }
        }
    }

    /// Core refuses a list with an empty or an overlong value, and one with more values than the limit.
    #[test]
    fn list_filters_refuse_bad_lists() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let retention = std::time::Duration::from_secs(24 * 3600);
        let list = |n: usize| (0..n).map(|i| format!("v{i}")).collect::<Vec<_>>().join(",");
        let filters = |v: &str| {
            let v = Some(v.to_string());
            [
                LogFilters {
                    profile: v.clone(),
                    ..LogFilters::default()
                },
                LogFilters {
                    device: v.clone(),
                    ..LogFilters::default()
                },
                LogFilters {
                    lookup_provider: v.clone(),
                    ..LogFilters::default()
                },
                LogFilters {
                    network: v,
                    ..LogFilters::default()
                },
            ]
        };
        let ok = |q: &LogFilters| {
            let now: Timestamp = "2026-11-13T10:00:00Z".parse().unwrap();
            let read = search(&store, q, retention, now).is_ok();
            assert_eq!(totals(&store, q, false, retention, now).is_ok(), read, "{q:?}");
            read
        };
        for q in filters(&list(32)) {
            assert!(ok(&q), "{q:?}");
        }
        for bad in [
            "a,",
            ",a",
            "a,,b",
            ",",
            "a, ,b",
            &list(33),
            &format!("a,{}", "x".repeat(257)),
        ] {
            for q in filters(bad) {
                assert!(!ok(&q), "{q:?}");
            }
        }
    }

    /// One record of `device` (a MAC) at address `addr` on edge `e1` at `at`, in its hour's partition.
    fn insert_sighting(store: &LogStore, seq: usize, at: Timestamp, addr: &str, device: &str) {
        let p = store.open(&hour_start(&at), true).unwrap().unwrap();
        p.conn
            .execute(
                "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                 VALUES ('e1', 'b1', ?1, ?2, ?3, ?4, 'a.example', 'allow')",
                params![seq, crate::util::ts(&at), addr, device],
            )
            .unwrap();
    }

    /// A `GET devices` read of `[from, to)`, and one without a range.
    fn ranged_and_unranged(from: Timestamp, to: Timestamp) -> [(&'static str, DeviceFilter); 2] {
        [
            (
                "ranged",
                DeviceFilter {
                    from: Some(from),
                    to: Some(to),
                    ..DeviceFilter::default()
                },
            ),
            ("unranged", DeviceFilter::default()),
        ]
    }

    /// A device seen at more addresses over several hours than a device keeps lists the newest,
    /// ranged or not, and still counts every record.
    #[test]
    fn devices_keep_the_newest_addresses_across_hours() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let newest = hour_start(&Timestamp::now());
        let oldest = newest - SignedDuration::from_hours(2);
        let mac = "02:00:00:00:00:01";
        let addr = |i: usize| format!("2001:db8::{i:04x}");
        // 15 addresses an hour for three hours, each newer than the one before.
        let at = |i: usize| {
            oldest
                + SignedDuration::from_hours(i64::try_from(i / 15).unwrap())
                + SignedDuration::from_mins(i64::try_from(i % 15).unwrap())
        };
        for i in 0..45 {
            insert_sighting(&store, i, at(i), &addr(i), mac);
        }
        let want: Vec<String> = (45 - MAX_ADDRESSES..45).rev().map(addr).collect();
        for (name, f) in ranged_and_unranged(oldest, newest + SignedDuration::from_hours(1)) {
            let scan = devices(&store, &f).unwrap();
            assert!(scan.complete, "{name}");
            assert_eq!(scan.items.len(), 1, "{name}: {:?}", scan.items);
            let dev = &scan.items[0];
            assert_eq!(dev.addresses, want, "{name}");
            assert_eq!(dev.queries, 45, "{name}");
            assert_eq!(dev.last_seen, Some(crate::util::ts(&at(44))), "{name}");
        }
    }

    /// A device's queries over time add up to its counts, in steps within the hour and of whole hours, across
    /// addresses, edges and hours, and with a range that starts and ends within a step.
    #[test]
    fn devices_count_their_queries_over_time() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour: Timestamp = "2027-01-01T10:00:00Z".parse().unwrap();
        let min = |m: i64| hour + SignedDuration::from_mins(m);
        let insert = |seq: i64, at: Timestamp, edge: &str, addr: &str, decision: &str| {
            let p = store.open(&hour_start(&at), true).unwrap().unwrap();
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                     VALUES (?1, 'b1', ?2, ?3, ?4, '02:00:00:00:00:01', 'a.example', ?5)",
                    params![edge, seq, crate::util::ts(&at), addr, decision],
                )
                .unwrap();
        };
        insert(1, min(1), "e1", "192.0.2.1", "allow"); // before every range below
        insert(2, min(16), "e1", "192.0.2.1", "allow");
        insert(3, min(29), "e1", "192.0.2.2", "block");
        insert(4, min(59), "e2", "192.0.2.1", "block");
        insert(5, min(60), "e1", "192.0.2.1", "allow");
        insert(6, min(179), "e1", "192.0.2.1", "rewrite");
        let read = |from: Timestamp, to: Timestamp| {
            let steps = ActivitySteps::over(from, to);
            let f = DeviceFilter {
                from: Some(from),
                to: Some(to),
                activity: Some(steps),
                ..DeviceFilter::default()
            };
            let mut items = devices(&store, &f).unwrap().items;
            assert_eq!(items.len(), 1);
            let dev = items.remove(0);
            let a = dev.activity.unwrap();
            assert_eq!(a.queries.iter().sum::<i64>(), dev.queries);
            assert_eq!(a.blocked.iter().sum::<i64>(), dev.blocked);
            assert_eq!(a.queries.len(), a.blocked.len());
            let filled = |v: &[i64]| -> Vec<(i64, i64)> {
                v.iter()
                    .zip(0..)
                    .filter(|(n, _)| **n > 0)
                    .map(|(n, i)| ((steps.start - hour.as_second()) / 60 + i * steps.step_s / 60, *n))
                    .collect()
            };
            (
                steps.step_s,
                a.queries.len(),
                filled(&a.queries),
                filled(&a.blocked),
            )
        };
        // 15 minutes, from 10:07 to 13:07.
        assert_eq!(
            read(min(7), min(187)),
            (
                900,
                13,
                vec![(15, 2), (45, 1), (60, 1), (165, 1)],
                vec![(15, 1), (45, 1)]
            )
        );
        // Whole hours, over the day that ends at 13:30.
        assert_eq!(
            read(min(210 - 24 * 60), min(210)),
            (3600, 25, vec![(0, 4), (60, 1), (120, 1)], vec![(0, 2)])
        );
        // A range that ends within a second of a new step.
        let to = min(60) + SignedDuration::from_millis(500);
        assert_eq!(read(min(55), to), (300, 2, vec![(55, 1), (60, 1)], vec![(55, 1)]));
        // Three hours at once.
        assert_eq!(
            read(min(180 - 72 * 60), min(180)),
            (10_800, 25, vec![(-60, 5), (120, 1)], vec![(-60, 2)])
        );
    }

    /// Within one hour a device keeps its newest addresses, whatever their text order, and
    /// addresses last seen at the same time are kept and listed in text order.
    #[test]
    fn devices_keep_the_newest_addresses_within_an_hour() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let hour = hour_start(&Timestamp::now());
        let addr = |i: usize| format!("2001:db8::{i:04x}");
        // The newer device's addresses sort later in text the newer they are.
        let newer = "02:00:00:00:00:01";
        let at = |i: usize| hour + SignedDuration::from_secs(i64::try_from(i).unwrap());
        for i in 0..40 {
            insert_sighting(&store, i, at(i), &addr(i), newer);
        }
        // The tied device's addresses were all last seen at the same time, in reverse text order.
        let tied = "02:00:00:00:00:02";
        let tie = hour + SignedDuration::from_mins(5);
        for i in (0..40).rev() {
            insert_sighting(&store, 100 + i, tie, &addr(i), tied);
        }
        let want_newer: Vec<String> = (40 - MAX_ADDRESSES..40).rev().map(addr).collect();
        let want_tied: Vec<String> = (0..MAX_ADDRESSES).map(addr).collect();
        for (name, f) in ranged_and_unranged(hour, hour + SignedDuration::from_hours(1)) {
            let scan = devices(&store, &f).unwrap();
            assert!(scan.complete, "{name}");
            let keys: Vec<&str> = scan.items.iter().map(|d| d.key.as_str()).collect();
            assert_eq!(keys, [tied, newer], "{name}");
            assert_eq!(scan.items[0].addresses, want_tied, "{name}");
            assert_eq!(scan.items[0].queries, 40, "{name}");
            assert_eq!(scan.items[1].addresses, want_newer, "{name}");
            assert_eq!(scan.items[1].queries, 40, "{name}");
        }
    }

    /// A scan past the device bound keeps the most recently seen devices, ranged or not, says it
    /// is incomplete, and still counts the older records of the devices it keeps.
    #[test]
    fn devices_at_the_bound_keep_the_newest_devices() {
        let d = tempfile::tempdir().unwrap();
        let store = LogStore::new(d.path());
        let newest = hour_start(&Timestamp::now());
        let older = newest - SignedDuration::from_hours(1);
        let mac = |kind: u32, n: usize| {
            format!(
                "02:{kind:02x}:00:{:02x}:{:02x}:{:02x}",
                n >> 16,
                (n >> 8) & 0xff,
                n & 0xff
            )
        };
        // The older hour: as many devices as the bound holds, the later in text the newer.
        let p = store.open(&older, true).unwrap().unwrap();
        p.conn.execute_batch("BEGIN").unwrap();
        for n in 0..MAX_DEVICES {
            let at = older + SignedDuration::from_millis(i64::try_from(n).unwrap());
            p.conn
                .execute(
                    "INSERT INTO events(edge_id, boot, seq, ts, client_ip, device, qname, decision)
                     VALUES ('e1', 'b1', ?1, ?2, '192.0.2.1', ?3, 'a.example', 'allow')",
                    params![n, crate::util::ts(&at), mac(0xaa, n)],
                )
                .unwrap();
        }
        p.conn.execute_batch("COMMIT").unwrap();
        drop(p);
        // The newer hour: a new device, and the oldest one again at another address.
        let new = mac(0xbb, 0);
        let again = mac(0xaa, 0);
        let seen_again = newest + SignedDuration::from_mins(2);
        insert_sighting(
            &store,
            MAX_DEVICES,
            newest + SignedDuration::from_mins(1),
            "192.0.2.2",
            &new,
        );
        insert_sighting(&store, MAX_DEVICES + 1, seen_again, "192.0.2.3", &again);
        for (name, f) in ranged_and_unranged(older, newest + SignedDuration::from_hours(1)) {
            let scan = devices(&store, &f).unwrap();
            assert!(!scan.complete, "{name}");
            assert_eq!(scan.items.len(), MAX_DEVICES, "{name}");
            let find = |key: &str| scan.items.iter().find(|d| d.key == key);
            // Newest first: the two devices of the newer hour, then the older hour's newest.
            assert_eq!(scan.items[0].key, again, "{name}");
            assert_eq!(scan.items[1].key, new, "{name}");
            assert_eq!(scan.items[2].key, mac(0xaa, MAX_DEVICES - 1), "{name}");
            // The one left out is the older hour's oldest device not seen again.
            assert!(find(&mac(0xaa, 1)).is_none(), "{name}");
            assert!(find(&mac(0xaa, 2)).is_some(), "{name}");
            let kept = find(&again).unwrap();
            assert_eq!(kept.queries, 2, "{name}");
            assert_eq!(kept.addresses, ["192.0.2.3", "192.0.2.1"], "{name}");
            assert_eq!(kept.last_seen, Some(crate::util::ts(&seen_again)), "{name}");
        }
    }
}
