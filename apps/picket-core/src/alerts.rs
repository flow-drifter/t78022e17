//! Alerts (core.md §9), the generic engine: raise with dedupe, resolve, history, thresholds for
//! conditions, delete, listing, and the UI WebSocket broadcast.
//!
//! - **Dedupe:** the same `dedupe_key` increments `count` and `last_seen` and reopens a resolved
//!   alert. Every raise and resolve writes an `alert_history` row (README §2, Alerts).
//! - **Retention:** open and reopened alerts stay until resolved or deleted. Resolved alerts
//!   expire under `retention.long_term` (default 60d), aged from their latest `resolved_at`
//!   instant ([`AlertRetention`]). The table is bounded: a new alert
//!   beyond [`MAX_PER_KIND`] for its kind or [`MAX_TOTAL`] in all is dropped and counted (repeats
//!   of existing alerts always count), an alert about an edge also beyond [`MAX_PER_EDGE_KIND`]
//!   of its kind for that edge (one edge can't take the kind's capacity
//!   from the others), one with a [`RaiseSpec::quota_group`] beyond [`MAX_PER_GROUP`] of its kind for
//!   that device or domain (one alert of the group then says so, [`Alert::omitted_since`]), and each alert keeps at most [`MAX_HISTORY`] history rows.
//! - **In the caller's transaction:** [`Alerts::raise_in`], [`Alerts::resolve_in`],
//!   [`Alerts::condition_in`] and [`Alerts::note_in`] change alerts inside another module's
//!   writer transaction, so an alert effect commits with what caused it, in commit order, or not
//!   at all (core.md §9; README §2 Restarts). [`Alerts::committed`] then updates the open-set
//!   cache and notes the changes for the UI on the writer, and [`Alerts::announce`] logs them.
//! - **UI events:** every raise, details update, resolve and delete, and every committed change
//!   to an alert's evidence ([`Alerts::evidence_changed`]), is noted for the coalesced `alert`
//!   event (`web::events::AlertEvent`, api.md §7): one a second at most, listing each changed
//!   alert once, bounded, so a burst of raises or a bulk delete can't flood the open tabs. Each
//!   is noted on the writer right after its commit, so the notes follow commit order (an alert's
//!   latest note is its state).
//! - **Thresholds:** [`Alerts::condition`] raises a condition alert once it has held for its
//!   kind's threshold (`alerts.delays.*`, defaults from core.md §9) and resolves it when it
//!   clears. The held time comes from the condition's own `since`, so it survives restarts.
//!
//! The edge kinds' raise and resolve rules live with what feeds them (`edges::status`,
//! `logs::ingest`, `edges::releases`); the feed kinds (`feed_down`, `feed_provider_down`,
//! `feed_files_failing`, `feed_stale`, `feed_added`, `feed_limit_reached`, `sqs_queue_down`,
//! `feed_provider_listing_incomplete`, `feed_provider_other_account`, `feed_provider_on_backup`, `feed_held`, `feed_rules_dropped`, `feed_redirect_added`,
//! `feed_rebuilt`, `feed_parser_replay`) with `feeds::check`, `feeds::sqs`,
//! `feeds::select`, `feeds::stale`, `feeds::ingest` and `feeds::rebuild`.
//! Evidence capture, the evidence budget and `alert_evidence_full` live in
//! `logs::evidence` (`logs::evidence::start` starts a security alert's capture); the
//! attribution, wire-check, feed and sync-lookup `category_blocked` and feed `category_answered`
//! raises in `logs::analysis` and `logs::retro`; `possible_overblock` in `logs::overblock`; `dnssec_bogus`, `dnssec_unavailable` and `upstream_disagrees` in `dnssec`.
//! The bundle kinds: `bundle_build_failed` in `compiler`; `bundle_over_budget` in
//! `compiler::commit` (`hot_max_mib`) and `edges::publish` (an edge's budget); `bundle_guardrail`,
//! `broad_block` and `broad_allow` in `compiler::guard` (browser-list `bundle_guardrail` in
//! `lists`); `safety_finding` and `allow_override` in `compiler::warn`; `bundle_cold_share`
//! in `logs::cold_share` (through [`Alerts::condition_in`] and its threshold).

use std::collections::HashMap;
#[cfg(feature = "testkit")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clock::Clock;
use crate::db::Db;
use crate::error::{CoreError, CoreResult};
use crate::state::UiEvents;

pub mod kinds;
pub mod names;

pub use kinds::{Area, Delayed, KINDS, delayed};

pub fn is_known_kind(kind: &str) -> bool {
    kinds::get(kind).is_some()
}

/// What marks a name bad for `category_answered` (core.md §7, §9): a feed's later entry
/// (retro-match) or a lookup provider's Block. One kind, one grouping for both sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnsweredBy<'a> {
    Feed(&'a str),
    Provider(&'a str),
}

/// Maximum byte length of the name/domain segment in a `category_answered` or `category_blocked` dedupe key before
/// hashing. Standard DNS names are at most 253 bytes; longer escaped binary-label names would
/// otherwise push the dedupe key past [`MAX_KEY`] and cause the alert to be dropped.
const MAX_CATEGORY_KEY_NAME: usize = 253;

fn category_key_segment(raw: &str) -> std::borrow::Cow<'_, str> {
    if raw.len() <= MAX_CATEGORY_KEY_NAME {
        std::borrow::Cow::Borrowed(raw)
    } else {
        std::borrow::Cow::Owned(format!("blake3:{}", picket_api::ids::object_id(raw.as_bytes())))
    }
}

/// The dedupe key of a `category_answered` alert: on (feed or provider, device, registrable
/// domain; a name with none uses the full name). The device is the answer's edge and its
/// [`crate::logs::evidence::group_of`] there, as `category_blocked` groups, so distinct devices
/// asking for one name get alerts of their own. `None` is the answers no query record holds (a
/// provider's `check` record answers): they name no device and share one alert per exact name.
pub fn category_answered_key(by: AnsweredBy<'_>, device: Option<(&str, &str)>, name: &str) -> String {
    let (kind, id) = match by {
        AnsweredBy::Feed(f) => ("feed", f),
        AnsweredBy::Provider(p) => ("provider", p),
    };
    match device {
        Some((edge, group)) => {
            let domain = crate::psl::grouping_key(name);
            let seg = category_key_segment(&domain);
            format!("category_answered:{kind}:{id}:{edge}:{group}:{seg}")
        }
        None => {
            let exact = name.trim().trim_end_matches('.').to_ascii_lowercase();
            let seg = category_key_segment(&exact);
            format!("category_answered:{kind}:{id}:unrecorded:{seg}")
        }
    }
}

/// A `category_answered` alert's severity: warning for a `security` feed or provider, info
/// otherwise (as `category_blocked`, core.md §9).
pub fn category_answered_severity(security: bool) -> Severity {
    if security {
        Severity::Warning
    } else {
        Severity::Info
    }
}

/// The dedupe key of a `category_blocked` alert (core.md §9 Grouping): on (device, registrable
/// domain), the device being the record's `device`, else its client address.
pub fn category_blocked_key(device: &str, name: &str) -> String {
    let domain = crate::psl::grouping_key(name);
    format!("category_blocked:{device}:{}", category_key_segment(&domain))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AlertType {
    Security,
    Operational,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AlertState {
    Open,
    Resolved,
}

fn s<T: Serialize>(v: T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn p<T: for<'de> Deserialize<'de>>(v: String) -> rusqlite::Result<T> {
    serde_json::from_value(Value::String(v))
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))
}

/// What to raise.
#[derive(Clone, Debug)]
pub struct RaiseSpec {
    pub kind: String,
    pub alert_type: AlertType,
    pub severity: Severity,
    pub dedupe_key: String,
    /// Names a resource with a function of [`names`], never by its ID.
    pub title: String,
    pub details: Value,
    pub edge_id: Option<String>,
    /// Whether the alert is about its edge ([`RaiseSpec::edge`]), so a new one takes a share of
    /// [`MAX_PER_EDGE_KIND`]; false for the edge a record-raised alert was seen on
    /// ([`RaiseSpec::seen_on_edge`]).
    pub edge_share: bool,
    /// This raise comes from records of several edges ([`RaiseSpec::seen_on_edges`]): the alert
    /// names no edge from now on.
    pub edge_several: bool,
    /// The device or domain the alert is about, whose new alerts of the kind take a share of
    /// [`MAX_PER_GROUP`] ([`RaiseSpec::quota`]).
    pub quota_group: Option<String>,
    pub feed_provider_id: Option<String>,
    pub feed_id: Option<String>,
    pub bundle_id: Option<String>,
    /// How many occurrences this raise stands for (default 1): the count goes up by it. Callers
    /// that aggregate many matches of one key before raising (retro-match) pass the total, so
    /// one raise writes once instead of once per match.
    pub occurrences: u32,
}

impl RaiseSpec {
    /// A spec with the kind's type from [`KINDS`] and no target.
    pub fn new(
        kind: &str,
        severity: Severity,
        dedupe_key: impl Into<String>,
        title: impl Into<String>,
        details: Value,
    ) -> Self {
        let alert_type = kinds::get(kind)
            .map(|d| d.alert_type)
            .unwrap_or(AlertType::Operational);
        Self {
            kind: kind.into(),
            alert_type,
            severity,
            dedupe_key: dedupe_key.into(),
            title: title.into(),
            details,
            edge_id: None,
            edge_share: false,
            edge_several: false,
            quota_group: None,
            feed_provider_id: None,
            feed_id: None,
            bundle_id: None,
            occurrences: 1,
        }
    }
    /// See [`RaiseSpec::occurrences`] (at least 1).
    pub fn occurrences(mut self, n: u32) -> Self {
        self.occurrences = n.max(1);
        self
    }
    /// The edge the alert is about (an edge kind, or a per-edge key such as `wire_mismatch`'s): a
    /// new one takes a share of [`MAX_PER_EDGE_KIND`].
    pub fn edge(mut self, id: impl Into<String>) -> Self {
        self.edge_id = Some(id.into());
        self.edge_share = true;
        self
    }
    /// The edge whose record raised an alert keyed on something else (a device's or a name's
    /// security alert, core.md §9 Grouping): the record's `edge` (core.md §9 record), for the
    /// UI's edge filter and link, taking no per-edge share (the kind's alerts aren't the edge's).
    /// The alert names its edge while every record that raised it came from that edge; once a
    /// raise comes from another (or from several, [`RaiseSpec::seen_on_edges`]) it names none,
    /// for good. A raise naming no edge changes nothing.
    pub fn seen_on_edge(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        if !id.is_empty() {
            self.edge_id = Some(id);
            self.edge_share = false;
            self.edge_several = false;
        }
        self
    }
    /// [`RaiseSpec::seen_on_edge`] for a raise from the records of `edges`: one edge names it,
    /// several make the alert name none from now on, none changes nothing.
    pub fn seen_on_edges(self, edges: &[String]) -> Self {
        match edges {
            [] => self,
            [one] => self.seen_on_edge(one.clone()),
            _ => Self {
                edge_id: None,
                edge_share: false,
                edge_several: true,
                ..self
            },
        }
    }
    /// See [`RaiseSpec::quota_group`].
    pub fn quota(mut self, group: impl Into<String>) -> Self {
        self.quota_group = Some(group.into());
        self
    }
    pub fn feed(mut self, id: impl Into<String>) -> Self {
        self.feed_id = Some(id.into());
        self
    }
    pub fn feed_provider(mut self, id: impl Into<String>) -> Self {
        self.feed_provider_id = Some(id.into());
        self
    }
    pub fn bundle(mut self, id: impl Into<String>) -> Self {
        self.bundle_id = Some(id.into());
        self
    }

    /// The resources that the alert is about, as far as its columns and details say.
    fn about(&self) -> impl Iterator<Item = names::Named<'_>> {
        let detail = |field: &str| self.details.get(field).and_then(Value::as_str);
        [
            self.edge_id.as_deref().map(names::edge),
            self.feed_provider_id.as_deref().map(names::feed_provider),
            self.feed_id.as_deref().map(names::feed),
            self.bundle_id.as_deref().map(names::bundle),
            detail("bundle").map(names::bundle),
            detail("by_bundle").map(names::bundle),
            detail("feed").map(names::feed),
            detail("provider").map(names::lookup_provider),
            detail("provider").map(names::feed_provider),
            detail("profile").map(names::profile),
            detail("proxy").map(names::proxy),
            detail("queue").map(names::sqs_queue),
            detail("group").map(names::upstream_group),
            detail("upstream_group").map(names::upstream_group),
        ]
        .into_iter()
        .flatten()
    }
}

/// An alert record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Alert {
    pub id: i64,
    #[serde(rename = "type")]
    pub alert_type: AlertType,
    pub severity: Severity,
    pub kind: String,
    /// The kind's area (`GET alert-kinds`; docs/decisions/0002 §3): `traffic`, `lists` or
    /// `health` (System health), which the UI's alert tabs filter on (`GET alerts?area=`).
    pub area: Area,
    pub dedupe_key: String,
    pub title: String,
    /// Kind-specific detail, rendered as text only.
    pub details: Value,
    /// The edge the alert is about (an edge kind, or a per-edge key such as `wire_mismatch`'s), or
    /// the edge whose log records raised it (a device's or a name's security alert).
    /// Null when the alert has no edge (a feed, bundle or core alert), or when records
    /// from several edges raised it: those edges are then in `details` where the kind records
    /// them (`details.edges` of `dnssec_bogus` and `upstream_disagrees`).
    pub edge: Option<String>,
    pub feed_provider: Option<String>,
    pub feed: Option<String>,
    pub bundle: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub count: i64,
    pub state: AlertState,
    /// Resolved by hand, with its cause not seen to clear since: it can be reopened
    /// (`POST alerts/{id}/reopen`). Always false for an open alert and for one core resolved.
    pub resolved_by_hand: bool,
    /// When the alert entered `resolved`; null while open or reopened. Resolved alerts age out
    /// under `retention.long_term` from this instant.
    pub resolved_at: Option<String>,
    /// When core began to leave out new alerts of this kind for the same device or domain, as it has as many as
    /// core keeps for one. Only one of its alerts has it, until another is raised with room to spare.
    pub omitted_since: Option<String>,
}

/// Exact alert counts (`GET alerts/counts`, UI need A-20).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AlertCounts {
    pub total: u64,
    /// `traffic`, `lists`, `health` (each present, 0 when none).
    pub by_area: std::collections::BTreeMap<String, u64>,
    /// `info`, `warning`, `critical` (each present).
    pub by_severity: std::collections::BTreeMap<String, u64>,
    /// The kinds with at least one alert.
    pub by_kind: std::collections::BTreeMap<String, u64>,
}

/// One history row: every raise and resolve.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HistoryEntry {
    pub at: String,
    /// `raised`, `reopened`, `repeated`, `resolved`, `reopened_by_hand`.
    pub change: String,
    pub detail: Option<Value>,
}

/// Filters for listing (UI: type, severity, state, kind).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct AlertFilter {
    /// security or operational.
    #[serde(rename = "type")]
    pub alert_type: Option<AlertType>,
    /// info, warning or critical.
    pub severity: Option<Severity>,
    /// open or resolved.
    pub state: Option<AlertState>,
    /// An alert kind.
    #[schemars(extend("enum" = kind_names()))]
    pub kind: Option<String>,
    /// traffic, lists or health: the kinds of that area (`GET alert-kinds`); health also takes a
    /// kind no longer in the catalogue (stored by an older release), as each alert's `area` says.
    pub area: Option<Area>,
    /// An edge id.
    pub edge: Option<String>,
    /// Alerts about one bundle.
    pub bundle: Option<String>,
    /// Alerts whose `[first_seen, last_seen]` overlaps `[from, to)` (A-1; set by the API from
    /// its range).
    #[serde(skip)]
    #[schemars(skip)]
    pub overlaps: Option<(String, String)>,
}

/// Every alert kind's name ([`KINDS`]).
pub fn kind_names() -> Vec<&'static str> {
    KINDS.iter().map(|d| d.kind).collect()
}

const ALERT_COLUMNS: &str = "id, type, severity, kind, dedupe_key, title, details_json, edge_id, feed_id, bundle_id, first_seen, last_seen, count, state, feed_provider_id, resolved_by_hand, resolved_at, omitted_since";

/// A kind's area; a kind no longer in the catalogue (stored by an older release) is a health
/// alert, as the UI files an unknown kind.
fn area_of(kind: &str) -> Area {
    kinds::get(kind).map_or(Area::Health, |d| d.area)
}

/// The `GET alerts?area=` condition on `kind` and its one argument (a JSON array for
/// `json_each`), bound at `?{param}`: the kinds of `area`, and for health also every kind outside
/// the catalogue, so the filter files a kind as [`area_of`] labels it (health is every kind
/// that isn't traffic or lists).
fn area_filter(area: Area, param: usize) -> (String, String) {
    let (op, names): (&str, Vec<&str>) = match area {
        Area::Health => (
            "NOT IN",
            KINDS
                .iter()
                .filter(|d| d.area != Area::Health)
                .map(|d| d.kind)
                .collect(),
        ),
        _ => (
            "IN",
            KINDS.iter().filter(|d| d.area == area).map(|d| d.kind).collect(),
        ),
    };
    (
        format!(" AND kind {op} (SELECT value FROM json_each(?{param}))"),
        serde_json::to_string(&names).unwrap_or_else(|_| "[]".into()),
    )
}

fn row_to_alert(r: &rusqlite::Row<'_>) -> rusqlite::Result<Alert> {
    let kind: String = r.get(3)?;
    Ok(Alert {
        id: r.get(0)?,
        alert_type: p(r.get(1)?)?,
        severity: p(r.get(2)?)?,
        area: area_of(&kind),
        kind,
        dedupe_key: r.get(4)?,
        title: r.get(5)?,
        details: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or(Value::Null),
        edge: r.get(7)?,
        feed: r.get(8)?,
        bundle: r.get(9)?,
        first_seen: r.get(10)?,
        last_seen: r.get(11)?,
        count: r.get(12)?,
        state: p(r.get(13)?)?,
        feed_provider: r.get(14)?,
        resolved_by_hand: r.get(15)?,
        resolved_at: r.get(16)?,
        omitted_since: r.get(17)?,
    })
}

/// Returns open alerts whose `dedupe_key` is in `keys`, newest first.
pub(crate) fn open_by_dedupe_keys(c: &rusqlite::Connection, keys: &[String]) -> rusqlite::Result<Vec<Alert>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let json = serde_json::to_string(keys).unwrap_or_else(|_| "[]".into());
    let mut st = c.prepare_cached(&format!(
        "SELECT {ALERT_COLUMNS} FROM alerts
         WHERE state = 'open' AND dedupe_key IN (SELECT value FROM json_each(?1))
         ORDER BY last_seen DESC, id DESC"
    ))?;
    st.query_map([json], row_to_alert)?.collect()
}

/// New alerts per kind and in total (README §2, Bounded: each kind gets a capped share of the
/// table; an alert that doesn't fit is dropped and counted). Repeats of existing alerts always
/// count.
pub const MAX_PER_KIND: i64 = 10_000;
pub const MAX_TOTAL: i64 = 100_000;
/// New alerts of one kind about one edge (README §2, capped shares). An edge's alerts are keyed
/// by what it reports (activation targets, listeners, condition keys), so without a share one
/// edge could fill [`MAX_PER_KIND`] and suppress every other edge's alerts of that kind.
/// Resolved alerts count until they are deleted, as for the other caps. The spec gives no
/// number: a tenth of the kind's cap.
pub const MAX_PER_EDGE_KIND: i64 = 1_000;
/// New alerts of one kind for one [`RaiseSpec::quota_group`]: a device asks for any number of names, so
/// without a share one device could fill [`MAX_PER_KIND`] and silence the others' alerts. As many as an
/// edge has. Its `info` alerts leave this many to its more severe ones.
pub const MAX_PER_GROUP: i64 = 1_000;
/// History rows kept per alert: the first raise and the newest changes (`count` stays exact).
pub const MAX_HISTORY: usize = 1000;

/// Bounds on what one raise may store.
const MAX_TITLE: usize = 512;
pub(crate) const MAX_DETAILS: usize = 64 * 1024;
const MAX_KEY: usize = 1024;

/// The alerts engine.
#[derive(Clone)]
pub struct Alerts {
    db: Db,
    events: UiEvents,
    /// Dates every change.
    clock: Arc<Clock>,
    /// Dedupe keys of open alerts (`true`) and of alerts resolved by hand (`false`), whose cause
    /// clearing settles them, so condition updates don't hit the database every heartbeat.
    open: Arc<Mutex<Option<HashMap<String, bool>>>>,
    per_kind_cap: i64,
    total_cap: i64,
    per_edge_cap: i64,
    per_group_cap: i64,
    history_cap: usize,
    #[cfg(feature = "testkit")]
    dropped: Arc<AtomicU64>,
    /// Called on the writer after a delete committed with the alerts' evidence (core.md §9):
    /// `logs::evidence` recounts its budget before its next admission.
    evidence_deleted: Arc<std::sync::OnceLock<EvidenceHook>>,
}

/// See [`Alerts::on_evidence_deleted`].
pub type EvidenceHook = Arc<dyn Fn() + Send + Sync>;

/// Alert changes made inside a caller's transaction, in order. After that transaction commits,
/// pass them to [`Alerts::committed`] (on the writer) and then [`Alerts::announce`]; if it rolls
/// back, drop them.
#[derive(Debug, Default)]
pub struct Changes {
    /// Each alert as a change left it, and whether that only updated what the alert says.
    changed: Vec<(Alert, Updated)>,
    /// Alerts deleted inside the caller's transaction: `(id, dedupe_key, kind, count)`.
    deleted: Vec<(i64, String, String, i64)>,
    /// Kinds of new alerts dropped at a cap.
    dropped: Vec<String>,
}

/// See [`Changes::changed`].
type Updated = bool;

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty() && self.deleted.is_empty() && self.dropped.is_empty()
    }

    /// Appends `other`'s changes (a later transaction's).
    pub fn extend(&mut self, other: Changes) {
        self.changed.extend(other.changed);
        self.deleted.extend(other.deleted);
        self.dropped.extend(other.dropped);
    }
}

/// Which difference brings an open alert to what holds now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Follow {
    Title,
    /// Or its details.
    Details,
}

/// A spec checked and bounded for storage.
struct Prepared {
    title: String,
    details: String,
}

fn usable_key(spec: &RaiseSpec) -> bool {
    !spec.dedupe_key.is_empty() && spec.dedupe_key.len() <= MAX_KEY
}

fn prepare(c: &rusqlite::Connection, spec: &RaiseSpec) -> rusqlite::Result<Option<Prepared>> {
    if !usable_key(spec) {
        return Ok(None);
    }
    debug_assert_eq!(
        names::shown_id(c, &spec.title, spec.about())?,
        None,
        "the title of a {} alert shows an ID: use `alerts::names`",
        spec.kind
    );
    let mut details = spec.details.clone();
    let size = serde_json::to_string(&details).map(|s| s.len()).unwrap_or(0);
    if size > MAX_DETAILS {
        // A-61: what was dropped, by size, so the page can say how much.
        details = serde_json::json!({"truncated": true, "bytes": size, "limit": MAX_DETAILS});
    }
    Ok(Some(Prepared {
        title: stored_title(c, &spec.title)?,
        details: serde_json::to_string(&details).unwrap_or_else(|_| "null".into()),
    }))
}

/// `title` with the names of its resources ([`names`]), bounded for storage.
fn stored_title(c: &rusqlite::Connection, title: &str) -> rusqlite::Result<String> {
    Ok(crate::util::sanitize_for_message(
        &names::written(c, title)?,
        MAX_TITLE,
    ))
}

/// The `edge_id` and `several_edges` assignments of a repeat of `spec`'s alert (core.md §9 record
/// `edge?`), and whether they read `spec.edge_id`, bound at `param` (only then: SQLite refuses a
/// parameter the statement doesn't name). An alert about its edge (and a raise naming no
/// edge) keeps a known edge, or takes the first one named. A record-raised alert names its edge
/// while every raise came from that edge, and none from the first raise that came from another
/// or from several: `several_edges` keeps that, so a later raise from one edge doesn't name an
/// edge again.
fn edge_sets(spec: &RaiseSpec, param: &str) -> (String, bool) {
    let p = param;
    if spec.edge_several {
        ("edge_id = NULL, several_edges = 1".to_string(), false)
    } else if spec.edge_share || spec.edge_id.is_none() {
        let sets = format!("edge_id = CASE WHEN several_edges = 0 THEN coalesce(edge_id, {p}) END");
        (sets, true)
    } else {
        let same = format!("several_edges = 0 AND coalesce(edge_id, {p}) = {p}");
        let sets = format!(
            "edge_id = CASE WHEN {same} THEN {p} END, several_edges = CASE WHEN {same} THEN 0 ELSE 1 END"
        );
        (sets, true)
    }
}

const STATE_RANK_SQL: &str = "CASE state WHEN 'open' THEN 0 ELSE 1 END";
const SEVERITY_RANK_SQL: &str = "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END";

fn state_rank(state: AlertState) -> i64 {
    match state {
        AlertState::Open => 0,
        AlertState::Resolved => 1,
    }
}

fn severity_rank(severity: Severity) -> i64 {
    match severity {
        Severity::Critical => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    }
}

/// Keyset cursor matching [`Alerts::list`] ordering: open before resolved, then severity
/// (`critical`, `warning`, `info`), then newest `last_seen`, then highest `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertCursor {
    pub state_rank: i64,
    pub severity_rank: i64,
    pub last_seen: String,
    pub id: i64,
}

impl AlertCursor {
    pub fn of(alert: &Alert) -> Self {
        Self {
            state_rank: state_rank(alert.state),
            severity_rank: severity_rank(alert.severity),
            last_seen: alert.last_seen.clone(),
            id: alert.id,
        }
    }

    pub fn encode(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.state_rank, self.severity_rank, self.last_seen, self.id
        )
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split('|');
        let state_rank = parts.next()?.parse::<i64>().ok()?;
        let severity_rank = parts.next()?.parse::<i64>().ok()?;
        let last_seen = parts.next()?;
        let id = parts.next()?.parse::<i64>().ok()?;
        if parts.next().is_some()
            || !(0..=1).contains(&state_rank)
            || !(0..=2).contains(&severity_rank)
            || last_seen.is_empty()
        {
            return None;
        }
        Some(Self {
            state_rank,
            severity_rank,
            last_seen: last_seen.to_string(),
            id,
        })
    }
}

impl Alerts {
    /// Now, by the alerts' clock.
    pub fn now_ts(&self) -> String {
        self.clock.now_ts()
    }

    pub fn new(db: Db, events: UiEvents, clock: Arc<Clock>) -> Self {
        Self {
            db,
            events,
            clock,
            open: Arc::new(Mutex::new(None)),
            per_kind_cap: MAX_PER_KIND,
            total_cap: MAX_TOTAL,
            per_edge_cap: MAX_PER_EDGE_KIND,
            per_group_cap: MAX_PER_GROUP,
            history_cap: MAX_HISTORY,
            #[cfg(feature = "testkit")]
            dropped: Arc::new(AtomicU64::new(0)),
            evidence_deleted: Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Sets what runs (on the writer, right after the commit) when a delete removed alerts with
    /// their evidence; the first hook set stays.
    pub fn on_evidence_deleted(&self, hook: EvidenceHook) {
        #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
        let _ = self.evidence_deleted.set(hook);
    }

    /// The same engine with other caps on new alerts (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn with_caps(mut self, per_kind: i64, total: i64) -> Self {
        self.per_kind_cap = per_kind;
        self.total_cap = total;
        self
    }

    /// The same engine with another per-edge share of each kind (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn with_edge_cap(mut self, per_edge: i64) -> Self {
        self.per_edge_cap = per_edge;
        self
    }

    /// The same engine with another share of each kind for a device or domain (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn with_group_cap(mut self, per_group: i64) -> Self {
        self.per_group_cap = per_group;
        self
    }

    /// The same engine with another cap on history rows per alert (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn with_history_cap(mut self, rows: usize) -> Self {
        self.history_cap = rows.max(2);
        self
    }

    /// New alerts dropped because their kind or the table was at its cap.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Whether the alert with `dedupe_key` is open (`Some(true)`) or resolved by hand
    /// (`Some(false)`), from the cache of those keys. The cache is filled, and every later change
    /// to it made, on the writer thread right after the change commits, so it follows `alerts` in
    /// commit order: a raise and a resolve that race never leave it saying "open" for a resolved
    /// alert (or the reverse), which would suppress a condition's next raise.
    async fn cached(&self, dedupe_key: &str) -> CoreResult<Option<bool>> {
        if let Ok(g) = self.open.lock()
            && let Some(s) = g.as_ref()
        {
            return Ok(s.get(dedupe_key).copied());
        }
        let (open, key) = (self.open.clone(), dedupe_key.to_owned());
        self.db
            .write(move |c| {
                let mut g = open
                    .lock()
                    .map_err(|_| CoreError::Other(anyhow::anyhow!("alert cache poisoned")))?;
                if let Some(s) = g.as_ref() {
                    return Ok(s.get(&key).copied());
                }
                let mut st = c.prepare(
                    "SELECT dedupe_key, state = 'open' FROM alerts
                     WHERE state = 'open' OR resolved_by_hand = 1",
                )?;
                let keys = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<HashMap<String, bool>>>()?;
                let state = keys.get(&key).copied();
                *g = Some(keys);
                Ok::<_, CoreError>(state)
            })
            .await
    }

    /// Raises (or re-raises) an alert. Same `dedupe_key`: `count` + 1, `last_seen` now, state
    /// open; the title, severity and details take the latest values.
    pub async fn raise(&self, spec: RaiseSpec) -> CoreResult<Alert> {
        if !usable_key(&spec) {
            return Err(CoreError::Invalid(
                "an alert needs a dedupe key of at most 1024 bytes".into(),
            ));
        }
        let me = self.clone();
        let spec2 = spec.clone();
        let (alert, ch) = self
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                let a = me.raise_in(&tx, &spec2, &mut ch)?;
                tx.commit()?;
                me.committed(&ch);
                Ok::<_, CoreError>((a, ch))
            })
            .await?;
        self.announce(ch);
        alert.ok_or_else(|| {
            CoreError::Conflict(format!(
                "alert {} dropped: too many alerts (at most {} per kind, {} per kind and edge, {} per kind and device or domain, {} in total); delete some",
                spec.kind, self.per_kind_cap, self.per_edge_cap, self.per_group_cap, self.total_cap
            ))
        })
    }

    /// [`Alerts::raise`] inside the caller's transaction `tx`. `Ok(None)` when the alert is new
    /// and its kind, its edge's or group's share of the kind or the table is at its cap (dropped and
    /// counted), or its dedupe key is unusable.
    pub fn raise_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        ch: &mut Changes,
    ) -> rusqlite::Result<Option<Alert>> {
        self.raise_inner(tx, spec, None, ch)
    }

    /// Like [`Alerts::raise_in`], but stores and announces `exact_count` (clamped to at least 1)
    /// as the alert's `count` instead of adding `spec.occurrences` to any prior count. Used when
    /// a caller owns the authoritative total across paginated scans (e.g. transition replay).
    pub fn raise_exact_count_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        exact_count: i64,
        ch: &mut Changes,
    ) -> rusqlite::Result<Option<Alert>> {
        self.raise_inner(tx, spec, Some(exact_count.max(1)), ch)
    }

    fn raise_inner(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        exact_count: Option<i64>,
        ch: &mut Changes,
    ) -> rusqlite::Result<Option<Alert>> {
        let Some(prep) = prepare(tx, spec)? else {
            tracing::warn!(kind = %spec.kind, "alert with an unusable dedupe key ignored");
            return Ok(None);
        };
        let now = self.clock.now_ts();
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT id, state FROM alerts WHERE dedupe_key = ?1",
                [&spec.dedupe_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (id, change) = match existing {
            Some((id, state)) => {
                let (sets, uses_edge) = edge_sets(spec, "?7");
                let severity = s(spec.severity);
                let count_val = exact_count.unwrap_or_else(|| i64::from(spec.occurrences.max(1)));
                let count_expr = if exact_count.is_some() {
                    "count = ?6"
                } else {
                    "count = count + ?6"
                };
                let mut args: Vec<&dyn rusqlite::ToSql> =
                    vec![&id, &now, &prep.title, &severity, &prep.details, &count_val];
                if uses_edge {
                    args.push(&spec.edge_id);
                }
                tx.execute(
                    &format!(
                        "UPDATE alerts SET {count_expr}, last_seen = ?2, state = 'open', resolved_by_hand = 0, resolved_at = NULL, title = ?3,
                            severity = ?4, details_json = ?5, {sets} WHERE id = ?1"
                    ),
                    args.as_slice(),
                )?;
                (id, if state == "open" { "repeated" } else { "reopened" })
            }
            None => {
                let (per_kind, total): (i64, i64) = tx.query_row(
                    "SELECT (SELECT count(*) FROM alerts WHERE kind = ?1), (SELECT count(*) FROM alerts)",
                    [&spec.kind],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                let per_edge: i64 = match spec.edge_id.as_ref().filter(|_| spec.edge_share) {
                    Some(e) => tx.query_row(
                        "SELECT count(*) FROM alerts WHERE kind = ?1 AND edge_id = ?2",
                        params![spec.kind, e],
                        |r| r.get(0),
                    )?,
                    None => 0,
                };
                let per_group: i64 = match &spec.quota_group {
                    Some(g) => tx.query_row(
                        "SELECT count(*) FROM alerts WHERE kind = ?1 AND quota_group = ?2
                           AND (?3 = 'info' OR severity <> 'info')",
                        params![spec.kind, g, s(spec.severity)],
                        |r| r.get(0),
                    )?,
                    None => 0,
                };
                if per_kind >= self.per_kind_cap
                    || total >= self.total_cap
                    || per_edge >= self.per_edge_cap
                    || per_group >= self.per_group_cap
                {
                    ch.dropped.push(spec.kind.clone());
                    if per_group >= self.per_group_cap {
                        self.note_omitted_in(tx, spec, Some(&now), ch)?;
                    }
                    return Ok(None);
                }
                let init_count = exact_count.unwrap_or_else(|| i64::from(spec.occurrences.max(1)));
                tx.execute(
                    "INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, edge_id, feed_id,
                        bundle_id, first_seen, last_seen, count, state, feed_provider_id, several_edges, quota_group)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?12, 'open', ?11, ?13, ?14)",
                    params![
                        s(spec.alert_type),
                        s(spec.severity),
                        spec.kind,
                        spec.dedupe_key,
                        prep.title,
                        prep.details,
                        spec.edge_id,
                        spec.feed_id,
                        spec.bundle_id,
                        now,
                        spec.feed_provider_id,
                        init_count,
                        spec.edge_several,
                        spec.quota_group
                    ],
                )?;
                let id = tx.last_insert_rowid();
                self.note_omitted_in(tx, spec, None, ch)?;
                (id, "raised")
            }
        };
        tx.execute(
            "INSERT INTO alert_history(alert_id, at, change, detail_json) VALUES (?1, ?2, ?3, ?4)",
            params![id, now, change, prep.details],
        )?;
        trim_history(tx, id, self.history_cap)?;
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
            [id],
            row_to_alert,
        )?;
        ch.changed.push((a.clone(), false));
        Ok(Some(a))
    }

    /// Keeps [`Alert::omitted_since`] of `spec`'s group: on its newest alert once one is left out, at `since`,
    /// unless another has it; and gone when a new one was raised and no more than the group's share are there.
    fn note_omitted_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        since: Option<&str>,
        ch: &mut Changes,
    ) -> rusqlite::Result<()> {
        if spec.quota_group.is_none() {
            return Ok(());
        }
        let group = params![spec.kind, spec.quota_group];
        let noted: Option<i64> = tx
            .query_row(
                "SELECT id FROM alerts WHERE kind = ?1 AND quota_group = ?2 AND omitted_since IS NOT NULL",
                group,
                |r| r.get(0),
            )
            .optional()?;
        if noted.is_some() == since.is_some() {
            return Ok(());
        }
        let (all, newest): (i64, Option<i64>) = tx.query_row(
            "SELECT count(*), max(id) FROM alerts WHERE kind = ?1 AND quota_group = ?2",
            group,
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let Some(id) = noted
            .or(newest)
            .filter(|_| since.is_some() || all <= self.per_group_cap)
        else {
            return Ok(());
        };
        let a = tx.query_row(
            &format!("UPDATE alerts SET omitted_since = ?2 WHERE id = ?1 RETURNING {ALERT_COLUMNS}"),
            params![id, since],
            row_to_alert,
        )?;
        ch.changed.push((a, true));
        Ok(())
    }

    /// [`Alerts::resolve`] inside the caller's transaction `tx`.
    pub fn resolve_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        detail: Option<&Value>,
        ch: &mut Changes,
    ) -> rusqlite::Result<Option<Alert>> {
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                [dedupe_key],
                |r| r.get(0),
            )
            .optional()?;
        let Some(id) = id else {
            // Its cause is gone: an alert resolved by hand before that is not to be reopened. Its
            // history says why, as a resolve would.
            let cleared = tx
                .query_row(
                    &format!(
                        "UPDATE alerts SET resolved_by_hand = 0 WHERE dedupe_key = ?1 AND resolved_by_hand = 1
                         RETURNING {ALERT_COLUMNS}"
                    ),
                    [dedupe_key],
                    row_to_alert,
                )
                .optional()?;
            if let Some(a) = &cleared {
                tx.execute(
                    "INSERT INTO alert_history(alert_id, at, change, detail_json) VALUES (?1, ?2, 'resolved', ?3)",
                    params![a.id, self.clock.now_ts(), detail.map(|d| d.to_string())],
                )?;
                trim_history(tx, a.id, self.history_cap)?;
            }
            ch.changed.extend(cleared.map(|a| (a, false)));
            return Ok(None);
        };
        let a = resolve_in_tx(tx, id, false, detail, &self.clock.now_ts())?;
        ch.changed.push((a.clone(), false));
        Ok(Some(a))
    }

    /// True when the alert with `dedupe_key` is open, read in `tx`.
    pub fn is_open_in(tx: &rusqlite::Transaction<'_>, dedupe_key: &str) -> rusqlite::Result<bool> {
        Ok(tx
            .query_row(
                "SELECT 1 FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                [dedupe_key],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The severity of the alert with `dedupe_key`, if it is open.
    pub fn open_severity_in(
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
    ) -> rusqlite::Result<Option<Severity>> {
        tx.query_row(
            "SELECT severity FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
            [dedupe_key],
            |r| p(r.get(0)?),
        )
        .optional()
    }

    /// Whether the alert with `dedupe_key` is open (`Some(true)`) or resolved by hand
    /// (`Some(false)`), read in `tx`; `None` when it is neither. A cleared cause settles both:
    /// one resolved by hand stays reopenable until [`Alerts::resolve_in`] notes that its cause is
    /// gone, so sweeps looking for alerts to resolve select these, while dedupe and refresh read
    /// open ones only.
    pub fn unsettled_in(tx: &rusqlite::Transaction<'_>, dedupe_key: &str) -> rusqlite::Result<Option<bool>> {
        tx.prepare_cached(
            "SELECT state = 'open' FROM alerts
             WHERE dedupe_key = ?1 AND (state = 'open' OR resolved_by_hand = 1)",
        )?
        .query_row([dedupe_key], |r| r.get(0))
        .optional()
    }

    /// Whether the alert of `spec` was resolved by hand and nothing in `spec` has to be new: its details have no
    /// higher `count`, and in `list` no entry (a text, or an object's `name`) that the alert didn't name. An
    /// alert can count more than it names. Then an unknown entry may have moved up, unless the count is higher than
    /// what was left once the named ones that are gone went, or the entries are `sorted` by name and this one
    /// comes before the last that was named: those that weren't named come after it. Such an alert
    /// says from now on what is left, without opening or being announced: what comes later is compared with it.
    /// One that named them all stays as it is, so none of them is announced again when it comes back.
    pub fn stays_resolved_in(
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        list: &str,
        count: &str,
        sorted: bool,
    ) -> rusqlite::Result<bool> {
        let shown: Option<Option<String>> = tx
            .query_row(
                "SELECT details_json FROM alerts WHERE dedupe_key = ?1 AND state <> 'open' AND resolved_by_hand = 1",
                [&spec.dedupe_key],
                |r| r.get(0),
            )
            .optional()?;
        let Some(shown) = shown else { return Ok(false) };
        let shown: Value = shown
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or_default();
        let entries = |details: &Value| -> Vec<String> {
            let all = details[list].as_array().into_iter().flatten();
            all.filter_map(|e| e.as_str().or_else(|| e["name"].as_str()).map(str::to_owned))
                .collect()
        };
        let (before, after) = (entries(&shown), entries(&spec.details));
        let (had, has) = (shown[count].as_u64(), spec.details[count].as_u64());
        let gone = before.iter().filter(|e| !after.contains(e)).count() as u64;
        let unknown: Vec<_> = after.iter().filter(|e| !before.contains(e)).collect();
        let stays = match unknown.is_empty() {
            true => has <= had,
            false => {
                let between = sorted && unknown.iter().any(|e| Some(*e) < before.last());
                !between && has.zip(had).is_some_and(|(n, had)| n.saturating_add(gone) <= had)
            }
        };
        if stays && has < had && had > Some(before.len() as u64) {
            let details = spec.details.to_string();
            if details.len() <= MAX_DETAILS {
                tx.execute(
                    "UPDATE alerts SET title = ?2, details_json = ?3 WHERE dedupe_key = ?1",
                    rusqlite::params![spec.dedupe_key, stored_title(tx, &spec.title)?, details],
                )?;
            }
        }
        Ok(stays)
    }

    /// [`Alerts::condition`] inside the caller's transaction `tx` (the open state read there).
    pub fn condition_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        since: Option<Timestamp>,
        threshold: std::time::Duration,
        now: Timestamp,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let unsettled = Self::unsettled_in(tx, &spec.dedupe_key)?;
        let open = unsettled == Some(true);
        match since {
            None => {
                // One resolved by hand is settled too: its cause is gone.
                if unsettled.is_some() {
                    self.resolve_in(
                        tx,
                        &spec.dedupe_key,
                        Some(&serde_json::json!({"cleared": crate::util::ts(&now)})),
                        ch,
                    )?;
                }
                Ok(false)
            }
            Some(since) => {
                let since = picket_api::time::clamp_to_now(since, now);
                let held = std::time::Duration::try_from(now - since).unwrap_or_default();
                if held >= threshold && !open {
                    return Ok(self.raise_in(tx, spec, ch)?.is_some());
                }
                if open {
                    self.refresh_in(tx, spec, Follow::Title, ch)?;
                }
                Ok(open)
            }
        }
    }

    /// Brings an open alert's title and details to `spec`'s without raising it again (its count,
    /// state, `last_seen` and history stay), e.g. a held edge condition whose detail changed
    /// (core.md §9); announced like a raise when they differ. Returns false when nothing changed.
    pub fn refresh_open_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        self.refresh_in(tx, spec, Follow::Details, ch)
    }

    fn refresh_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        follow: Follow,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let Some(prep) = prepare(tx, spec)? else {
            return Ok(false);
        };
        let n = tx.execute(
            "UPDATE alerts SET title = ?2, details_json = ?3
              WHERE dedupe_key = ?1 AND state = 'open'
                AND (title IS NOT ?2 OR (?4 AND details_json IS NOT ?3))",
            params![
                spec.dedupe_key,
                prep.title,
                prep.details,
                follow == Follow::Details
            ],
        )?;
        if n == 0 {
            return Ok(false);
        }
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE dedupe_key = ?1"),
            [&spec.dedupe_key],
            row_to_alert,
        )?;
        ch.changed.push((a, true));
        Ok(true)
    }

    /// Raises `spec`'s alert, or brings the open one to what `spec` says now
    /// ([`Alerts::refresh_open_in`]).
    pub fn raise_or_refresh_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &RaiseSpec,
        ch: &mut Changes,
    ) -> rusqlite::Result<()> {
        if Self::is_open_in(tx, &spec.dedupe_key)? {
            self.refresh_open_in(tx, spec, ch)?;
        } else {
            self.raise_in(tx, spec, ch)?;
        }
        Ok(())
    }

    /// Replaces an alert's details without raising it again (its count, state, `last_seen` and
    /// history stay), e.g. a record joining a `dnssec_bogus` alert's names (core.md §8); the
    /// change is announced like a raise. `seen_on` are the edges whose records the details now
    /// cover, applied as a raise's [`RaiseSpec::seen_on_edges`]. Details past the size bound are
    /// left as they are. Returns false when no alert has `dedupe_key`.
    pub fn update_details_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        details: &Value,
        seen_on: &[String],
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let d = serde_json::to_string(details).unwrap_or_else(|_| "null".into());
        if d.len() > MAX_DETAILS {
            return Ok(false);
        }
        let seen = RaiseSpec::new("", Severity::Info, "", "", Value::Null).seen_on_edges(seen_on);
        let (sets, uses_edge) = edge_sets(&seen, "?3");
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&dedupe_key, &d];
        if uses_edge {
            args.push(&seen.edge_id);
        }
        let n = tx.execute(
            &format!("UPDATE alerts SET details_json = ?2, {sets} WHERE dedupe_key = ?1"),
            args.as_slice(),
        )?;
        if n == 0 {
            return Ok(false);
        }
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE dedupe_key = ?1"),
            [dedupe_key],
            row_to_alert,
        )?;
        ch.changed.push((a, true));
        Ok(true)
    }

    /// Replaces an alert's title and details without raising it again (its count, state,
    /// `last_seen` and history stay), for a summary that follows a changing set (a grouped
    /// public-suffix warning's count and preview, #49); announced like a raise. Details past
    /// the size bound are left as they are. Returns false when no alert has `dedupe_key`.
    pub fn update_summary_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        title: &str,
        details: &Value,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let d = serde_json::to_string(details).unwrap_or_else(|_| "null".into());
        if d.len() > MAX_DETAILS {
            return Ok(false);
        }
        let title = stored_title(tx, title)?;
        let n = tx.execute(
            "UPDATE alerts SET title = ?2, details_json = ?3 WHERE dedupe_key = ?1",
            params![dedupe_key, title, d],
        )?;
        if n == 0 {
            return Ok(false);
        }
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE dedupe_key = ?1"),
            [dedupe_key],
            row_to_alert,
        )?;
        ch.changed.push((a, true));
        Ok(true)
    }

    /// Moves an open alert to another severity in place, without raising it again (its count,
    /// state, `last_seen` and history stay): its title becomes `title`, each key of `extra` is
    /// set in its details (a null removes the key), and a `reclassified` history row records the
    /// old and new severity. A rule whose severity policy changed keeps one alert (#67). Returns
    /// false when no alert with `dedupe_key` is open.
    pub fn reclassify_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        severity: Severity,
        title: &str,
        extra: &Value,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let row: Option<(i64, String, String)> = tx
            .query_row(
                "SELECT id, severity, details_json FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                [dedupe_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, from, details)) = row else {
            return Ok(false);
        };
        let mut d: Value = serde_json::from_str(&details).unwrap_or(Value::Null);
        if !d.is_object() {
            d = Value::Object(serde_json::Map::new());
        }
        if let (Some(o), Some(extra)) = (d.as_object_mut(), extra.as_object()) {
            for (k, v) in extra {
                if v.is_null() {
                    o.remove(k);
                } else {
                    o.insert(k.clone(), v.clone());
                }
            }
        }
        let d = serde_json::to_string(&d).unwrap_or_else(|_| "null".into());
        let details = if d.len() > MAX_DETAILS { details } else { d };
        let title = stored_title(tx, title)?;
        tx.execute(
            "UPDATE alerts SET severity = ?2, title = ?3, details_json = ?4 WHERE id = ?1",
            params![id, s(severity), title, details],
        )?;
        let note = serde_json::json!({"from": from, "to": s(severity)}).to_string();
        tx.execute(
            "INSERT INTO alert_history(alert_id, at, change, detail_json) VALUES (?1, ?2, 'reclassified', ?3)",
            params![id, self.clock.now_ts(), note],
        )?;
        trim_history(tx, id, self.history_cap)?;
        let a = tx.query_row(
            &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
            [id],
            row_to_alert,
        )?;
        ch.changed.push((a, true));
        Ok(true)
    }

    /// Appends a history row to the alert with `dedupe_key`, if there is one, inside the caller's
    /// transaction `tx`, and changes nothing else of the alert. False when there is none.
    pub fn note_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        change: &str,
        detail: &Value,
    ) -> rusqlite::Result<bool> {
        let id: Option<i64> = tx
            .query_row("SELECT id FROM alerts WHERE dedupe_key = ?1", [dedupe_key], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(id) = id else { return Ok(false) };
        let d = serde_json::to_string(detail).unwrap_or_else(|_| "null".into());
        tx.execute(
            "INSERT INTO alert_history(alert_id, at, change, detail_json) VALUES (?1, ?2, ?3, ?4)",
            params![id, self.clock.now_ts(), change, d],
        )?;
        trim_history(tx, id, self.history_cap)?;
        Ok(true)
    }

    /// Deletes the alert with `dedupe_key` and all of its history/evidence inside `tx`, recording
    /// it in `ch` so [`Alerts::committed`] updates the open-set cache, UI events, and evidence
    /// accounting once `tx` commits. Returns `true` if a row was deleted.
    pub fn delete_by_key_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
        dedupe_key: &str,
        ch: &mut Changes,
    ) -> rusqlite::Result<bool> {
        let found: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT id, kind, count FROM alerts WHERE dedupe_key = ?1",
                [dedupe_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, kind, count)) = found else {
            return Ok(false);
        };
        delete_alert_rows_in(tx, id)?;
        ch.deleted.push((id, dedupe_key.to_string(), kind, count));
        Ok(true)
    }

    /// Brings the open-set cache up to date with changes that just committed, and notes them for
    /// the coalesced `alert` UI event. Call on the writer, right after the commit, so both follow
    /// `alerts` in commit order (module docs).
    pub fn committed(&self, ch: &Changes) {
        for (id, k, kind, count) in &ch.deleted {
            mark(&self.open, k, None);
            self.events
                .coalesced()
                .alert(crate::web::events::AlertEventItem::deleted(
                    *id,
                    kind.clone(),
                    *count,
                ));
        }
        if !ch.deleted.is_empty()
            && let Some(hook) = self.evidence_deleted.get()
        {
            hook();
        }
        for (a, _) in &ch.changed {
            mark(&self.open, &a.dedupe_key, cached(a));
            self.events
                .coalesced()
                .alert(crate::web::events::AlertEventItem::of(a));
        }
    }

    /// Notes the alerts whose evidence a transaction that just committed changed (records copied
    /// or counted by the backfill or live capture, `logs::evidence`; core.md §9 Evidence) for the
    /// coalesced `alert` UI event, each listed with its state now, so an open alert's view
    /// re-reads its evidence then (api.md §7). Reads at most `MAX_EVENT_ALERTS` of them (an event
    /// lists no more); the rest, and all of them when the read fails, count as unlisted
    /// (`alerts_truncated`). Call on the writer, right after the commit (as [`Alerts::committed`]).
    pub fn evidence_changed(&self, c: &rusqlite::Connection, touched: &crate::logs::evidence::Touched) {
        let ids = touched.ids();
        if ids.is_empty() {
            return;
        }
        let listed: Vec<i64> = ids
            .iter()
            .copied()
            .take(crate::web::events::MAX_EVENT_ALERTS)
            .collect();
        let read = (|| -> rusqlite::Result<Vec<crate::web::events::AlertEventItem>> {
            let mut st = c.prepare_cached(&format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"))?;
            let mut out = Vec::new();
            for id in &listed {
                if let Some(a) = st.query_row([id], row_to_alert).optional()? {
                    out.push(crate::web::events::AlertEventItem::of(&a));
                }
            }
            Ok(out)
        })();
        let co = self.events.coalesced();
        match read {
            Ok(items) => {
                for it in items {
                    co.alert(it);
                }
                co.alerts_unlisted((ids.len() - listed.len()) as u64);
            }
            Err(e) => {
                tracing::debug!(error = %e, "cannot read the alerts whose evidence changed");
                co.alerts_unlisted(ids.len() as u64);
            }
        }
    }

    /// Logs committed changes (noted for the UI by [`Alerts::committed`]) and the dropped ones.
    pub fn announce(&self, ch: Changes) {
        for kind in &ch.dropped {
            #[cfg(feature = "testkit")]
            self.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(kind = %kind, "alert dropped: its kind, its edge's, device's or domain's share, or the alert table is at its cap");
        }
        for (a, updated) in ch.changed {
            match a.state {
                _ if updated => tracing::info!(kind = %a.kind, id = a.id, "alert updated"),
                AlertState::Open => {
                    tracing::info!(kind = %a.kind, id = a.id, count = a.count, "alert raised")
                }
                AlertState::Resolved => tracing::info!(kind = %a.kind, id = a.id, "alert resolved"),
            }
        }
    }

    /// Resolves the open alert with `dedupe_key`; returns it, or `None` when none was open.
    pub async fn resolve(&self, dedupe_key: &str, detail: Option<Value>) -> CoreResult<Option<Alert>> {
        let key = dedupe_key.to_string();
        let me = self.clone();
        let (out, ch) = self
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                let a = me.resolve_in(&tx, &key, detail.as_ref(), &mut ch)?;
                tx.commit()?;
                me.committed(&ch);
                Ok::<_, CoreError>((a, ch))
            })
            .await?;
        self.announce(ch);
        Ok(out)
    }

    /// Resolves by id (the UI's "resolve"; one-off alerts resolve by hand). An alert already
    /// resolved is noted for the UI all the same (its tabs re-read it).
    pub async fn resolve_id(&self, id: i64) -> CoreResult<Alert> {
        let open = self.open.clone();
        let events = self.events.clone();
        let clock = self.clock.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let state: Option<String> = tx
                    .query_row("SELECT state FROM alerts WHERE id = ?1", [id], |r| r.get(0))
                    .optional()?;
                let a = match state.as_deref() {
                    None => return Err(CoreError::NotFound(format!("no alert {id}"))),
                    Some("open") => resolve_in_tx(
                        &tx,
                        id,
                        true,
                        Some(&serde_json::json!({"by": "hand"})),
                        &clock.now_ts(),
                    )?,
                    Some(_) => tx.query_row(
                        &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
                        [id],
                        row_to_alert,
                    )?,
                };
                tx.commit()?;
                // On the writer, right after the commit (module docs).
                mark(&open, &a.dedupe_key, cached(&a));
                events
                    .coalesced()
                    .alert(crate::web::events::AlertEventItem::of(&a));
                Ok(a)
            })
            .await
    }

    /// Reopens an alert resolved by hand (the UI's "reopen", for one resolved by mistake): its
    /// count and `last_seen` stay, as nothing was raised. An open alert stays as it is. One core
    /// resolved, or whose cause cleared since, is refused: nothing would resolve it again.
    pub async fn reopen_id(&self, id: i64) -> CoreResult<Alert> {
        let me = self.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let read = |tx: &rusqlite::Transaction<'_>| {
                    tx.query_row(
                        &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
                        [id],
                        row_to_alert,
                    )
                };
                let a = read(&tx)
                    .optional()?
                    .ok_or_else(|| CoreError::NotFound(format!("no alert {id}")))?;
                if a.state == AlertState::Open {
                    return Ok(a);
                }
                if !a.resolved_by_hand {
                    return Err(CoreError::Conflict(format!(
                        "alert {id} can't be reopened: its cause cleared. It is raised again if the cause returns"
                    )));
                }
                tx.execute(
                    "UPDATE alerts SET state = 'open', resolved_by_hand = 0, resolved_at = NULL WHERE id = ?1",
                    [id],
                )?;
                tx.execute(
                    "INSERT INTO alert_history(alert_id, at, change) VALUES (?1, ?2, 'reopened_by_hand')",
                    params![id, me.clock.now_ts()],
                )?;
                trim_history(&tx, id, me.history_cap)?;
                let a = read(&tx)?;
                tx.commit()?;
                me.committed(&Changes {
                    changed: vec![(a.clone(), false)],
                    ..Changes::default()
                });
                Ok(a)
            })
            .await
    }

    /// Resolves the alerts `ids` by hand in one transaction (UI need A-9): open ones are
    /// resolved, resolved ones stay as they are; returns the ids resolved now and the ids no
    /// alert has.
    pub async fn resolve_ids(&self, ids: Vec<i64>) -> CoreResult<(Vec<i64>, Vec<i64>)> {
        let open = self.open.clone();
        let events = self.events.clone();
        let clock = self.clock.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                let (mut done, mut missing, mut items) = (Vec::new(), Vec::new(), Vec::new());
                for id in ids {
                    let state: Option<String> = tx
                        .query_row("SELECT state FROM alerts WHERE id = ?1", [id], |r| r.get(0))
                        .optional()?;
                    match state.as_deref() {
                        None => missing.push(id),
                        Some("open") => {
                            let a = resolve_in_tx(
                                &tx,
                                id,
                                true,
                                Some(&serde_json::json!({"by": "hand"})),
                                &clock.now_ts(),
                            )?;
                            done.push(id);
                            items.push(a);
                        }
                        Some(_) => {}
                    }
                }
                tx.commit()?;
                for a in &items {
                    mark(&open, &a.dedupe_key, cached(a));
                    events
                        .coalesced()
                        .alert(crate::web::events::AlertEventItem::of(a));
                }
                Ok((done, missing))
            })
            .await
    }

    /// Exact counts of the alerts in `state` (all when `None`) by area, severity and kind (UI
    /// need A-20): one grouped read, no ceiling.
    pub async fn counts(&self, state: Option<AlertState>) -> CoreResult<AlertCounts> {
        let st = state.map(|s| match s {
            AlertState::Open => "open",
            AlertState::Resolved => "resolved",
        });
        let rows = self
            .db
            .read(move |c| {
                let mut q = c.prepare(
                    "SELECT kind, severity, count(*) FROM alerts WHERE ?1 IS NULL OR state = ?1 GROUP BY kind, severity",
                )?;
                let rows = q
                    .query_map([st], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, CoreError>(rows)
            })
            .await?;
        let mut out = AlertCounts::default();
        for (kind, sev, n) in rows {
            let n = u64::try_from(n).unwrap_or(0);
            let area = serde_json::to_value(area_of(&kind))
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "health".into());
            *out.by_area.entry(area).or_default() += n;
            *out.by_severity.entry(sev).or_default() += n;
            *out.by_kind.entry(kind).or_default() += n;
            out.total += n;
        }
        for a in ["traffic", "lists", "health"] {
            out.by_area.entry(a.into()).or_default();
        }
        for s in ["info", "warning", "critical"] {
            out.by_severity.entry(s.into()).or_default();
        }
        Ok(out)
    }

    /// Feeds a condition's state: `since` is when it started holding (from the edge or the
    /// check), `None` when it doesn't hold. Raises once it has held for the kind's threshold,
    /// resolves when it clears. An open alert whose title isn't `spec`'s any more (an edge was renamed, or has
    /// another version) takes its title and details in place. Changed details alone don't count, as they may be
    /// counters: [`Alerts::condition_following`] follows those too. Returns whether the alert is open
    /// afterwards.
    pub async fn condition(
        &self,
        spec: RaiseSpec,
        since: Option<Timestamp>,
        threshold: std::time::Duration,
        now: Timestamp,
    ) -> CoreResult<bool> {
        let unsettled = self.cached(&spec.dedupe_key).await?;
        let open = unsettled == Some(true);
        match since {
            None => {
                // One resolved by hand is settled too: its cause is gone.
                if unsettled.is_some() {
                    self.resolve(
                        &spec.dedupe_key,
                        Some(serde_json::json!({"cleared": crate::util::ts(&now)})),
                    )
                    .await?;
                }
                Ok(false)
            }
            Some(since) => {
                let since = picket_api::time::clamp_to_now(since, now);
                let held = std::time::Duration::try_from(now - since).unwrap_or_default();
                if held >= threshold && !open {
                    self.raise(spec).await?;
                    return Ok(true);
                }
                if open {
                    self.refresh(spec, Follow::Title).await?;
                }
                Ok(open)
            }
        }
    }

    /// [`Alerts::condition`] for a condition whose subject changes while it holds (which of an
    /// edge's listeners wait, `lanca_listener_other_root`): an open alert whose title or details
    /// differ from `spec`'s takes them in place ([`Alerts::update_summary_in`]: no repeat
    /// counted, no history row), so it names what holds now, not what held when it was raised.
    /// An evaluation that changes nothing only reads.
    pub async fn condition_following(
        &self,
        spec: RaiseSpec,
        since: Option<Timestamp>,
        threshold: std::time::Duration,
        now: Timestamp,
    ) -> CoreResult<bool> {
        if since.is_none() || self.cached(&spec.dedupe_key).await? != Some(true) {
            return self.condition(spec, since, threshold, now).await;
        }
        self.refresh(spec, Follow::Details).await?;
        Ok(true)
    }

    /// Brings an open alert to `spec` where what it follows differs, writing only then.
    async fn refresh(&self, spec: RaiseSpec, follow: Follow) -> CoreResult<()> {
        let key = spec.dedupe_key.clone();
        let changed = self
            .db
            .read(move |c| {
                let Some(prep) = prepare(c, &spec)? else {
                    return Ok(None);
                };
                let row: Option<(String, String)> = c
                    .query_row(
                        "SELECT title, details_json FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
                        [&spec.dedupe_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let same = row.is_none_or(|(title, details)| {
                    title == prep.title && (follow == Follow::Title || details == prep.details)
                });
                Ok::<_, CoreError>((!same).then_some(prep))
            })
            .await?;
        let Some(prep) = changed else {
            return Ok(());
        };
        let details: Value = serde_json::from_str(&prep.details).unwrap_or(Value::Null);
        let me = self.clone();
        let ch = self
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                // Resolved meanwhile: a resolved alert keeps what it said.
                if Self::is_open_in(&tx, &key)? {
                    me.update_summary_in(&tx, &key, &prep.title, &details, &mut ch)?;
                }
                tx.commit()?;
                me.committed(&ch);
                Ok::<_, CoreError>(ch)
            })
            .await?;
        self.announce(ch);
        Ok(())
    }

    /// Reads an alert, its kept history, and its dropped-history count on `c`. Call inside a read
    /// transaction so the alert and any joined tables (such as device context) share one snapshot.
    pub(crate) fn get_in(c: &rusqlite::Connection, id: i64) -> CoreResult<(Alert, Vec<HistoryEntry>, i64)> {
        let a = c
            .query_row(
                &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
                [id],
                row_to_alert,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("no alert {id}")))?;
        let dropped: i64 = c.query_row("SELECT history_dropped FROM alerts WHERE id = ?1", [id], |r| {
            r.get(0)
        })?;
        let mut st = c.prepare(
            "SELECT at, change, detail_json FROM alert_history WHERE alert_id = ?1 ORDER BY id LIMIT 1000",
        )?;
        let h = st
            .query_map([id], |r| {
                Ok(HistoryEntry {
                    at: r.get(0)?,
                    change: r.get(1)?,
                    detail: r
                        .get::<_, Option<String>>(2)?
                        .and_then(|s| serde_json::from_str(&s).ok()),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((a, h, dropped))
    }

    /// An alert, its kept history (the first row and the newest, [`MAX_HISTORY`] in all) and how
    /// many rows between them core dropped (0 when the history is whole).
    pub async fn get(&self, id: i64) -> CoreResult<(Alert, Vec<HistoryEntry>, i64)> {
        self.db
            .read(move |c| {
                let tx = c.unchecked_transaction()?;
                let out = Self::get_in(&tx, id)?;
                tx.commit()?;
                Ok::<_, CoreError>(out)
            })
            .await
    }

    pub async fn get_by_key(&self, dedupe_key: &str) -> CoreResult<Option<Alert>> {
        let key = dedupe_key.to_string();
        self.db
            .read(move |c| {
                Ok::<_, CoreError>(
                    c.query_row(
                        &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE dedupe_key = ?1"),
                        [key],
                        row_to_alert,
                    )
                    .optional()?,
                )
            })
            .await
    }

    /// Lists alerts open first, then by severity (`critical`, `warning`, `info`), then newest
    /// `last_seen` and highest `id`, after the cursor.
    pub async fn list(
        &self,
        f: AlertFilter,
        after: Option<AlertCursor>,
        limit: usize,
    ) -> CoreResult<Vec<Alert>> {
        self.db
            .read(move |c| {
                let mut sql = format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE 1 = 1");
                let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
                if let Some(t) = f.alert_type {
                    args.push(Box::new(s(t)));
                    sql.push_str(&format!(" AND type = ?{}", args.len()));
                }
                if let Some(v) = f.severity {
                    args.push(Box::new(s(v)));
                    sql.push_str(&format!(" AND severity = ?{}", args.len()));
                }
                if let Some(v) = f.state {
                    args.push(Box::new(s(v)));
                    sql.push_str(&format!(" AND state = ?{}", args.len()));
                }
                if let Some(v) = f.kind {
                    args.push(Box::new(v));
                    sql.push_str(&format!(" AND kind = ?{}", args.len()));
                }
                if let Some(a) = f.area {
                    let (cond, names) = area_filter(a, args.len() + 1);
                    args.push(Box::new(names));
                    sql.push_str(&cond);
                }
                if let Some(v) = f.edge {
                    args.push(Box::new(v));
                    sql.push_str(&format!(" AND edge_id = ?{}", args.len()));
                }
                if let Some(v) = f.bundle {
                    args.push(Box::new(v));
                    sql.push_str(&format!(" AND bundle_id = ?{}", args.len()));
                }
                if let Some((from, to)) = f.overlaps {
                    args.push(Box::new(to));
                    let t = args.len();
                    args.push(Box::new(from));
                    sql.push_str(&format!(
                        " AND first_seen < ?{t} AND last_seen >= ?{}",
                        args.len()
                    ));
                }
                if let Some(cur) = after {
                    args.push(Box::new(cur.state_rank));
                    let sr = args.len();
                    args.push(Box::new(cur.severity_rank));
                    let vr = args.len();
                    args.push(Box::new(cur.last_seen));
                    let ls = args.len();
                    args.push(Box::new(cur.id));
                    let id = args.len();
                    sql.push_str(&format!(
                        " AND (({STATE_RANK_SQL}) > ?{sr} OR (({STATE_RANK_SQL}) = ?{sr} AND (({SEVERITY_RANK_SQL}) > ?{vr} OR (({SEVERITY_RANK_SQL}) = ?{vr} AND (last_seen < ?{ls} OR (last_seen = ?{ls} AND id < ?{id}))))))"
                    ));
                }
                args.push(Box::new(limit));
                sql.push_str(&format!(
                    " ORDER BY {STATE_RANK_SQL} ASC, {SEVERITY_RANK_SQL} ASC, last_seen DESC, id DESC LIMIT ?{}",
                    args.len()
                ));
                let mut st = c.prepare(&sql)?;
                let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
                let v = st
                    .query_map(refs.as_slice(), row_to_alert)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, CoreError>(v)
            })
            .await
    }

    /// Deletes alerts with their history and evidence (single or bulk; both UI endpoints) in one
    /// transaction. The evidence rule goes in it too, and capture reads rules inside each of its
    /// transactions, so nothing is copied or counted for a deleted alert afterwards; ids are
    /// never reused (AUTOINCREMENT), so no later alert inherits anything. Returns how many.
    pub async fn delete(&self, ids: Vec<i64>) -> CoreResult<usize> {
        if ids.len() > 10_000 {
            return Err(CoreError::Invalid("delete at most 10000 alerts at once".into()));
        }
        let open = self.open.clone();
        let hook = self.evidence_deleted.clone();
        let events = self.events.clone();
        self.db
            .write(move |c| {
                let tx = c.transaction()?;
                // Each deleted alert's key, kind and count (its `alert` event item).
                let mut keys = Vec::new();
                for id in &ids {
                    if let Some((k, kind, count)) = tx
                        .query_row(
                            "SELECT dedupe_key, kind, count FROM alerts WHERE id = ?1",
                            [id],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, i64>(2)?,
                                ))
                            },
                        )
                        .optional()?
                    {
                        keys.push((*id, k, kind, count));
                    }
                    delete_alert_rows_in(&tx, *id)?;
                }
                tx.commit()?;
                // On the writer, right after the commit (module docs). Coalesced
                // (`web::events`): a bulk delete of thousands sends one event, not one each.
                for (id, k, kind, count) in &keys {
                    mark(&open, k, None);
                    events
                        .coalesced()
                        .alert(crate::web::events::AlertEventItem::deleted(
                            *id,
                            kind.clone(),
                            *count,
                        ));
                }
                if !keys.is_empty()
                    && let Some(hook) = hook.get()
                {
                    hook();
                }
                Ok::<_, CoreError>(keys.len())
            })
            .await
    }
}

/// What the open-set cache holds for `a`: `Some(true)` when open, `Some(false)` when resolved by
/// hand, else nothing.
fn cached(a: &Alert) -> Option<bool> {
    if a.state == AlertState::Open {
        Some(true)
    } else {
        a.resolved_by_hand.then_some(false)
    }
}

/// Updates the open-set cache (when loaded) to `state` (see [`cached`]); called on the writer
/// after a commit.
fn mark(open: &Mutex<Option<HashMap<String, bool>>>, key: &str, state: Option<bool>) {
    if let Ok(mut g) = open.lock()
        && let Some(s) = g.as_mut()
    {
        match state {
            Some(open) => {
                s.insert(key.to_string(), open);
            }
            None => {
                s.remove(key);
            }
        }
    }
}

/// Deletes one alert row and all of its dependent history and evidence rows inside `tx`.
fn delete_alert_rows_in(tx: &rusqlite::Transaction<'_>, id: i64) -> rusqlite::Result<()> {
    const STMTS: &[&str] = &[
        "DELETE FROM alert_history WHERE alert_id = ?1",
        "DELETE FROM alert_evidence WHERE alert_id = ?1",
        "DELETE FROM alert_evidence_counts WHERE alert_id = ?1",
        "DELETE FROM wire_examples WHERE alert_id = ?1",
        "DELETE FROM alert_evidence_answers WHERE alert_id = ?1",
        "DELETE FROM alert_evidence_rules WHERE alert_id = ?1",
        "DELETE FROM alert_device_context WHERE alert_id = ?1",
        "DELETE FROM alert_device_neighbours WHERE alert_id = ?1",
        "DELETE FROM alert_device_parents WHERE alert_id = ?1",
        "DELETE FROM alerts WHERE id = ?1",
    ];
    for sql in STMTS {
        tx.prepare_cached(sql)?.execute([id])?;
    }
    Ok(())
}

/// Keeps an alert's history within `cap` rows: its first row (the raise) and the newest ones.
fn trim_history(tx: &rusqlite::Transaction<'_>, id: i64, cap: usize) -> rusqlite::Result<()> {
    let n: i64 = tx.query_row(
        "SELECT count(*) FROM alert_history WHERE alert_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if usize::try_from(n).unwrap_or(usize::MAX) <= cap {
        return Ok(());
    }
    let dropped = tx.execute(
        "DELETE FROM alert_history WHERE alert_id = ?1
           AND id > (SELECT min(id) FROM alert_history WHERE alert_id = ?1)
           AND id NOT IN (SELECT id FROM alert_history WHERE alert_id = ?1 ORDER BY id DESC LIMIT ?2)",
        params![id, i64::try_from(cap.saturating_sub(1)).unwrap_or(i64::MAX)],
    )?;
    // A-61: the history says it was cut, and by how many rows.
    tx.execute(
        "UPDATE alerts SET history_dropped = history_dropped + ?2 WHERE id = ?1",
        params![id, i64::try_from(dropped).unwrap_or(i64::MAX)],
    )?;
    Ok(())
}

fn resolve_in_tx(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    by_hand: bool,
    detail: Option<&Value>,
    now: &str,
) -> rusqlite::Result<Alert> {
    tx.execute(
        "UPDATE alerts SET state = 'resolved', resolved_by_hand = ?2, resolved_at = ?3 WHERE id = ?1",
        params![id, by_hand, now],
    )?;
    tx.execute(
        "INSERT INTO alert_history(alert_id, at, change, detail_json) VALUES (?1, ?2, 'resolved', ?3)",
        params![id, now, detail.map(|d| d.to_string())],
    )?;
    trim_history(tx, id, MAX_HISTORY)?;
    tx.query_row(
        &format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = ?1"),
        [id],
        row_to_alert,
    )
}

/// Retention hook for resolved alerts: expires alerts whose `state = 'resolved'` and whose
/// `resolved_at` is older than `retention.long_term`. Open and reopened alerts (`resolved_at` is
/// NULL) are protected. Deletes each alert together with its history, evidence, and device
/// context, then notifies the open-set cache, coalesced UI events, and evidence budget hook.
pub struct AlertRetention {
    alerts: Alerts,
}

impl AlertRetention {
    pub fn new(alerts: Alerts) -> Self {
        Self { alerts }
    }

    pub fn of(state: &crate::state::AppState) -> Self {
        Self::new(state.alerts.clone())
    }
}

/// Resolved alerts expired per retention step, bounding each writer turn.
const ALERT_RETENTION_CHUNK: i64 = 500;

impl crate::retention::RetentionHook for AlertRetention {
    fn name(&self) -> &str {
        "alerts"
    }

    fn step<'a>(
        &'a self,
        cx: &'a crate::retention::RetentionCx,
    ) -> crate::scheduler::BoxFuture<'a, anyhow::Result<crate::scheduler::Step>> {
        Box::pin(async move {
            let window = cx.settings.retention.long_term.as_duration();
            let cutoff = crate::util::ts(&crate::util::window_start(cx.clock.now(), window));
            let db = self.alerts.db.clone();
            let alerts = self.alerts.clone();
            let deleted = db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let rows: Vec<(i64, String, String, i64)> = {
                        let mut st = tx.prepare_cached(
                            "SELECT id, dedupe_key, kind, count FROM alerts
                             WHERE state = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?1
                             ORDER BY resolved_at, id
                             LIMIT ?2",
                        )?;
                        st.query_map(params![cutoff, ALERT_RETENTION_CHUNK], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })?
                        .collect::<rusqlite::Result<_>>()?
                    };
                    let mut ch = Changes::default();
                    for (id, key, kind, count) in rows {
                        delete_alert_rows_in(&tx, id)?;
                        ch.deleted.push((id, key, kind, count));
                    }
                    tx.commit()?;
                    let n = ch.deleted.len();
                    alerts.committed(&ch);
                    Ok::<_, anyhow::Error>(n)
                })
                .await?;
            Ok(if crate::util::sat_i64(deleted) >= ALERT_RETENTION_CHUNK {
                crate::scheduler::Step::More
            } else {
                crate::scheduler::Step::Done
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> (
        tempfile::TempDir,
        Alerts,
        tokio::sync::broadcast::Receiver<crate::state::UiEvent>,
    ) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        let events = UiEvents::new();
        let rx = events.subscribe();
        (d, Alerts::new(db, events, Arc::default()), rx)
    }

    /// What [`Alerts::announce`] logs of a change: the raise of an alert, and an update of what it says.
    #[tokio::test]
    async fn an_updated_alert_is_not_logged_as_raised() {
        use tracing_subscriber::fmt::MakeWriter;
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for Log {
            type Writer = Log;
            fn make_writer(&'a self) -> Log {
                self.clone()
            }
        }
        let (_d, a, _rx) = engine();
        let spec = |title: &str| {
            RaiseSpec::new(
                "feed_held",
                Severity::Warning,
                "feed_held:x",
                title.to_owned(),
                Value::Null,
            )
        };
        for (title, want) in [("Feed x held", "alert raised"), ("Feed X held", "alert updated")] {
            let (me, s) = (a.clone(), spec(title));
            let ch =
                a.db.write(move |c| {
                    let tx = c.transaction()?;
                    let mut ch = Changes::default();
                    me.raise_or_refresh_in(&tx, &s, &mut ch)?;
                    tx.commit()?;
                    Ok::<_, CoreError>(ch)
                })
                .await
                .unwrap();
            let log = Log::default();
            let subscriber = tracing_subscriber::fmt().with_writer(log.clone()).finish();
            tracing::subscriber::with_default(subscriber, || a.announce(ch));
            let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            assert!(text.contains(want) && text.lines().count() == 1, "{want}: {text}");
        }
    }

    #[tokio::test]
    async fn only_an_alert_resolved_by_hand_reopens_by_hand() {
        let (_d, a, _rx) = engine();
        let key = "feed_held:x";
        let spec = RaiseSpec::new("feed_held", Severity::Warning, key, "Feed x held", Value::Null);
        let id = a.raise(spec.clone()).await.unwrap().id;
        let open = a.reopen_id(id).await.unwrap();
        assert!(!open.resolved_by_hand, "an open alert stays as it is");

        assert!(a.resolve_id(id).await.unwrap().resolved_by_hand);
        assert_eq!(a.reopen_id(id).await.unwrap(), open, "as before the resolve");
        let (_, hist, _) = a.get(id).await.unwrap();
        let changes: Vec<&str> = hist.iter().map(|h| h.change.as_str()).collect();
        assert_eq!(changes, ["raised", "resolved", "reopened_by_hand"]);
        // Its condition is tracked again: clearing it resolves the alert.
        let now = Timestamp::now();
        assert!(
            !a.condition(spec.clone(), None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert!(!a.get(id).await.unwrap().0.resolved_by_hand);
        assert!(
            matches!(a.reopen_id(id).await, Err(CoreError::Conflict(_))),
            "core resolved it"
        );

        // Resolved by hand in bulk, then its cause cleared: nothing would resolve it once reopened.
        a.raise(spec.clone()).await.unwrap();
        a.resolve_ids(vec![id]).await.unwrap();
        a.events.coalesced().take();
        assert!(a.resolve(key, None).await.unwrap().is_none());
        let told = a.events.coalesced().take().alert.unwrap();
        assert_eq!(
            told.alerts[0].id, id,
            "an open page reads that it can't be reopened"
        );
        assert!(matches!(a.reopen_id(id).await, Err(CoreError::Conflict(_))));

        // A raise after a resolve by hand starts over.
        a.raise(spec.clone()).await.unwrap();
        a.resolve_id(id).await.unwrap();
        assert!(!a.raise(spec).await.unwrap().resolved_by_hand);
        assert!(matches!(a.reopen_id(id + 1).await, Err(CoreError::NotFound(_))));
    }

    #[tokio::test]
    async fn dedupe_reopen_history() {
        use crate::web::events::{AlertEvent, AlertEventItem};
        let (_d, a, mut rx) = engine();
        let spec = RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            "feed_held:x",
            "Feed x held",
            serde_json::json!({"n": 1}),
        )
        .feed("x");
        let first = a.raise(spec.clone()).await.unwrap();
        assert_eq!(first.count, 1);
        assert_eq!(first.alert_type, AlertType::Operational);
        let second = a.raise(spec.clone()).await.unwrap();
        assert_eq!(second.id, first.id);
        assert_eq!(second.count, 2);
        let resolved = a.resolve("feed_held:x", None).await.unwrap().unwrap();
        assert_eq!(resolved.state, AlertState::Resolved);
        assert!(a.resolve("feed_held:x", None).await.unwrap().is_none());
        let third = a.raise(spec).await.unwrap();
        assert_eq!(third.state, AlertState::Open);
        assert_eq!(third.count, 3);
        let (_, hist, dropped) = a.get(first.id).await.unwrap();
        assert_eq!(dropped, 0);
        let changes: Vec<&str> = hist.iter().map(|h| h.change.as_str()).collect();
        assert_eq!(changes, vec!["raised", "repeated", "resolved", "reopened"]);
        // The UI's `alert` event (api.md §7) lists the alert once, as it stands after its four
        // changes (a resolve of nothing open changes nothing); it goes out coalesced, never
        // straight on the bus.
        assert_eq!(
            a.events.coalesced().take().alert,
            Some(AlertEvent {
                alerts: vec![AlertEventItem::of(&third)],
                alerts_truncated: false,
                changes: 4,
            })
        );
        let n = a.delete(vec![first.id]).await.unwrap();
        assert_eq!(n, 1);
        assert!(a.get(first.id).await.is_err());
        let ev = a.events.coalesced().take().alert.unwrap();
        assert_eq!(
            ev.alerts,
            vec![AlertEventItem::deleted(first.id, "feed_held".into(), 3)]
        );
        assert!(rx.try_recv().is_err(), "nothing sent one by one");
    }

    /// api.md §7: alert changes are noted for the UI on the writer, right after their commit (so
    /// notes follow commit order): a raise by [`Alerts::committed`] in the caller's write, a
    /// delete before its write returns (here: when the evidence hook runs on the writer).
    #[tokio::test]
    async fn changes_are_noted_on_the_writer_right_after_their_commit() {
        use crate::web::events::AlertEventItem;
        let (_d, a, _rx) = engine();
        let spec =
            RaiseSpec::new("feed_held", Severity::Warning, "feed_held:w", "held", Value::Null).feed("w");
        let me = a.clone();
        let (raised, noted) =
            a.db.write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                let raised = me.raise_in(&tx, &spec, &mut ch)?.unwrap();
                tx.commit()?;
                me.committed(&ch);
                Ok::<_, CoreError>((raised, me.events.coalesced().take().alert))
            })
            .await
            .unwrap();
        assert_eq!(noted.unwrap().alerts, vec![AlertEventItem::of(&raised)]);
        let seen = Arc::new(Mutex::new(None));
        let (s2, ev) = (seen.clone(), a.events.clone());
        a.on_evidence_deleted(Arc::new(move || {
            *s2.lock().unwrap() = ev.coalesced().take().alert;
        }));
        assert_eq!(a.delete(vec![raised.id]).await.unwrap(), 1);
        let noted = seen
            .lock()
            .unwrap()
            .take()
            .expect("noted before the writer's hook");
        assert_eq!(
            noted.alerts,
            vec![AlertEventItem::deleted(raised.id, "feed_held".into(), 1)]
        );
    }

    /// api.md §7, README §2 Bounded: a bulk delete (or any burst of changes) is noted for the
    /// coalesced `alert` event, never sent one event per alert: the event lists at most
    /// MAX_EVENT_ALERTS of them and counts every change.
    #[tokio::test]
    async fn a_bulk_delete_is_one_bounded_alert_event() {
        use crate::web::events::MAX_EVENT_ALERTS;
        let (_d, a, mut rx) = engine();
        let n = MAX_EVENT_ALERTS + 36;
        let mut ids = Vec::new();
        for i in 0..n {
            let spec = RaiseSpec::new(
                "feed_held",
                Severity::Warning,
                format!("feed_held:f{i}"),
                "held",
                Value::Null,
            )
            .feed(format!("f{i}"));
            ids.push(a.raise(spec).await.unwrap().id);
        }
        let raised = a.events.coalesced().take().alert.unwrap();
        assert_eq!(raised.changes, n as u64);
        assert_eq!(raised.alerts.len(), MAX_EVENT_ALERTS);
        assert!(raised.alerts_truncated);
        assert_eq!(a.delete(ids.clone()).await.unwrap(), n);
        let deleted = a.events.coalesced().take().alert.unwrap();
        assert_eq!(deleted.changes, n as u64);
        assert!(deleted.alerts_truncated);
        assert_eq!(
            deleted.alerts.iter().map(|x| x.id).collect::<Vec<_>>(),
            ids[..MAX_EVENT_ALERTS],
            "the first changed, each once"
        );
        assert!(
            deleted
                .alerts
                .iter()
                .all(|x| x.deleted && x.state.is_none() && x.kind == "feed_held" && x.count == 1)
        );
        assert!(rx.try_recv().is_err(), "nothing sent one by one");
    }

    #[tokio::test]
    async fn thresholds() {
        let (_d, a, _rx) = engine();
        let now = Timestamp::now();
        let spec = RaiseSpec::new(
            "edge_upstream_down",
            Severity::Warning,
            "edge_upstream_down:e1:cloudflare",
            "down",
            Value::Null,
        )
        .edge("e1");
        let th = std::time::Duration::from_secs(120);
        // Held 1 min: not yet.
        assert!(
            !a.condition(
                spec.clone(),
                Some(now - jiff::SignedDuration::from_secs(60)),
                th,
                now
            )
            .await
            .unwrap()
        );
        assert!(a.get_by_key(&spec.dedupe_key).await.unwrap().is_none());
        // Held 3 min: raised once, not again.
        assert!(
            a.condition(
                spec.clone(),
                Some(now - jiff::SignedDuration::from_secs(180)),
                th,
                now
            )
            .await
            .unwrap()
        );
        assert!(
            a.condition(
                spec.clone(),
                Some(now - jiff::SignedDuration::from_secs(200)),
                th,
                now
            )
            .await
            .unwrap()
        );
        assert_eq!(a.get_by_key(&spec.dedupe_key).await.unwrap().unwrap().count, 1);
        // A `since` in the future is clamped to now.
        // Cleared: resolved.
        assert!(!a.condition(spec.clone(), None, th, now).await.unwrap());
        assert_eq!(
            a.get_by_key(&spec.dedupe_key).await.unwrap().unwrap().state,
            AlertState::Resolved
        );
    }

    #[tokio::test]
    async fn listing_and_filters() {
        let (_d, a, _rx) = engine();
        for i in 0..5 {
            a.raise(RaiseSpec::new(
                "ui_auth_failures",
                Severity::Warning,
                format!("k{i}"),
                "t",
                Value::Null,
            ))
            .await
            .unwrap();
        }
        a.raise(RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            "f",
            "t",
            Value::Null,
        ))
        .await
        .unwrap();
        let sec = a
            .list(
                AlertFilter {
                    alert_type: Some(AlertType::Security),
                    ..Default::default()
                },
                None,
                3,
            )
            .await
            .unwrap();
        assert_eq!(sec.len(), 3);
        let last = sec.last().unwrap();
        let rest = a
            .list(
                AlertFilter {
                    alert_type: Some(AlertType::Security),
                    ..Default::default()
                },
                Some(AlertCursor::of(last)),
                10,
            )
            .await
            .unwrap();
        assert_eq!(rest.len(), 2);
        assert!(rest.iter().all(|x| !sec.iter().any(|y| y.id == x.id)));
    }

    #[tokio::test]
    async fn list_orders_open_first_then_severity_across_pages() {
        let (_d, a, _rx) = engine();
        // Raise resolved critical AFTER open info so timestamp order disagrees with priority order.
        a.raise(RaiseSpec::new(
            "feed_added",
            Severity::Info,
            "open-info",
            "open info",
            Value::Null,
        ))
        .await
        .unwrap();
        a.raise(RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            "open-warn",
            "open warn",
            Value::Null,
        ))
        .await
        .unwrap();
        a.raise(RaiseSpec::new(
            "edge_key_mismatch",
            Severity::Critical,
            "open-crit",
            "open crit",
            Value::Null,
        ))
        .await
        .unwrap();
        let res_info = a
            .raise(RaiseSpec::new(
                "feed_added",
                Severity::Info,
                "res-info",
                "res info",
                Value::Null,
            ))
            .await
            .unwrap();
        a.resolve_id(res_info.id).await.unwrap();
        let res_crit = a
            .raise(RaiseSpec::new(
                "edge_key_mismatch",
                Severity::Critical,
                "res-crit",
                "res crit",
                Value::Null,
            ))
            .await
            .unwrap();
        a.resolve_id(res_crit.id).await.unwrap();

        let mut cursor = None;
        let mut collected = Vec::new();
        loop {
            let page = a.list(AlertFilter::default(), cursor, 2).await.unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(AlertCursor::of);
            collected.extend(page.into_iter().map(|al| al.dedupe_key));
        }
        assert_eq!(
            collected,
            vec!["open-crit", "open-warn", "open-info", "res-crit", "res-info"]
        );
    }

    #[tokio::test]
    async fn new_alerts_are_capped_per_kind_and_in_total() {
        // README §2, Bounded: clients sharing a capped resource (alerts) each get a capped share;
        // an item that doesn't fit is dropped and counted.
        let (_d, a, _rx) = engine();
        let a = a.with_caps(3, 5);
        let spec = |kind: &str, key: String| RaiseSpec::new(kind, Severity::Warning, key, "t", Value::Null);
        for i in 0..3 {
            a.raise(spec("category_blocked", format!("cb:{i}")))
                .await
                .unwrap();
        }
        assert!(a.raise(spec("category_blocked", "cb:3".into())).await.is_err());
        assert_eq!(a.dropped(), 1);
        // An existing alert still counts its repeats at the cap.
        assert_eq!(
            a.raise(spec("category_blocked", "cb:0".into()))
                .await
                .unwrap()
                .count,
            2
        );
        // Another kind has its own share, until the total cap.
        a.raise(spec("feed_held", "fh:0".into())).await.unwrap();
        a.raise(spec("feed_held", "fh:1".into())).await.unwrap();
        assert!(a.raise(spec("bundle_guardrail", "bw:0".into())).await.is_err());
        assert_eq!(a.dropped(), 2);
        // Deleting makes room again.
        let id = a.get_by_key("cb:1").await.unwrap().unwrap().id;
        a.delete(vec![id]).await.unwrap();
        a.raise(spec("category_blocked", "cb:3".into())).await.unwrap();
    }

    #[tokio::test]
    async fn one_edge_cannot_take_another_edges_share_of_a_kind() {
        // README §2 capped shares (review A7): an edge's alerts are keyed by what it reports, so
        // one edge reporting many distinct keys must not suppress another edge's alerts.
        let (_d, a, _rx) = engine();
        let a = a.with_caps(10, 100).with_edge_cap(3);
        let spec = |edge: &str, i: usize| {
            RaiseSpec::new(
                "edge_activation_failed",
                Severity::Warning,
                format!("edge_activation_failed:{edge}:t{i}"),
                "t",
                Value::Null,
            )
            .edge(edge)
        };
        for i in 0..3 {
            a.raise(spec("e1", i)).await.unwrap();
        }
        assert!(a.raise(spec("e1", 3)).await.is_err(), "e1 is at its share");
        assert_eq!(a.dropped(), 1);
        a.raise(spec("e2", 0)).await.unwrap();
        // Repeats of an existing alert always count.
        assert_eq!(a.raise(spec("e1", 0)).await.unwrap().count, 2);
    }

    /// One device's many alerts leave the other devices' room. It is told once, on the device's newest alert.
    #[tokio::test]
    async fn one_device_cannot_take_another_devices_share_of_a_kind() {
        let (_d, a, _rx) = engine();
        let a = a.with_caps(10, 100).with_group_cap(3);
        let severe = |kind: &str, device: &str, i: usize, severity: Severity| {
            let key = format!("{kind}:{device}:{i}");
            RaiseSpec::new(kind, severity, key, "t", Value::Null)
                .quota(device)
                .seen_on_edge("e1")
        };
        let spec = |kind: &str, device: &str, i: usize| severe(kind, device, i, Severity::Info);
        let omitted = async || {
            let all = a.list(AlertFilter::default(), None, 100).await.unwrap();
            let noted = all.into_iter().filter(|a| a.omitted_since.is_some());
            noted
                .map(|a| (a.dedupe_key, a.omitted_since.unwrap()))
                .collect::<Vec<_>>()
        };
        for i in 0..3 {
            a.raise(spec("category_blocked", "d1", i)).await.unwrap();
        }
        assert!(omitted().await.is_empty());
        assert!(a.raise(spec("category_blocked", "d1", 3)).await.is_err());
        let noted = omitted().await;
        assert_eq!(noted.len(), 1);
        assert_eq!(noted[0].0, "category_blocked:d1:2");
        // Its alerts still repeat and reopen, and the note stays as it is.
        a.resolve("category_blocked:d1:2", None).await.unwrap();
        assert_eq!(a.raise(spec("category_blocked", "d1", 2)).await.unwrap().count, 2);
        assert!(a.raise(spec("category_blocked", "d1", 4)).await.is_err());
        assert_eq!(a.dropped(), 2);
        assert_eq!(omitted().await, noted);
        // Others have room: another device, another kind, an alert of no device, and the device's more severe
        // alerts beside its `info` ones.
        a.raise(spec("category_blocked", "d2", 0)).await.unwrap();
        a.raise(spec("category_answered", "d1", 0)).await.unwrap();
        a.raise(RaiseSpec::new(
            "category_blocked",
            Severity::Warning,
            "none",
            "t",
            Value::Null,
        ))
        .await
        .unwrap();
        assert_eq!(omitted().await, noted);
        a.raise(severe("category_blocked", "d1", 10, Severity::Warning))
            .await
            .unwrap();
        assert_eq!(omitted().await, noted);
        // A resolved alert keeps its place, a deleted one makes room, and the note goes.
        a.resolve("category_blocked:d1:1", None).await.unwrap();
        assert!(a.raise(spec("category_blocked", "d1", 3)).await.is_err());
        assert_eq!(omitted().await, noted);
        for i in [0, 1] {
            let id = a
                .get_by_key(&format!("category_blocked:d1:{i}"))
                .await
                .unwrap()
                .unwrap()
                .id;
            a.delete(vec![id]).await.unwrap();
        }
        a.raise(spec("category_blocked", "d1", 3)).await.unwrap();
        assert!(omitted().await.is_empty());
    }

    /// #2875: the title has the resource's name, and the alert is found by the ID after a rename.
    #[tokio::test]
    async fn a_title_shows_the_name_of_its_resource() {
        let (_d, a, _rx) = engine();
        let rename = async |name: &'static str| {
            a.db.write(move |c| {
                c.execute(
                    "INSERT INTO bundles(id, name, purpose, max_shard_keys) VALUES ('id-1', ?1, 'block', 1)
                     ON CONFLICT(id) DO UPDATE SET name = ?1",
                    [name],
                )?;
                Ok::<_, CoreError>(())
            })
            .await
            .unwrap();
        };
        rename("Kids").await;
        let spec = RaiseSpec::new(
            "bundle_cold_share",
            Severity::Warning,
            "bundle_cold_share:id-1",
            format!("Bundle {}: slow", names::bundle("id-1")),
            serde_json::json!({}),
        )
        .bundle("id-1");
        let first = a.raise(spec.clone()).await.unwrap();
        assert_eq!(first.title, "Bundle Kids: slow");
        rename("Children").await;
        let now = a.clock.now();
        a.condition_following(spec, Some(now), std::time::Duration::ZERO, now)
            .await
            .unwrap();
        let same = a.get_by_key("bundle_cold_share:id-1").await.unwrap().unwrap();
        assert_eq!(
            (same.id, same.title.as_str(), same.count),
            (first.id, "Bundle Children: slow", 1)
        );
    }

    #[tokio::test]
    async fn an_alert_seen_on_several_edges_names_none() {
        // core.md §9 record `edge?`: a record-raised alert names the edge its records came from;
        // once they came from two edges it names none, and later raises from one edge don't give
        // it one (review Q7: `coalesce(edge_id, ?)` kept the first edge, or took one later).
        let (_d, a, _rx) = engine();
        let spec = |key: &str| RaiseSpec::new("category_blocked", Severity::Warning, key, "t", Value::Null);
        assert_eq!(
            a.raise(spec("k1").seen_on_edge("e1"))
                .await
                .unwrap()
                .edge
                .as_deref(),
            Some("e1")
        );
        assert_eq!(
            a.raise(spec("k1").seen_on_edge("e1"))
                .await
                .unwrap()
                .edge
                .as_deref(),
            Some("e1")
        );
        assert_eq!(a.raise(spec("k1").seen_on_edge("e2")).await.unwrap().edge, None);
        assert_eq!(a.raise(spec("k1").seen_on_edge("e1")).await.unwrap().edge, None);
        // A raise that knows no edge changes nothing.
        assert_eq!(a.raise(spec("k1")).await.unwrap().edge, None);
        assert_eq!(
            a.raise(spec("k2").seen_on_edge("e1"))
                .await
                .unwrap()
                .edge
                .as_deref(),
            Some("e1")
        );
        assert_eq!(a.raise(spec("k2")).await.unwrap().edge.as_deref(), Some("e1"));
        // Details that now cover several edges' records (a dnssec_bogus name from another edge).
        let me = a.clone();
        a.db.write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            let edges = ["e1".to_string(), "e2".to_string()];
            assert!(me.update_details_in(&tx, "k2", &Value::Null, &edges, &mut ch)?);
            tx.commit()?;
            Ok::<_, CoreError>(())
        })
        .await
        .unwrap();
        assert_eq!(a.raise(spec("k2").seen_on_edge("e1")).await.unwrap().edge, None);
        assert_eq!(
            a.raise(spec("k4").seen_on_edges(&["e1".into(), "e2".into()]))
                .await
                .unwrap()
                .edge,
            None
        );
        assert_eq!(a.raise(spec("k4").seen_on_edge("e1")).await.unwrap().edge, None);
        // An alert raised before any edge was known takes the first one named.
        assert_eq!(a.raise(spec("k3")).await.unwrap().edge, None);
        assert_eq!(
            a.raise(spec("k3").seen_on_edge("e3"))
                .await
                .unwrap()
                .edge
                .as_deref(),
            Some("e3")
        );
        // An alert about its edge keeps it.
        let about = || RaiseSpec::new("edge_panic", Severity::Warning, "edge_panic:e1", "t", Value::Null);
        assert_eq!(
            a.raise(about().edge("e1")).await.unwrap().edge.as_deref(),
            Some("e1")
        );
        assert_eq!(a.raise(about()).await.unwrap().edge.as_deref(), Some("e1"));
    }

    #[tokio::test]
    async fn changes_in_a_rolled_back_transaction_leave_nothing() {
        // review A6: alert effects commit with what caused them, or not at all.
        let (_d, a, _rx) = engine();
        let spec =
            RaiseSpec::new("edge_panic", Severity::Warning, "edge_panic:e1", "t", Value::Null).edge("e1");
        let me = a.clone();
        let s2 = spec.clone();
        a.db.write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            assert!(me.raise_in(&tx, &s2, &mut ch)?.is_some());
            drop(tx); // rolled back
            Ok::<_, CoreError>(())
        })
        .await
        .unwrap();
        assert!(a.get_by_key(&spec.dedupe_key).await.unwrap().is_none());
        let me = a.clone();
        let s2 = spec.clone();
        let ch =
            a.db.write(move |c| {
                let tx = c.transaction()?;
                let mut ch = Changes::default();
                me.raise_in(&tx, &s2, &mut ch)?;
                tx.commit()?;
                me.committed(&ch);
                Ok::<_, CoreError>(ch)
            })
            .await
            .unwrap();
        assert!(!ch.is_empty());
        a.announce(ch);
        assert!(a.get_by_key(&spec.dedupe_key).await.unwrap().is_some());
        assert_eq!(a.cached(&spec.dedupe_key).await.unwrap(), Some(true));
    }

    #[tokio::test]
    async fn history_stays_bounded_for_a_busy_alert() {
        let (_d, a, _rx) = engine();
        let a = a.with_history_cap(10);
        let spec = RaiseSpec::new("category_blocked", Severity::Warning, "busy", "t", Value::Null);
        for _ in 0..30 {
            a.raise(spec.clone()).await.unwrap();
        }
        let alert = a.get_by_key("busy").await.unwrap().unwrap();
        assert_eq!(alert.count, 30, "count stays exact");
        let (_, hist, dropped) = a.get(alert.id).await.unwrap();
        assert_eq!(hist.len(), 10);
        assert_eq!(hist[0].change, "raised", "the first raise is kept");
        assert_eq!(dropped, 20, "the cut history says how many rows it lost (A-61)");
    }

    #[tokio::test]
    async fn a_raise_and_a_resolve_that_race_leave_the_condition_cache_right() {
        // core.md §9: a condition alert resolves when its condition clears and is raised again
        // when it holds again. The open-set cache must follow commit order, whatever order the
        // callers resume in, or the next raise is suppressed.
        use std::future::Future;
        use std::task::Context;
        let (_d, a, _rx) = engine();
        let now = Timestamp::now();
        let th = std::time::Duration::from_secs(60);
        let spec = RaiseSpec::new(
            "edge_memory_low",
            Severity::Warning,
            "edge_memory_low:e1",
            "low",
            Value::Null,
        )
        .edge("e1");
        // Load the cache.
        assert!(!a.condition(spec.clone(), None, th, now).await.unwrap());
        let resume = a.db.pause_writer();
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut raise = std::pin::pin!(a.raise(spec.clone()));
        assert!(raise.as_mut().poll(&mut cx).is_pending());
        let mut resolve = std::pin::pin!(a.resolve(&spec.dedupe_key, None));
        assert!(resolve.as_mut().poll(&mut cx).is_pending());
        resume.send(()).unwrap();
        // Both committed: raised, then resolved.
        assert!(a.db.ping(std::time::Duration::from_secs(5)).await);
        // The resolve's caller resumes first, the raise's last.
        assert!(resolve.await.unwrap().is_some());
        raise.await.unwrap();
        assert_eq!(
            a.get_by_key(&spec.dedupe_key).await.unwrap().unwrap().state,
            AlertState::Resolved
        );
        // The condition holds again: it is raised again.
        assert!(
            a.condition(
                spec.clone(),
                Some(now - jiff::SignedDuration::from_secs(120)),
                th,
                now
            )
            .await
            .unwrap()
        );
        assert_eq!(
            a.get_by_key(&spec.dedupe_key).await.unwrap().unwrap().state,
            AlertState::Open
        );
    }

    #[test]
    fn kinds_have_types() {
        assert!(is_known_kind("edge_offline"));
        assert!(!is_known_kind("nope"));
        assert_eq!(
            RaiseSpec::new("dnssec_bogus", Severity::Critical, "k", "t", Value::Null).alert_type,
            AlertType::Security
        );
    }

    #[test]
    fn category_answered_key_keeps_exact_unrecorded_names_and_bounds_long_names() {
        let a = category_answered_key(AnsweredBy::Provider("p1"), None, "a.example.com.");
        let b = category_answered_key(AnsweredBy::Provider("p1"), None, "B.Example.Com");
        assert_eq!(a, "category_answered:provider:p1:unrecorded:a.example.com");
        assert_eq!(b, "category_answered:provider:p1:unrecorded:b.example.com");
        assert_ne!(a, b);

        // Escaped binary-label name far longer than 253 bytes stays under MAX_KEY (1024).
        let long_label = "\\001".repeat(240);
        let long_name = format!("{long_label}.example.com");
        assert!(long_name.len() > 900);
        let max_id = "p".repeat(128);
        let max_edge = "e".repeat(128);
        let max_group = "g".repeat(256);
        let dev_key = category_answered_key(
            AnsweredBy::Provider(&max_id),
            Some((&max_edge, &max_group)),
            &long_name,
        );
        let unrec_key = category_answered_key(AnsweredBy::Provider(&max_id), None, &long_name);
        assert!(dev_key.len() <= MAX_KEY, "len={}", dev_key.len());
        assert!(unrec_key.len() <= MAX_KEY, "len={}", unrec_key.len());
        assert!(dev_key.ends_with(":example.com"), "{dev_key}");
        assert!(unrec_key.contains("blake3:"));
        // A device's blocks group on the domain too, and a domain that is long itself is hashed.
        let device = format!("{}/{}", "e".repeat(64), "d".repeat(256));
        assert_eq!(
            category_blocked_key(&device, &long_name),
            category_blocked_key(&device, "example.com")
        );
        let long_domain = category_blocked_key(&device, &format!("{}.com", "\\200".repeat(63)));
        assert!(
            long_domain.len() <= MAX_KEY && long_domain.contains("blake3:"),
            "{long_domain}"
        );
    }

    // An alert resolved by hand whose cause then clears can't be reopened: nothing would resolve
    // it again. Each way a condition is fed clears the mark, while the cause holds it stays.

    /// An open condition whose title changes says what holds now, in place. Other details alone, such as a counter,
    /// don't touch it.
    #[tokio::test]
    async fn an_open_condition_follows_its_title() {
        let (_d, a, _rx) = engine();
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let none = std::time::Duration::ZERO;
        let spec = |title: &str, n: u32| {
            RaiseSpec::new(
                "edge_offline",
                Severity::Warning,
                "edge_offline:e1",
                title,
                serde_json::json!({"n": n}),
            )
        };
        let shown = async || {
            let x = a.get_by_key("edge_offline:e1").await.unwrap().unwrap();
            let changes = a.get(x.id).await.unwrap().1.len();
            (x.title, x.details["n"].as_u64().unwrap(), x.count, changes)
        };
        for in_tx in [false, true] {
            let feed = async |title: &str, n: u32, since: Option<Timestamp>| {
                let spec = spec(title, n);
                if !in_tx {
                    return a.condition(spec, since, none, now).await.unwrap();
                }
                let me = a.clone();
                a.db.write(move |c| {
                    let tx = c.transaction()?;
                    let mut ch = Changes::default();
                    let open = me.condition_in(&tx, &spec, since, none, now, &mut ch)?;
                    tx.commit()?;
                    me.committed(&ch);
                    Ok::<_, CoreError>(open)
                })
                .await
                .unwrap()
            };
            assert!(feed("one", 1, Some(now)).await);
            let (_, _, count, changes) = shown().await;
            assert!(feed("one", 2, Some(now)).await);
            assert_eq!(shown().await, ("one".into(), 1, count, changes));
            assert!(feed("two", 3, Some(now)).await);
            assert_eq!(shown().await, ("two".into(), 3, count, changes));
            assert!(!feed("three", 4, None).await);
            assert_eq!(shown().await.0, "two", "resolved, it keeps what it said");
        }
    }

    fn held_spec(key: &str) -> RaiseSpec {
        RaiseSpec::new("feed_held", Severity::Warning, key, "Feed held", Value::Null)
    }

    /// Raises `spec` and resolves it by hand, as the UI does; returns its id.
    async fn raised_then_resolved_by_hand(a: &Alerts, spec: &RaiseSpec) -> i64 {
        let id = a.raise(spec.clone()).await.unwrap().id;
        assert!(a.resolve_id(id).await.unwrap().resolved_by_hand);
        id
    }

    /// One resolved by hand stays so until it has an entry it didn't show, by name, or more than it can show.
    #[tokio::test]
    async fn an_alert_resolved_by_hand_waits_for_something_new() {
        let (_d, a, _rx) = engine();
        let spec = |files: &[&str], count: usize| {
            let details = serde_json::json!({"files": files, "count": count});
            RaiseSpec::new("feed_files_failing", Severity::Warning, "k", "t", details)
        };
        let sites = |line: u32| {
            let details = serde_json::json!({"files": [{"name": "a", "line": line}], "count": 1});
            RaiseSpec::new("feed_files_failing", Severity::Warning, "sites", "t", details)
        };
        let stays_of = async |spec: RaiseSpec, sorted: bool| {
            a.db.write(move |c| {
                let tx = c.transaction()?;
                let stays = Alerts::stays_resolved_in(&tx, &spec, "files", "count", sorted)?;
                tx.commit()?;
                Ok::<_, CoreError>(stays)
            })
            .await
            .unwrap()
        };
        let stays = async |spec: RaiseSpec| stays_of(spec, false).await;
        assert!(!stays(spec(&["a"], 1)).await, "never raised");
        let id = a.raise(spec(&["a", "b"], 3)).await.unwrap().id;
        assert!(!stays(spec(&["a"], 1)).await, "open");
        a.resolve_id(id).await.unwrap();
        // It named two of some. What moved up when one of those went isn't new.
        for (count, files, now, want) in [
            (3, &["a", "b"][..], 3, true),
            (3, &["b"], 1, true),
            (3, &["a", "c"], 2, true),
            (3, &["a", "c"], 3, false),
            (3, &["c", "d"], 2, false),
            (3, &["a", "b"], 4, false),
            (12, &["b", "c"], 11, true),
            (12, &["c", "d"], 12, false),
            (200, &["c", "d"], 200, false),
        ] {
            raised_then_resolved_by_hand(&a, &spec(&["a", "b"], count)).await;
            assert_eq!(stays(spec(files, now)).await, want, "{count}: {files:?} {now}");
        }
        // By name, one that comes before the last named one wasn't among the others.
        for (files, sorted, want) in [
            (&["a", "b"][..], true, false),
            (&["a", "b"], false, true),
            (&["b", "e"], true, true),
        ] {
            raised_then_resolved_by_hand(&a, &spec(&["b", "d"], 12)).await;
            let now = stays_of(spec(files, 11), sorted).await;
            assert_eq!(now, want, "{files:?}, by name: {sorted}");
        }
        // With less to say it says that, still resolved. So two others are new then.
        let id = raised_then_resolved_by_hand(&a, &spec(&["a", "b"], 12)).await;
        assert!(stays(spec(&["c"], 1)).await);
        let (kept, _, _) = a.get(id).await.unwrap();
        assert!(
            kept.resolved_by_hand && kept.details == spec(&["c"], 1).details,
            "{kept:?}"
        );
        assert!(!stays(spec(&["c", "d", "e"], 3)).await);
        raised_then_resolved_by_hand(&a, &spec(&["a", "b"], 2)).await;
        for (files, count, want) in [
            (&["a", "b"][..], 2, true),
            (&["b"], 1, true),
            (&["a", "c"], 2, false),
            (&["c"], 1, false),
        ] {
            assert_eq!(
                stays(spec(files, count)).await,
                want,
                "all named: {files:?} {count}"
            );
        }
        raised_then_resolved_by_hand(&a, &sites(1)).await;
        assert!(stays(sites(2)).await, "the same site on another line");
    }

    /// The alert `id` is resolved, no longer marked as resolved by hand, and refuses a reopen.
    async fn assert_cause_cleared(a: &Alerts, id: i64) {
        let (alert, _, _) = a.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved, "{alert:?}");
        assert!(!alert.resolved_by_hand, "{alert:?}");
        assert!(
            matches!(a.reopen_id(id).await, Err(CoreError::Conflict(_))),
            "its cause cleared"
        );
    }

    #[tokio::test]
    async fn a_condition_clearing_after_a_resolve_by_hand_refuses_reopen() {
        let (_d, a, _rx) = engine();
        let spec = held_spec("feed_held:cleared");
        let id = raised_then_resolved_by_hand(&a, &spec).await;
        // Nothing evaluated yet: the cause may hold, and the mark stays.
        assert!(a.get(id).await.unwrap().0.resolved_by_hand);

        a.events.coalesced().take();
        let now = Timestamp::now();
        assert!(
            !a.condition(spec.clone(), None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        let told = a.events.coalesced().take().alert.expect("announced");
        assert_eq!(
            told.alerts[0].id, id,
            "an open page reads that it can't be reopened"
        );
        assert_cause_cleared(&a, id).await;

        // Clearing again changes nothing.
        assert!(
            !a.condition(spec.clone(), None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert_cause_cleared(&a, id).await;

        // A condition that never held raises nothing.
        assert!(
            !a.condition(held_spec("feed_held:never"), None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert!(a.get_by_key("feed_held:never").await.unwrap().is_none());

        // A fresh recurrence raises it again.
        assert!(
            a.condition(spec, Some(now), std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        let (alert, _, _) = a.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Open, "{alert:?}");
        assert!(!alert.resolved_by_hand, "{alert:?}");
    }

    #[tokio::test]
    async fn condition_in_clears_a_resolve_by_hand_when_its_cause_clears() {
        let (_d, a, _rx) = engine();
        let spec = held_spec("feed_held:in_tx");
        let id = raised_then_resolved_by_hand(&a, &spec).await;
        let me = a.clone();
        let s = spec.clone();
        let cleared = a.db.write(move |c| {
            let tx = c.transaction()?;
            let mut ch = Changes::default();
            let open = me.condition_in(
                &tx,
                &s,
                None,
                std::time::Duration::ZERO,
                Timestamp::now(),
                &mut ch,
            )?;
            tx.commit()?;
            me.committed(&ch);
            Ok::<_, CoreError>(open)
        });
        assert!(!cleared.await.unwrap());
        assert_cause_cleared(&a, id).await;

        // Raised again and resolved by hand: until its cause is seen to clear, it can be reopened.
        let now = Timestamp::now();
        assert!(
            a.condition(spec.clone(), Some(now), std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert!(a.resolve_id(id).await.unwrap().resolved_by_hand);
        assert!(a.get(id).await.unwrap().0.resolved_by_hand);
        assert_eq!(a.reopen_id(id).await.unwrap().state, AlertState::Open);
    }

    #[tokio::test]
    async fn condition_following_and_bulk_resolves_by_hand_clear_when_their_cause_clears() {
        let (_d, a, _rx) = engine();
        let now = Timestamp::now();
        let one = held_spec("feed_held:bulk1");
        let two = held_spec("feed_held:bulk2");
        let id1 = a.raise(one.clone()).await.unwrap().id;
        let id2 = a.raise(two.clone()).await.unwrap().id;
        let (done, missing) = a.resolve_ids(vec![id1, id2]).await.unwrap();
        assert_eq!((done, missing), (vec![id1, id2], vec![]));

        assert!(
            !a.condition_following(one, None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert_cause_cleared(&a, id1).await;
        // The other's cause wasn't evaluated: it can still be reopened.
        assert!(a.get(id2).await.unwrap().0.resolved_by_hand);
        assert_eq!(a.reopen_id(id2).await.unwrap().state, AlertState::Open);

        // Resolved in bulk again, then its condition clears.
        a.resolve_ids(vec![id2]).await.unwrap();
        assert!(a.get(id2).await.unwrap().0.resolved_by_hand);
        assert!(
            !a.condition(two, None, std::time::Duration::ZERO, now)
                .await
                .unwrap()
        );
        assert_cause_cleared(&a, id2).await;
    }
}
