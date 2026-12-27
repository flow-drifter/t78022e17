//! UniFi event-time topology on core (#729): each edge's timestamped moves
//! (`POST /v1/unifi/topology`), and a record's device context at its own time.
//!
//! - **Storage** ([`store_batch`]): one `unifi_topology` row per change of where a MAC is
//!   attached, kept once by the edge's event key; an event that repeats the MAC's state at its
//!   time adds nothing, so overlapping, repeated and resumed reads leave the same rows. The
//!   intervals the history was read in full, and snapshots at most [`SNAPSHOT_GAP_MS`] apart,
//!   are `unifi_topology_spans`; what the edge couldn't read is `unifi_topology_gaps`. A
//!   snapshot the edge couldn't diff (`snapshot_macs`) marks as departed each connected MAC the
//!   read didn't list ([`departed`]).
//! - **Retention** (`crate::retention`): rows older than the query-log window go, except each
//!   MAC's last one before it (its state at the window's start), its last snapshot, its last
//!   connected one and the last place it was connected at, while the MAC is still in use: it has
//!   rows in the window, or it is connected, the site's complete reads list it and the site's
//!   topology is still collected. A switch port's last snapshot before the window stays while a
//!   history row needs its label, and with it its MAC's last row. Nothing else outlives the window but
//!   the contexts alerts keep.
//! - **Generations**: a batch is stored only under the controller generation in force when it
//!   arrives (checked in the storing transaction), and rows, spans and gaps keep it. Every join
//!   stays within one generation, so a new controller reusing site and MAC ids never joins
//!   another's history.
//! - **Join** ([`context_at`]): on the record's edge, the generation and site of the assignment
//!   it names (never one guessed from its time: a record without a stored assignment has the
//!   explicit gap `no_assignment` or `assignment_unknown`), its MAC and its time. Only rows at or before the
//!   record's time count: a later position never establishes an earlier location. The MAC is
//!   the one the edge saw on ingress (`identity: observed`), else the one MAC whose snapshot at
//!   the time held the source address on the record's network (`inferred`); an address several
//!   MACs held then is `address_reused` and names none. The location is `observed` when the
//!   topology covers the time, `stale` when only an earlier row does (with the gap's reason),
//!   `unknown` without one. Events within [`CLOCK_TOLERANCE_MS`] of the record that disagree,
//!   or from a controller clock ahead, flag `clock_ambiguous`. Devices sharing a wired port then
//!   are listed up to [`MAX_NEIGHBOURS`], bridged guests included; translated traffic shows only
//!   the host the edge saw. Uplinks are followed up to [`MAX_PARENTS`] hops.
//! - **Membership** ([`store_membership`]): each complete read's client groups and device tags,
//!   by MAC, one `unifi_membership` row per change, kept apart from the topology; the join gives
//!   what the device was a member of at the record's time (the latest read at or before it,
//!   never a later one), and none when no read before it listed the device.
//! - **Port labels**: a snapshot's uplink names its switch port's label; a history row, which
//!   carries none, takes the label the latest snapshot at or before the record's time gave that port.
//! - **Alerts** ([`capture_in`]): a record-raised alert keeps the context of its earliest record
//!   (`alert_device_context`), so it outlives the history. While its location
//!   isn't `observed`, a later batch may still fill it from evidence at or before its time, for
//!   [`ENRICH_MS`] ([`enrich_in`]).
//!
//! `check` records and transition-only records never reach the join: it reads `events` records
//! only, so topology never names a device for a lookup the query log doesn't keep.

use std::collections::BTreeSet;

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use picket_api::unifi::{
    CLOCK_TOLERANCE_MS, MAX_NEIGHBOURS, MAX_PARENTS, PORT_LAG_MS, SNAPSHOT_GAP_MS, Topology, TopologyAck,
    TopologyEvent, TopologyKind, TopologySource,
};
use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Serialize;

use crate::edge_api::EdgePeer;
use crate::edge_api::api::error;
use crate::error::CoreError;
use crate::logs::record::Rec;
use crate::state::SharedState;

/// How long after its record's time an alert's context may still be filled by late topology.
pub const ENRICH_MS: i64 = 6 * 3_600_000;
/// Rows an enrichment pass revisits at most.
const ENRICH_BATCH: i64 = 256;
/// MACs read as possibly sharing a port, or holding an address, at most.
const MAX_CANDIDATES: i64 = 256;

// ---------------------------------------------------------------------------------------------
// Ingest

pub async fn ingest(
    State(state): State<SharedState>,
    Extension(peer): Extension<EdgePeer>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let take = take_topology(state.clone(), peer.clone(), headers, body);
    super::ingest::one_upload(&state, &peer, take).await
}

async fn take_topology(state: SharedState, peer: EdgePeer, headers: HeaderMap, body: Body) -> Response {
    if !state.clock.synced() {
        return super::ingest::clock_unsynced("topology");
    }
    let t = match super::ingest::decode_upload(
        &state,
        &peer,
        &headers,
        body,
        super::ingest::Kind {
            what: "topology",
            of: "a topology",
            shape: picket_api::unifi::TOPOLOGY_SHAPE,
        },
        |t: Topology| {
            t.check()
                .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, "invalid", e))?;
            Ok(t)
        },
    )
    .await
    {
        Ok(t) => t,
        Err(r) => return r,
    };
    enum Outcome {
        Stored(TopologyAck),
        KeyGone,
        StaleGeneration,
        WrongSite,
    }
    let now = state.clock.now();
    if dated_ahead(&t, now.as_second()) {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "future",
            "the topology is dated ahead of core's clock",
        );
    }
    let edge = peer.edge_id.clone();
    let key = peer.fingerprint.clone();
    let alerts = state.alerts.clone();
    match state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            if !crate::edges::status::key_holds(&tx, &edge, &key)? {
                return Ok::<_, CoreError>(Outcome::KeyGone);
            }
            // Read under a controller since replaced: the edge reads again under the new one.
            // So it does while it isn't known which console answers at a new address.
            if !super::store::controller(&tx, &edge)?
                .is_some_and(|c| c.generation == t.generation && c.proven())
            {
                return Ok(Outcome::StaleGeneration);
            }
            // Only the site the edge's snapshot is of: its controller's one site.
            if super::store::snapshot_site(&tx, &edge)?.as_deref() != Some(t.site.as_str()) {
                return Ok(Outcome::WrongSite);
            }
            let ack = store_batch(&tx, &t, now.as_millisecond())?;
            let touched = enrich_in(&tx, &t.generation, &t.site, now.as_millisecond())?;
            tx.commit()?;
            alerts.evidence_changed(c, &touched);
            Ok(Outcome::Stored(ack))
        })
        .await
    {
        Ok(Outcome::Stored(ack)) => (StatusCode::OK, Json(ack)).into_response(),
        Ok(Outcome::KeyGone) => crate::edge_api::api::key_gone(),
        Ok(Outcome::WrongSite) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "the site isn't the one the edge's last stored controller read is of",
        ),
        Ok(Outcome::StaleGeneration) => error(
            StatusCode::CONFLICT,
            "stale_generation",
            "the topology was read under a UniFi controller since replaced",
        ),
        Err(e) => {
            tracing::warn!(edge = %peer.edge_id, error = %e, "a UniFi topology batch wasn't stored; the edge sends it again");
            super::ingest::retry(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                e.to_string(),
            ))
        }
    }
}

/// Whether anything in `t` is dated more than [`super::MAX_SKEW_S`] ahead of `now_s`. An edge reads
/// history up to its own time only, so then its clock, or core's, is wrong: it keeps its place and
/// reads that history again. Retention goes by these times, so such a row would stay for good.
fn dated_ahead(t: &Topology, now_s: i64) -> bool {
    let times = t.events.iter().map(|e| e.at_ms);
    times
        .chain(t.gaps.iter().map(|g| g.to_ms))
        .chain(t.snapshot_ms)
        .chain(t.history_to_ms)
        .any(|ms| ms.div_euclid(1000) > now_s.saturating_add(super::MAX_SKEW_S))
}

// ---------------------------------------------------------------------------------------------
// Storage

fn ts_ms(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .map(|t| crate::util::ts(&t))
        .unwrap_or_default()
}

/// A stored row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub id: i64,
    pub at_ms: i64,
    pub mac: String,
    pub kind: TopologyKind,
    pub source: TopologySource,
    pub device: bool,
    pub name: Option<String>,
    pub network: Option<String>,
    pub wired: Option<bool>,
    pub switch_mac: Option<String>,
    pub port: Option<u16>,
    pub ap_mac: Option<String>,
    pub essid: Option<String>,
    pub clock_ahead: bool,
    pub port_name: Option<String>,
}

const ROW_COLS: &str = "id, at_ms, mac, kind, source, device, name, network_id, wired, switch_mac, port, ap_mac, essid, clock_ahead, port_name";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        at_ms: r.get(1)?,
        mac: r.get(2)?,
        kind: TopologyKind::parse(&r.get::<_, String>(3)?).unwrap_or_default(),
        source: TopologySource::parse(&r.get::<_, String>(4)?).unwrap_or_default(),
        device: r.get::<_, i64>(5)? != 0,
        name: r.get(6)?,
        network: r.get(7)?,
        wired: r.get::<_, Option<i64>>(8)?.map(|w| w != 0),
        switch_mac: r.get(9)?,
        port: r.get::<_, Option<i64>>(10)?.and_then(|p| u16::try_from(p).ok()),
        ap_mac: r.get(11)?,
        essid: r.get(12)?,
        clock_ahead: r.get::<_, i64>(13)? != 0,
        port_name: r.get(14)?,
    })
}

impl Row {
    fn connected(&self) -> bool {
        self.kind != TopologyKind::Disconnected
    }

    /// Whether both say it is in the same place: what makes two rows the same state.
    /// History rows carry no port label, so only snapshot-to-snapshot comparison requires
    /// identical `port_name` (treating a removed port label as a change).
    fn same_place(&self, o: &Row) -> bool {
        self.connected() == o.connected()
            && self.network == o.network
            && self.wired == o.wired
            && self.switch_mac == o.switch_mac
            && self.port == o.port
            && self.ap_mac == o.ap_mac
            && self.essid == o.essid
            && (self.port_name == o.port_name
                || (self.source != TopologySource::Snapshot && self.port_name.is_none())
                || (o.source != TopologySource::Snapshot && o.port_name.is_none()))
    }
}

/// A controller generation and one of its sites: what every topology row, span and gap
/// belongs to.
#[derive(Clone, Copy, Debug)]
pub struct Scope<'a> {
    pub generation: &'a str,
    pub site: &'a str,
}

/// `mac`'s last row at or before `at_ms` (the later of two at one time).
pub fn state_at(c: &Connection, s: Scope<'_>, mac: &str, at_ms: i64) -> rusqlite::Result<Option<Row>> {
    c.prepare_cached(&format!(
        "SELECT {ROW_COLS} FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND mac = ?3 AND at_ms <= ?4
         ORDER BY at_ms DESC, id DESC LIMIT 1"
    ))?
    .query_row(params![s.generation, s.site, mac, at_ms], row)
    .optional()
}

fn ips_of(c: &Connection, id: i64) -> rusqlite::Result<BTreeSet<String>> {
    c.prepare_cached("SELECT ip FROM unifi_topology_ips WHERE topology_id = ?1")?
        .query_map([id], |r| r.get(0))?
        .collect()
}

/// `mac`'s last snapshot at or before `at_ms`: history rows never say which addresses it had.
fn snapshot_at(c: &Connection, s: Scope<'_>, mac: &str, at_ms: i64) -> rusqlite::Result<Option<Row>> {
    c.prepare_cached(&format!(
        "SELECT {ROW_COLS} FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND mac = ?3
         AND at_ms <= ?4 AND source = 'snapshot' ORDER BY at_ms DESC, id DESC LIMIT 1"
    ))?
    .query_row(params![s.generation, s.site, mac, at_ms], row)
    .optional()
}

/// `mac`'s last connected snapshot at or before `at_ms`, used when a history row has no name.
fn connected_snapshot_at(
    c: &Connection,
    s: Scope<'_>,
    mac: &str,
    at_ms: i64,
) -> rusqlite::Result<Option<Row>> {
    c.prepare_cached(&format!(
        "SELECT {ROW_COLS} FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND mac = ?3
         AND at_ms <= ?4 AND source = 'snapshot' AND kind != 'disconnected' ORDER BY at_ms DESC, id DESC LIMIT 1"
    ))?
    .query_row(params![s.generation, s.site, mac, at_ms], row)
    .optional()
}

fn row_name(c: &Connection, s: Scope<'_>, r: &Row) -> rusqlite::Result<Option<String>> {
    if r.name.is_some() || (r.source == TopologySource::Snapshot && r.connected()) {
        return Ok(r.name.clone());
    }
    Ok(connected_snapshot_at(c, s, &r.mac, r.at_ms)?.and_then(|snap| snap.name))
}

/// The addresses [`snapshot_at`] gives `mac`.
fn snapshot_ips(c: &Connection, s: Scope<'_>, mac: &str, at_ms: i64) -> rusqlite::Result<BTreeSet<String>> {
    snapshot_at(c, s, mac, at_ms)?.map_or_else(|| Ok(BTreeSet::new()), |r| ips_of(c, r.id))
}

/// Stores one checked batch (module docs).
pub fn store_batch(c: &Connection, t: &Topology, now_ms: i64) -> rusqlite::Result<TopologyAck> {
    let mut ack = TopologyAck {
        batch_id: t.batch_id.clone(),
        ..Default::default()
    };
    let received = ts_ms(now_ms);
    let scope = Scope {
        generation: &t.generation,
        site: &t.site,
    };
    let mut events: Vec<&TopologyEvent> = t.events.iter().collect();
    events.sort_by_key(|e| e.at_ms);
    for e in events {
        let known = c
            .prepare_cached(
                "SELECT 1 FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND event_key = ?3",
            )?
            .exists(params![t.generation, t.site, e.key])?;
        if known {
            ack.duplicates += 1;
            continue;
        }
        let new = Row {
            at_ms: e.at_ms,
            mac: e.mac.clone(),
            kind: e.kind,
            source: e.source,
            device: e.device,
            name: e.name.clone(),
            network: e.network.clone(),
            wired: e.wired,
            switch_mac: e.uplink.switch_mac.clone(),
            port: e.uplink.port,
            ap_mac: e.uplink.ap_mac.clone(),
            essid: e.uplink.essid.clone(),
            port_name: e.uplink.port_name.clone(),
            ..Default::default()
        };
        let ips: BTreeSet<String> = e
            .ips
            .iter()
            .map(|ip| picket_rules::ip::canonical_ip(*ip).to_string())
            .collect();
        if let Some(prev) = state_at(c, scope, &e.mac, e.at_ms)?
            && prev.same_place(&new)
            && (e.source == TopologySource::History
                || (prev.name == new.name
                    && row_name(c, scope, &prev)? == new.name
                    && prev.device == new.device
                    && snapshot_ips(c, scope, &e.mac, e.at_ms)? == ips
                    && latest_port_snapshot_label(c, scope, &new, e.at_ms)? == new.port_name))
            && !e.clock_ahead
        {
            ack.duplicates += 1;
            continue;
        }
        c.prepare_cached(
            "INSERT INTO unifi_topology(generation, site_id, event_key, at_ms, at, mac, kind, source, device, name,
                network_id, wired, switch_mac, port, ap_mac, essid, clock_ahead, received_at, port_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        )?
        .execute(params![
            t.generation,
            t.site,
            e.key,
            e.at_ms,
            ts_ms(e.at_ms),
            e.mac,
            e.kind.as_str(),
            e.source.as_str(),
            e.device,
            e.name,
            e.network,
            e.wired,
            e.uplink.switch_mac,
            e.uplink.port,
            e.uplink.ap_mac,
            e.uplink.essid,
            e.clock_ahead,
            received,
            e.uplink.port_name,
        ])?;
        let id = c.last_insert_rowid();
        for ip in &ips {
            c.prepare_cached("INSERT OR IGNORE INTO unifi_topology_ips(topology_id, ip) VALUES (?1, ?2)")?
                .execute(params![id, ip])?;
        }
        ack.stored += 1;
    }
    if let (Some(read), Some(at), Some(macs)) = (&t.snapshot_read, t.snapshot_ms, &t.snapshot_macs) {
        ack.stored += departed(c, scope, read, at, macs, &received)?;
    }
    if let Some(at) = t.snapshot_ms {
        add_span(c, scope, "snapshot", at, at, SNAPSHOT_GAP_MS)?;
    }
    if let (Some(from), Some(to)) = (t.history_from_ms, t.history_to_ms) {
        add_span(c, scope, "history", from, to, 0)?;
    }
    for g in &t.gaps {
        let exists = c
            .prepare_cached(
                "SELECT 1 FROM unifi_topology_gaps WHERE generation = ?1 AND site_id = ?2 AND from_ms = ?3 AND to_ms = ?4
                   AND reason = ?5",
            )?
            .exists(params![t.generation, t.site, g.from_ms, g.to_ms, g.reason])?;
        if !exists {
            c.prepare_cached(
                "INSERT INTO unifi_topology_gaps(generation, site_id, from_ms, to_ms, to_at, reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                t.generation,
                t.site,
                g.from_ms,
                g.to_ms,
                ts_ms(g.to_ms),
                g.reason
            ])?;
        }
    }
    Ok(ack)
}

/// Marks as disconnected at `at_ms` each MAC whose state then is connected but that the complete
/// read `read` didn't list (`macs`, every MAC it listed): the edge had no snapshot to diff
/// against, so it couldn't send their departures. A MAC whose last change is a history event
/// within [`PORT_LAG_MS`] before the read is left as it is: the read may not show it yet.
fn departed(
    c: &Connection,
    s: Scope<'_>,
    read: &str,
    at_ms: i64,
    macs: &[String],
    received: &str,
) -> rusqlite::Result<u32> {
    let listed: BTreeSet<&str> = macs.iter().map(String::as_str).collect();
    let connected: Vec<(String, bool)> = c
        .prepare_cached(
            "SELECT t.mac, t.device FROM unifi_topology t WHERE t.generation = ?1 AND t.site_id = ?2 AND t.at_ms < ?3
               AND t.kind != 'disconnected' AND NOT (t.source = 'history' AND t.at_ms >= ?3 - ?4)
               AND NOT EXISTS (SELECT 1 FROM unifi_topology n WHERE n.generation = t.generation
                 AND n.site_id = t.site_id AND n.mac = t.mac AND n.at_ms <= ?3
                 AND (n.at_ms > t.at_ms OR (n.at_ms = t.at_ms AND n.id > t.id)))",
        )?
        .query_map(params![s.generation, s.site, at_ms, PORT_LAG_MS], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? != 0))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut stored = 0;
    for (mac, device) in connected {
        if listed.contains(mac.as_str()) {
            continue;
        }
        stored += c
            .prepare_cached(
                "INSERT OR IGNORE INTO unifi_topology(generation, site_id, event_key, at_ms, at, mac, kind, source,
                    device, clock_ahead, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'disconnected', 'snapshot', ?7, 0, ?8)",
            )?
            .execute(params![
                s.generation,
                s.site,
                format!("s:{read}:{mac}"),
                at_ms,
                ts_ms(at_ms),
                mac,
                device,
                received
            ])?;
    }
    Ok(u32::try_from(stored).unwrap_or(u32::MAX))
}

/// Adds `[from, to]` to the scope's spans of `kind`, merged with every span within `join` of it.
fn add_span(c: &Connection, s: Scope<'_>, kind: &str, from: i64, to: i64, join: i64) -> rusqlite::Result<()> {
    let near: Vec<(i64, i64, i64)> = c
        .prepare_cached(
            "SELECT id, from_ms, to_ms FROM unifi_topology_spans
             WHERE generation = ?1 AND site_id = ?2 AND kind = ?3 AND to_ms >= ?4 - ?6 AND from_ms <= ?5 + ?6",
        )?
        .query_map(params![s.generation, s.site, kind, from, to, join], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let (mut lo, mut hi) = (from, to);
    for (id, f, t) in near {
        lo = lo.min(f);
        hi = hi.max(t);
        c.prepare_cached("DELETE FROM unifi_topology_spans WHERE id = ?1")?
            .execute([id])?;
    }
    c.prepare_cached(
        "INSERT INTO unifi_topology_spans(generation, site_id, kind, from_ms, to_ms, to_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![s.generation, s.site, kind, lo, hi, ts_ms(hi)])?;
    Ok(())
}

fn covered(c: &Connection, s: Scope<'_>, at_ms: i64) -> rusqlite::Result<bool> {
    c.prepare_cached(
        "SELECT 1 FROM unifi_topology_spans WHERE generation = ?1 AND site_id = ?2 AND from_ms <= ?3 AND to_ms >= ?3",
    )?
    .exists(params![s.generation, s.site, at_ms])
}

fn gap_at(c: &Connection, s: Scope<'_>, at_ms: i64) -> rusqlite::Result<Option<String>> {
    c.prepare_cached(
        "SELECT reason FROM unifi_topology_gaps WHERE generation = ?1 AND site_id = ?2 AND from_ms <= ?3
           AND to_ms >= ?3
         ORDER BY to_ms - from_ms DESC LIMIT 1",
    )?
    .query_row(params![s.generation, s.site, at_ms], |r| r.get(0))
    .optional()
}

// ---------------------------------------------------------------------------------------------
// The join

/// How the context knows the device's MAC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    /// Neither the record nor an address held by one MAC names it.
    #[default]
    Unknown,
    /// The one MAC whose snapshot at the time held the source address.
    Inferred,
    /// The edge saw it on the query's ingress link.
    Observed,
}

/// How the context knows where the device was.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// No row at or before the time.
    #[default]
    Unknown,
    /// An earlier row, but the time isn't covered (see `gap`), or the device had left.
    Stale,
    /// A row at or before the time, and the topology covers the time.
    Observed,
}

/// The weaker of identity and location.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    #[default]
    Unknown,
    Stale,
    Inferred,
    Observed,
}

/// A device sharing the port at the time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Neighbour {
    pub mac: String,
    pub name: Option<String>,
    /// A UniFi device rather than a client.
    pub device: bool,
}

/// One uplink hop: the UniFi device (switch or access point) above, and the port on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Hop {
    pub mac: String,
    pub name: Option<String>,
    /// The port on this device the one below is attached to; null for an access point.
    pub port: Option<u16>,
    /// That port's label at the time, when a read gave one.
    pub port_name: Option<String>,
}

/// A record's device and where it was at the record's time (module docs).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DeviceContext {
    pub edge: String,
    /// The controller generation of the assignment the record names: what the join stayed in.
    #[serde(skip)]
    #[schemars(skip)]
    pub generation: Option<String>,
    /// The UniFi site (controller id) the edge served; null when it served none.
    pub site: Option<String>,
    /// The record's time.
    pub at: String,
    /// The record (its id in the log search; it may have gone with the query log).
    pub record: String,
    pub source_addr: String,
    pub mac: Option<String>,
    pub device_key: Option<String>,
    pub network: Option<String>,
    /// The assignment (revision) the profile was chosen under.
    pub assignment: Option<String>,
    pub profile: Option<String>,
    pub selected: Option<String>,
    pub refusal: Option<String>,
    pub identity: Identity,
    pub location: Location,
    pub confidence: Confidence,
    /// Digest of the icon selected at the time, independent of later controller changes.
    pub icon: Option<String>,
    /// The controller's name for it at the time.
    pub name: Option<String>,
    /// A UniFi device rather than a client; null when unknown.
    pub device: Option<bool>,
    pub wired: Option<bool>,
    pub switch_mac: Option<String>,
    pub port: Option<u16>,
    /// The switch port's label at the time, when a read gave one.
    pub port_name: Option<String>,
    pub ap_mac: Option<String>,
    pub essid: Option<String>,
    /// From when the location holds (the row it rests on).
    pub located_at: Option<String>,
    /// Uplinks above it, nearest first.
    pub parents: Vec<Hop>,
    /// The client group ids (a UniFi device's tag ids) the latest complete read at or before the
    /// record's time listed it in, mapped or not, sorted; empty when in none or not known.
    pub membership: Vec<String>,
    /// The time of that read; null when no read at or before the record's time listed the device.
    pub membership_at: Option<String>,
    /// Others on its wired port then, at most `unifi::MAX_NEIGHBOURS`.
    pub neighbours: Vec<Neighbour>,
    /// A gap may reflect `ports_unsupported`, `ports_forbidden`, `ports_unrecognised`,
    /// `truncated`, `unsupported`, `forbidden`, `backfill_bound` (the edge's
    /// reasons), `not_observed` (no read covers it), `no_assignment` (the record names no
    /// assignment), `assignment_unknown` (core no longer keeps the one it names), `no_identity`.
    pub gap: Option<String>,
    /// `address_reused`, `clock_ambiguous`, `disconnected`, `neighbours_truncated`.
    pub flags: Vec<String>,
    /// When core worked it out.
    pub resolved_at: String,
}

/// What the join reads of a record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub edge: String,
    pub at: String,
    pub at_ms: i64,
    pub record: String,
    pub source_addr: String,
    pub mac: Option<String>,
    pub device_key: Option<String>,
    pub network: Option<String>,
    pub assignment: Option<String>,
    pub profile: Option<String>,
    pub selected: Option<String>,
    pub refusal: Option<String>,
}

impl Facts {
    /// Record `r`'s facts.
    pub fn of(r: &Rec) -> Self {
        let hour = crate::util::parse_ts(&r.ts);
        Self {
            edge: r.edge.clone(),
            at: r.ts.clone(),
            at_ms: hour.map_or(0, |t| t.as_millisecond()),
            record: r.api_id(),
            source_addr: r.client_ip.clone(),
            mac: r.mac.clone(),
            device_key: r.device_key.clone(),
            network: r.network.clone(),
            assignment: r.assignment.clone(),
            profile: r.profile.clone(),
            selected: r.selected.clone(),
            refusal: r.refusal.clone(),
        }
    }

    /// The record carries evidence of the device or its place (or of why it was refused).
    pub fn recorded(&self) -> bool {
        self.assignment.is_some() || self.refusal.is_some() || self.mac.is_some() || self.network.is_some()
    }
}

/// The controller generation and site of the assignment the record names, on its edge; else
/// the gap: `no_assignment` (it names none) or `assignment_unknown` (core doesn't keep it). The
/// site is never guessed from the record's time: an assignment issued near it may be another
/// controller's, or not the one the edge applied.
pub fn scope_of(c: &Connection, f: &Facts) -> rusqlite::Result<Result<(String, String), &'static str>> {
    let Some(a) = &f.assignment else {
        return Ok(Err("no_assignment"));
    };
    Ok(c.prepare_cached(
        "SELECT generation, site_id FROM unifi_assignments WHERE edge_id = ?1 AND assignment_id = ?2",
    )?
    .query_row(params![f.edge, a], |r| Ok((r.get(0)?, r.get(1)?)))
    .optional()?
    .ok_or("assignment_unknown"))
}

/// The one MAC whose snapshot at `at_ms` held `ip` (on `network`, when known); `Err(())` when
/// several did.
fn mac_for_addr(
    c: &Connection,
    s: Scope<'_>,
    ip: &str,
    network: Option<&str>,
    at_ms: i64,
) -> rusqlite::Result<Result<Option<String>, ()>> {
    let candidates: Vec<String> = c
        .prepare_cached(
            "SELECT DISTINCT t.mac FROM unifi_topology_ips i JOIN unifi_topology t ON t.id = i.topology_id
             WHERE i.ip = ?1 AND t.generation = ?2 AND t.site_id = ?3 AND t.at_ms <= ?4 LIMIT ?5",
        )?
        .query_map(
            params![ip, s.generation, s.site, at_ms, MAX_CANDIDATES + 1],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    if i64::try_from(candidates.len()).unwrap_or(i64::MAX) > MAX_CANDIDATES {
        return Ok(Err(()));
    }
    let mut found = Vec::new();
    for m in candidates {
        // Its last snapshot at the time, and nothing after it saying it left.
        let Some(snap) = snapshot_at(c, s, &m, at_ms)? else {
            continue;
        };
        if !snap.connected() || !ips_of(c, snap.id)?.contains(ip) {
            continue;
        }
        if network.is_some() && snap.network.as_deref() != network {
            continue;
        }
        if let Some(latest) = state_at(c, s, &m, at_ms)? {
            if !latest.connected() {
                continue;
            }
            if let Some(latest_net) = latest.network.as_deref()
                && (network.is_some_and(|n| n != latest_net)
                    || snap.network.as_deref().is_some_and(|n| n != latest_net))
            {
                continue;
            }
        }
        found.push(m);
    }
    Ok(match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        _ => Err(()),
    })
}

/// The record's device context at its time (module docs).
pub fn context_at(c: &Connection, f: &Facts, now: &str) -> rusqlite::Result<DeviceContext> {
    let scope = scope_of(c, f)?;
    let mut ctx = DeviceContext {
        edge: f.edge.clone(),
        generation: scope.as_ref().ok().map(|(g, _)| g.clone()),
        site: scope.as_ref().ok().map(|(_, s)| s.clone()),
        at: f.at.clone(),
        record: f.record.clone(),
        source_addr: f.source_addr.clone(),
        mac: f.mac.clone(),
        device_key: f.device_key.clone(),
        network: f.network.clone(),
        assignment: f.assignment.clone(),
        profile: f.profile.clone(),
        selected: f.selected.clone(),
        refusal: f.refusal.clone(),
        resolved_at: now.to_owned(),
        ..Default::default()
    };
    let mut flags = BTreeSet::new();
    let key_mac = f
        .device_key
        .as_deref()
        .and_then(|k| k.strip_prefix("mac:"))
        .filter(|m| picket_api::unifi::is_mac(m));
    let mac = match (f.mac.as_deref(), key_mac) {
        (Some(m), _) | (None, Some(m)) => {
            ctx.identity = Identity::Observed;
            Some(m.to_owned())
        }
        (None, None) => None,
    };
    let (generation, site) = match scope {
        Ok(s) => s,
        Err(gap) => {
            ctx.gap = Some(gap.into());
            ctx.flags = flags.into_iter().map(str::to_owned).collect();
            ctx.confidence = confidence(ctx.identity, ctx.location);
            return Ok(ctx);
        }
    };
    let sc = Scope {
        generation: &generation,
        site: &site,
    };
    let mac = match mac {
        Some(m) => Some(m),
        None => match mac_for_addr(c, sc, &f.source_addr, f.network.as_deref(), f.at_ms)? {
            Ok(Some(m)) => {
                ctx.identity = Identity::Inferred;
                Some(m)
            }
            Ok(None) => None,
            Err(()) => {
                flags.insert("address_reused");
                None
            }
        },
    };
    ctx.mac = mac.clone();
    let Some(mac) = mac else {
        ctx.gap = Some("no_identity".into());
        ctx.flags = flags.into_iter().map(str::to_owned).collect();
        return Ok(ctx);
    };
    if let Some((objects, at_ms, icon)) = membership_at(c, sc, &mac, f.at_ms)? {
        ctx.icon = icon;
        ctx.membership = split_list(Some(objects));
        ctx.membership_at = Some(ts_ms(at_ms));
    }
    let now_row = state_at(c, sc, &mac, f.at_ms)?;
    // Disagreeing events too close to the record to order against it.
    let close: Vec<Row> = c
        .prepare_cached(&format!(
            "SELECT {ROW_COLS} FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND mac = ?3
               AND at_ms > ?4 - ?5 AND at_ms <= ?4 + ?5"
        ))?
        .query_map(params![generation, site, mac, f.at_ms, CLOCK_TOLERANCE_MS], row)?
        .collect::<rusqlite::Result<_>>()?;
    if close
        .iter()
        .any(|r| r.clock_ahead || now_row.as_ref().is_none_or(|n| !n.same_place(r)))
        || now_row.as_ref().is_some_and(|r| r.clock_ahead)
    {
        flags.insert("clock_ambiguous");
    }
    let Some(mut at) = now_row else {
        ctx.gap = Some(gap_at(c, sc, f.at_ms)?.unwrap_or_else(|| "not_observed".into()));
        ctx.flags = flags.into_iter().map(str::to_owned).collect();
        ctx.confidence = confidence(ctx.identity, ctx.location);
        return Ok(ctx);
    };
    if !at.connected() {
        flags.insert("disconnected");
        ctx.location = Location::Stale;
        // Its last place before it left.
        if let Some(before) = c
            .prepare_cached(&format!(
                "SELECT {ROW_COLS} FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND mac = ?3
                 AND at_ms <= ?4 AND kind != 'disconnected' ORDER BY at_ms DESC, id DESC LIMIT 1"
            ))?
            .query_row(params![generation, site, mac, f.at_ms], row)
            .optional()?
        {
            at = before;
        }
    } else if covered(c, sc, f.at_ms)? {
        ctx.location = Location::Observed;
    } else {
        ctx.location = Location::Stale;
        ctx.gap = Some(gap_at(c, sc, f.at_ms)?.unwrap_or_else(|| "not_observed".into()));
    }
    ctx.name = row_name(c, sc, &at)?;
    ctx.device = Some(at.device);
    ctx.wired = at.wired;
    ctx.switch_mac = at.switch_mac.clone();
    ctx.port = at.port;
    ctx.port_name = port_label(c, sc, &at, f.at_ms)?;
    ctx.ap_mac = at.ap_mac.clone();
    ctx.essid = at.essid.clone();
    ctx.located_at = Some(ts_ms(at.at_ms));
    if ctx.network.is_none() {
        ctx.network = at.network.clone();
    }
    // Who is on the port now never shared it with a device that had left it.
    if !flags.contains("disconnected") {
        port_neighbours(c, sc, &at, f.at_ms, &mut ctx, &mut flags)?;
    }
    // Uplinks.
    let mut seen = BTreeSet::from([mac.clone()]);
    // The hop above a row: its switch and port (with the port's label), or its access point.
    let hop_of = |c: &Connection, r: &Row| -> rusqlite::Result<Option<Hop>> {
        Ok(match (&r.switch_mac, &r.ap_mac) {
            (Some(m), _) => Some(Hop {
                mac: m.clone(),
                name: None,
                port: r.port,
                port_name: port_label(c, sc, r, f.at_ms)?,
            }),
            (None, Some(m)) => Some(Hop {
                mac: m.clone(),
                ..Default::default()
            }),
            (None, None) => None,
        })
    };
    let mut up = hop_of(c, &at)?;
    while let Some(mut hop) = up.take() {
        if ctx.parents.len() >= MAX_PARENTS || !seen.insert(hop.mac.clone()) {
            break;
        }
        let s = state_at(c, sc, &hop.mac, f.at_ms)?;
        hop.name = match s.as_ref() {
            Some(row) => row_name(c, sc, row)?,
            None => None,
        };
        ctx.parents.push(hop);
        up = match s.filter(Row::connected) {
            Some(s) => hop_of(c, &s)?,
            None => None,
        };
    }
    ctx.flags = flags.into_iter().map(str::to_owned).collect();
    ctx.confidence = confidence(ctx.identity, ctx.location);
    Ok(ctx)
}

fn port_neighbours(
    c: &Connection,
    sc: Scope<'_>,
    at: &Row,
    at_ms: i64,
    ctx: &mut DeviceContext,
    flags: &mut BTreeSet<&'static str>,
) -> rusqlite::Result<()> {
    let mac = &at.mac;
    // Others on the port then.
    if let (Some(sw), Some(port)) = (&at.switch_mac, at.port) {
        let candidates: Vec<String> = c
            .prepare_cached(
                "SELECT DISTINCT mac FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND switch_mac = ?3
                 AND port = ?4 AND at_ms <= ?5 AND mac != ?6 ORDER BY mac LIMIT ?7",
            )?
            .query_map(params![sc.generation, sc.site, sw, port, at_ms, mac, MAX_CANDIDATES], |r| {
                r.get(0)
            })?
            .collect::<rusqlite::Result<_>>()?;
        if i64::try_from(candidates.len()).unwrap_or(i64::MAX) >= MAX_CANDIDATES {
            flags.insert("neighbours_truncated");
        }
        for m in candidates {
            let Some(s) = state_at(c, sc, &m, at_ms)? else {
                continue;
            };
            if s.connected() && s.switch_mac.as_deref() == Some(sw.as_str()) && s.port == Some(port) {
                if ctx.neighbours.len() >= MAX_NEIGHBOURS {
                    flags.insert("neighbours_truncated");
                    break;
                }
                ctx.neighbours.push(Neighbour {
                    mac: m,
                    name: row_name(c, sc, &s)?,
                    device: s.device,
                });
            }
        }
    }
    Ok(())
}

/// The port label reported by the latest snapshot of `r`'s switch port at or before `at_ms`.
fn latest_port_snapshot_label(
    c: &Connection,
    s: Scope<'_>,
    r: &Row,
    at_ms: i64,
) -> rusqlite::Result<Option<String>> {
    let (Some(sw), Some(port)) = (&r.switch_mac, r.port) else {
        return Ok(None);
    };
    Ok(c.prepare_cached(
        "SELECT port_name FROM unifi_topology WHERE generation = ?1 AND site_id = ?2 AND switch_mac = ?3
           AND port = ?4 AND at_ms <= ?5 AND source = 'snapshot' ORDER BY at_ms DESC, id DESC LIMIT 1",
    )?
    .query_row(params![s.generation, s.site, sw, port, at_ms], |r| {
        r.get::<_, Option<String>>(0)
    })
    .optional()?
    .flatten())
}

/// The label of `r`'s switch port at `at_ms`: its own when `r` is a snapshot, else the one the
/// latest snapshot at or before then gave that port (returning `None` if removed).
fn port_label(c: &Connection, s: Scope<'_>, r: &Row, at_ms: i64) -> rusqlite::Result<Option<String>> {
    if r.source == TopologySource::Snapshot || r.port_name.is_some() {
        return Ok(r.port_name.clone());
    }
    latest_port_snapshot_label(c, s, r, at_ms)
}

/// Removes future-dated membership rows for `site` under `generation` when a recovery read
/// replaces a snapshot recorded ahead of Core's clock.
pub fn prune_future_membership(
    c: &Connection,
    generation: &str,
    site: &str,
    after_ms: i64,
) -> rusqlite::Result<usize> {
    c.prepare_cached("DELETE FROM unifi_membership WHERE generation = ?1 AND site_id = ?2 AND at_ms > ?3")?
        .execute(params![generation, site, after_ms])
}

/// `mac`'s memberships as the latest complete read at or before `at_ms` listed them, with that
/// read's time; none when that read no longer listed it.
fn membership_at(
    c: &Connection,
    s: Scope<'_>,
    mac: &str,
    at_ms: i64,
) -> rusqlite::Result<Option<(String, i64, Option<String>)>> {
    Ok(c.prepare_cached(
        "SELECT objects, at_ms, icon, listed FROM unifi_membership WHERE generation = ?1 AND site_id = ?2
               AND mac = ?3 AND at_ms <= ?4 ORDER BY at_ms DESC, id DESC LIMIT 1",
    )?
    .query_row(params![s.generation, s.site, mac, at_ms], |r| {
        Ok((r.get::<_, i64>(3)? != 0).then_some((r.get(0)?, r.get(1)?, r.get(2)?)))
    })
    .optional()?
    .flatten())
}

/// Records the memberships a complete read of `site` found (module docs): for each client its
/// client groups, for each UniFi device its tags, a row when they differ from its last row under
/// the generation, and an empty one for a MAC the read no longer lists. `at_ms`: the read's time.
pub fn store_membership(
    c: &Connection,
    generation: &str,
    site: &picket_api::unifi::SiteInventory,
    read_id: &str,
    at_ms: i64,
) -> rusqlite::Result<usize> {
    use std::collections::BTreeMap;
    let mut now = BTreeMap::new();
    for cl in &site.clients {
        let mut g: Vec<&str> = cl.groups.iter().map(String::as_str).collect();
        g.sort_unstable();
        g.dedup();
        let name = cl
            .name
            .as_deref()
            .filter(|n| !n.is_empty())
            .or_else(|| cl.hostname.as_deref().filter(|n| !n.is_empty()))
            .map(str::to_owned);
        now.insert(cl.mac.clone(), (g.join(" "), cl.icon.clone(), name, true));
    }
    let mut tags: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for t in &site.tags {
        for m in &t.members {
            tags.entry(m.as_str()).or_default().push(t.id.as_str());
        }
    }
    for d in &site.devices {
        let mut t = tags.remove(d.mac.as_str()).unwrap_or_default();
        t.sort_unstable();
        t.dedup();
        let name = (!d.name.is_empty()).then(|| d.name.clone());
        now.insert(d.mac.clone(), (t.join(" "), d.icon.clone(), name, true));
    }
    let last: BTreeMap<String, (String, Option<String>, Option<String>, bool)> = c
        .prepare_cached(
            "SELECT mac, objects, icon, name, listed FROM (SELECT mac, objects, icon, name, listed, row_number() OVER (PARTITION BY mac
                 ORDER BY at_ms DESC, id DESC) AS n FROM unifi_membership WHERE generation = ?1 AND site_id = ?2)
             WHERE n = 1",
        )?
        .query_map(params![generation, site.id], |r| {
            Ok((
                r.get(0)?,
                (r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, i64>(4)? != 0),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for mac in last.keys() {
        now.entry(mac.clone()).or_default();
    }
    let at = ts_ms(at_ms);
    let mut insert = c.prepare_cached(
        "INSERT INTO unifi_membership(generation, site_id, mac, at_ms, at, read_id, objects, icon, name, listed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    let mut changed = 0;
    for (mac, value) in now {
        if last.get(&mac) != Some(&value) {
            changed += insert.execute(params![
                generation, site.id, mac, at_ms, at, read_id, value.0, value.1, value.2, value.3
            ])?;
        }
    }
    Ok(changed)
}

fn confidence(identity: Identity, location: Location) -> Confidence {
    match (identity, location) {
        (Identity::Unknown, _) | (_, Location::Unknown) => Confidence::Unknown,
        (_, Location::Stale) => Confidence::Stale,
        (Identity::Inferred, Location::Observed) => Confidence::Inferred,
        (Identity::Observed, Location::Observed) => Confidence::Observed,
    }
}

// ---------------------------------------------------------------------------------------------
// Alerts

fn join_list(v: &[String]) -> String {
    v.join(" ")
}

fn split_list(s: Option<String>) -> Vec<String> {
    s.map(|s| {
        s.split(' ')
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn identity_str(i: Identity) -> &'static str {
    match i {
        Identity::Unknown => "unknown",
        Identity::Inferred => "inferred",
        Identity::Observed => "observed",
    }
}

fn location_str(l: Location) -> &'static str {
    match l {
        Location::Unknown => "unknown",
        Location::Stale => "stale",
        Location::Observed => "observed",
    }
}

/// Stores `ctx` as alert `alert_id`'s context, replacing any.
fn save(c: &Connection, alert_id: i64, f: &Facts, ctx: &DeviceContext) -> rusqlite::Result<()> {
    let enrich =
        (ctx.confidence != Confidence::Observed && ctx.site.is_some()).then_some(f.at_ms + ENRICH_MS);
    c.prepare_cached(
        "INSERT OR REPLACE INTO alert_device_context(alert_id, edge_id, site_id, at, at_ms, record_id, source_addr,
            mac, device_key, network_id, assignment_id, profile_id, selected, refusal, identity, location,
            name, device, wired, switch_mac, port, ap_mac, essid, located_at_ms, gap_reason, flags,
            enrich_until_ms, resolved_at, generation, port_name, membership, membership_at_ms, icon,
            record_network_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
            ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34)",
    )?
    .execute(params![
        alert_id,
        ctx.edge,
        ctx.site,
        ctx.at,
        f.at_ms,
        ctx.record,
        ctx.source_addr,
        ctx.mac,
        ctx.device_key,
        ctx.network,
        ctx.assignment,
        ctx.profile,
        ctx.selected,
        ctx.refusal,
        identity_str(ctx.identity),
        location_str(ctx.location),
        ctx.name,
        ctx.device,
        ctx.wired,
        ctx.switch_mac,
        ctx.port,
        ctx.ap_mac,
        ctx.essid,
        ctx.located_at.as_deref().and_then(crate::util::parse_ts).map(|t| t.as_millisecond()),
        ctx.gap,
        join_list(&ctx.flags),
        enrich,
        ctx.resolved_at,
        ctx.generation,
        ctx.port_name,
        join_list(&ctx.membership),
        ctx.membership_at.as_deref().and_then(crate::util::parse_ts).map(|t| t.as_millisecond()),
        ctx.icon,
        f.network,
    ])?;
    c.prepare_cached("DELETE FROM alert_device_neighbours WHERE alert_id = ?1")?
        .execute([alert_id])?;
    c.prepare_cached("DELETE FROM alert_device_parents WHERE alert_id = ?1")?
        .execute([alert_id])?;
    for n in &ctx.neighbours {
        c.prepare_cached("INSERT OR IGNORE INTO alert_device_neighbours(alert_id, mac, name, device) VALUES (?1, ?2, ?3, ?4)")?
            .execute(params![alert_id, n.mac, n.name, n.device])?;
    }
    for (i, h) in ctx.parents.iter().enumerate() {
        c.prepare_cached(
            "INSERT INTO alert_device_parents(alert_id, depth, mac, name, port, port_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![
            alert_id,
            i64::try_from(i).unwrap_or(i64::MAX) + 1,
            h.mac,
            h.name,
            h.port,
            h.port_name
        ])?;
    }
    Ok(())
}

/// Resolves a record's UniFi display name (alias or hostname) for alert titles, checking
/// query-time topology first and falling back to the edge's current UniFi site inventory.
/// Returns `None` when no non-empty UniFi name is known.
pub fn device_display_name(c: &Connection, r: &Rec) -> rusqlite::Result<Option<String>> {
    let f = Facts::of(r);
    let key_mac = f
        .device_key
        .as_deref()
        .and_then(|k| k.strip_prefix("mac:"))
        .filter(|m| picket_api::unifi::is_mac(m));
    let mut mac = f.mac.as_deref().or(key_mac).map(str::to_owned);
    let scope = match scope_of(c, &f)? {
        Ok(sc) => Some(sc),
        Err(_) => c
            .prepare_cached(
                "SELECT c.generation, s.site_id FROM unifi_controllers c
                   JOIN unifi_sites s ON s.edge_id = c.edge_id
                  WHERE c.edge_id = ?1",
            )?
            .query_row([&f.edge], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?,
    };
    let Some((generation, site)) = scope else {
        return Ok(None);
    };
    let sc = Scope {
        generation: &generation,
        site: &site,
    };
    if mac.is_none()
        && let Ok(Some(m)) = mac_for_addr(c, sc, &f.source_addr, f.network.as_deref(), f.at_ms)?
    {
        mac = Some(m);
    }
    let Some(m) = mac.as_deref() else {
        return Ok(None);
    };
    if let Some(name) = state_at(c, sc, m, f.at_ms)?
        .and_then(|row| row.name)
        .filter(|n| !n.is_empty())
    {
        return Ok(Some(name));
    }
    if let Some(name) = snapshot_at(c, sc, m, f.at_ms)?
        .and_then(|row| row.name)
        .filter(|n| !n.is_empty())
    {
        return Ok(Some(name));
    }
    // Indexed event-time lookup in `unifi_membership` (populated on every complete site read),
    // falling back to the latest known row if the query arrived just before the first read.
    let name: Option<String> = c
        .prepare_cached(
            "SELECT name FROM unifi_membership
              WHERE generation = ?1 AND site_id = ?2 AND mac = ?3 AND name IS NOT NULL AND name != ''
              ORDER BY (at_ms <= ?4) DESC, CASE WHEN at_ms <= ?4 THEN at_ms ELSE -at_ms END DESC, id DESC
              LIMIT 1",
        )?
        .query_row(params![sc.generation, sc.site, m, f.at_ms], |r| r.get(0))
        .optional()?;
    Ok(name)
}

type RecordOrder<'a> = (Option<jiff::Timestamp>, &'a str, Option<(String, String, i64)>);

fn record_order<'a>(at: &'a str, record_id: &str) -> RecordOrder<'a> {
    let key = crate::logs::record::parse_record_id(record_id).map(|(_, e, b, s)| (e, b, s));
    (crate::util::parse_ts(at), at, key)
}

/// Keeps the context of record `r` with alert `alert_id`, unless the alert has one of a record
/// at or before `r`'s time: records can arrive out of order, and the alert shows its earliest.
/// A record without evidence of its device or place gets none.
pub fn capture_in(c: &Connection, alert_id: i64, r: &Rec, now: &str) -> rusqlite::Result<()> {
    let f = Facts::of(r);
    if !f.recorded() {
        return Ok(());
    }
    let existing: Option<(String, String)> = c
        .prepare_cached("SELECT at, record_id FROM alert_device_context WHERE alert_id = ?1")?
        .query_row([alert_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    if let Some((at, record_id)) = existing
        && record_order(&f.at, &f.record) >= record_order(&at, &record_id)
    {
        return Ok(());
    }
    let ctx = context_at(c, &f, now)?;
    save(c, alert_id, &f, &ctx)
}

/// Alert `alert_id`'s kept context.
pub fn load(c: &Connection, alert_id: i64) -> rusqlite::Result<Option<DeviceContext>> {
    let ctx = c
        .prepare_cached(
            "SELECT edge_id, site_id, at, record_id, source_addr, mac, device_key, network_id, assignment_id,
                profile_id, selected, refusal, identity, location, name, device, wired, switch_mac, port,
                ap_mac, essid, located_at_ms, gap_reason, flags, resolved_at, generation, port_name, membership,
                membership_at_ms, icon
             FROM alert_device_context WHERE alert_id = ?1",
        )?
        .query_row([alert_id], |r| {
            let identity = match r.get::<_, String>(12)?.as_str() {
                "observed" => Identity::Observed,
                "inferred" => Identity::Inferred,
                _ => Identity::Unknown,
            };
            let location = match r.get::<_, String>(13)?.as_str() {
                "observed" => Location::Observed,
                "stale" => Location::Stale,
                _ => Location::Unknown,
            };
            Ok(DeviceContext {
                edge: r.get(0)?,
                site: r.get(1)?,
                at: r.get(2)?,
                record: r.get(3)?,
                source_addr: r.get(4)?,
                mac: r.get(5)?,
                device_key: r.get(6)?,
                network: r.get(7)?,
                assignment: r.get(8)?,
                profile: r.get(9)?,
                selected: r.get(10)?,
                refusal: r.get(11)?,
                identity,
                location,
                confidence: confidence(identity, location),
                name: r.get(14)?,
                device: r.get::<_, Option<i64>>(15)?.map(|d| d != 0),
                wired: r.get::<_, Option<i64>>(16)?.map(|w| w != 0),
                switch_mac: r.get(17)?,
                port: r.get::<_, Option<i64>>(18)?.and_then(|p| u16::try_from(p).ok()),
                ap_mac: r.get(19)?,
                essid: r.get(20)?,
                located_at: r.get::<_, Option<i64>>(21)?.map(ts_ms),
                gap: r.get(22)?,
                flags: split_list(r.get(23)?),
                resolved_at: r.get(24)?,
                generation: r.get(25)?,
                port_name: r.get(26)?,
                membership: split_list(r.get(27)?),
                membership_at: r.get::<_, Option<i64>>(28)?.map(ts_ms),
                icon: r.get(29)?,
                ..Default::default()
            })
        })
        .optional()?;
    let Some(mut ctx) = ctx else { return Ok(None) };
    ctx.neighbours = c
        .prepare_cached(
            "SELECT mac, name, device FROM alert_device_neighbours WHERE alert_id = ?1 ORDER BY mac",
        )?
        .query_map([alert_id], |r| {
            Ok(Neighbour {
                mac: r.get(0)?,
                name: r.get(1)?,
                device: r.get::<_, i64>(2)? != 0,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    ctx.parents = c
        .prepare_cached(
            "SELECT mac, name, port, port_name FROM alert_device_parents WHERE alert_id = ?1 ORDER BY depth",
        )?
        .query_map([alert_id], |r| {
            Ok(Hop {
                mac: r.get(0)?,
                name: r.get(1)?,
                port: r.get::<_, Option<i64>>(2)?.and_then(|p| u16::try_from(p).ok()),
                port_name: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(ctx))
}

/// Late enrichment (module docs): alerts of `site` under `generation` whose context isn't
/// `observed` yet are worked out again from evidence at or before their time, at most
/// [`ENRICH_BATCH`] per call; past [`ENRICH_MS`] they keep what they have.
/// Returns the alert IDs whose kept context changed so callers can publish UI notifications.
pub fn enrich_in(
    c: &Connection,
    generation: &str,
    site: &str,
    now_ms: i64,
) -> rusqlite::Result<crate::logs::evidence::Touched> {
    let now = ts_ms(now_ms);
    c.prepare_cached(
        "UPDATE alert_device_context SET enrich_until_ms = NULL
         WHERE generation = ?1 AND site_id = ?2 AND enrich_until_ms < ?3",
    )?
    .execute(params![generation, site, now_ms])?;
    let rows: Vec<(i64, Facts, i64)> = c
        .prepare_cached(
            "SELECT alert_id, edge_id, at, at_ms, record_id, source_addr, mac, device_key, record_network_id,
                assignment_id, profile_id, selected, refusal, enrich_attempts
             FROM alert_device_context WHERE generation = ?1 AND site_id = ?2 AND enrich_until_ms IS NOT NULL
             ORDER BY enrich_attempts, at_ms, alert_id LIMIT ?3",
        )?
        .query_map(params![generation, site, ENRICH_BATCH], |r| {
            Ok((
                r.get(0)?,
                Facts {
                    edge: r.get(1)?,
                    at: r.get(2)?,
                    at_ms: r.get(3)?,
                    record: r.get(4)?,
                    source_addr: r.get(5)?,
                    mac: r.get(6)?,
                    device_key: r.get(7)?,
                    network: r.get(8)?,
                    assignment: r.get(9)?,
                    profile: r.get(10)?,
                    selected: r.get(11)?,
                    refusal: r.get(12)?,
                },
                r.get(13)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut touched = crate::logs::evidence::Touched::default();
    let is_disconnected = |ctx: &DeviceContext| ctx.flags.iter().any(|x| x == "disconnected");
    for (id, mut f, attempts) in rows {
        let Some(old) = load(c, id)? else { continue };
        // Only the record's own MAC is evidence. Late snapshots can invalidate an inference.
        if old.identity != Identity::Observed {
            f.mac = None;
        }
        let new = context_at(c, &f, &now)?;
        let same_slot = (new.location, new.identity) == (old.location, old.identity) && new.mac == old.mac;
        let contradicted = old.identity == Identity::Inferred
            && (new.flags.iter().any(|x| x == "address_reused") || new.mac != old.mac);
        // As sure as before, but of a later place at or before the record's time.
        let moved = same_slot && new.located_at > old.located_at;
        // Late disconnection clears stale port neighbours without changing location or located_at.
        let disconnected_changed = same_slot && is_disconnected(&new) != is_disconnected(&old);
        // Late membership (including unlisting) updates groups/icon even when location is unchanged.
        let membership_updated = same_slot
            && (new.membership_at > old.membership_at
                || (old.membership_at.is_some()
                    && (new.membership_at.is_none()
                        || (new.membership_at == old.membership_at
                            && (new.membership != old.membership || new.icon != old.icon)))));
        if contradicted
            || moved
            || disconnected_changed
            || membership_updated
            || (new.location, new.identity) > (old.location, old.identity)
        {
            save(c, id, &f, &new)?;
            touched.add(id);
        }
        // Give every waiting alert a turn before retrying the same batch.
        c.prepare_cached("UPDATE alert_device_context SET enrich_attempts = ?2 WHERE alert_id = ?1 AND enrich_until_ms IS NOT NULL")?
            .execute(params![id, attempts + 1])?;
    }
    Ok(touched)
}

#[cfg(test)]
#[path = "topology_tests.rs"]
mod tests;
