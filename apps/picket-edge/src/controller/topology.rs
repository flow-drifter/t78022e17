//! Event-time topology (#729): where each client and UniFi device was attached, and when, sent
//! to core separately from the inventory (`POST /v1/unifi/topology`, one batch per site).
//!
//! The controller worker collects it in the same serialised pass as the read, so it never adds
//! a concurrent controller request, and nothing on the DNS path waits on it:
//!
//! - **Snapshot events**: each complete read's active clients and connected devices, as a diff
//!   against the last batch core acknowledged ([`Tracker`]): an `observed` event for each MAC
//!   that is new or moved, a `disconnected` one for each MAC no longer listed. After a restart
//!   and once an hour, or when a diff would overflow, send a full snapshot.
//!   Without a base the batch also lists every MAC the read showed ([`snapshot`]), so core
//!   marks as departed those it still holds connected that left while no base was kept.
//! - **History events**: the Network system log for wireless client events and
//!   the port timeline ([`super::ports`]) for cable moves. Each
//!   read resumes at the site's cursor (`state.json`), overlapping completed reads by
//!   [`TOPOLOGY_OVERLAP_MS`]. It
//!   reaches back at most [`TOPOLOGY_BACKFILL_MS`]; core drops repeated events by key.
//! - **Coverage** ([`combine`]): a batch claims one interval both lists read in full (after the
//!   last timeline window that wasn't), and only that. The cursor moves, once core acknowledges the batch, to the end the timeline reached
//!   or reported as a gap; it stays where it was while either list fails for a moment, so the
//!   next read covers the interval again.
//! - **Gaps** are explicit: past [`MAX_HISTORY_PAGES`] pages, or past those a read of more than
//!   a day got in its time, the older part is `truncated`, a controller without the event list makes the interval `unsupported` (`forbidden` when it
//!   refuses it), one without a readable
//!   timeline `ports_unsupported`, `ports_forbidden` or `ports_unrecognised`, and an edge away
//!   for longer than the backfill leaves `backfill_bound`.
//! - **Port events first**: the controller's topology can show a client or device on its old
//!   port for minutes after a cable move. A snapshot place that a port event within
//!   [`PORT_LAG_MS`] before the read contradicts is held back ([`stale`]): core keeps the port
//!   event's place, and the snapshot is sent once it agrees (with the name, network and
//!   addresses a port event doesn't carry) or the lag has passed and it still disagrees.
//!   A MAC that leaves while held back may get no snapshot departure.
//! - **Roams during a read**: a wireless place that a wireless event after the read started
//!   contradicts (the client roamed or left after the active list was read) is held back the
//!   same way ([`roamed`]), until the next read.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;
use tokio::time::{Instant, timeout_at};

use picket_api::unifi::{
    CLOCK_TOLERANCE_MS, ControllerError, HISTORY_PAGE, MAX_HISTORY_PAGES, MAX_TOPOLOGY_EVENTS, SiteInventory,
    TOPOLOGY_BACKFILL_MS, TOPOLOGY_OVERLAP_MS, Topology, TopologyEvent, TopologyGap, TopologyKind,
    TopologySource, Uplink,
};

use super::client::{ControllerClient, code};
use super::ports::{Ports, Status};
use picket_unifi::api::LiveId;

use super::ids::Ids;
use super::read::{MAX_LIST_BYTES, clean, mac};

#[derive(Deserialize)]
struct LogPage {
    data: Vec<LogEntry>,
}

#[derive(Deserialize)]
struct LogEntry {
    id: String,
    event: String,
    timestamp: i64,
    #[serde(default)]
    parameters: serde_json::Value,
}

fn wireless_kind(event: &str) -> Option<TopologyKind> {
    match event {
        "CLIENT_CONNECTED_WIRELESS" => Some(TopologyKind::Connected),
        "CLIENT_ROAMED_WIRELESS" => Some(TopologyKind::Roamed),
        "CLIENT_DISCONNECTED_WIRELESS" => Some(TopologyKind::Disconnected),
        _ => None,
    }
}

fn history_event(w: &LogEntry, kind: TopologyKind, now_ms: i64, ids: &Ids) -> Option<TopologyEvent> {
    if w.id.is_empty() || w.id.len() > 64 || w.id.chars().any(char::is_control) {
        return None;
    }
    let params = &w.parameters;
    let client = mac(params["CLIENT"]["id"].as_str()?)?;
    let uplink = if kind == TopologyKind::Disconnected {
        Uplink::default()
    } else {
        Uplink {
            ap_mac: Some(mac(params["DEVICE"]["id"].as_str()?)?),
            essid: params["WLAN"]["name"]
                .as_str()
                .map(clean)
                .filter(|s| !s.is_empty()),
            ..Default::default()
        }
    };
    Some(TopologyEvent {
        key: format!("h:{}", w.id),
        at_ms: w.timestamp,
        mac: client,
        kind,
        source: TopologySource::History,
        device: false,
        name: None,
        network: params["NETWORK"]["id"]
            .as_str()
            .filter(|n| picket_api::unifi::is_object_id(n))
            .map(|n| ids.kept(&LiveId(n.to_owned()))),
        wired: Some(false),
        uplink,
        ips: vec![],
        clock_ahead: w.timestamp > now_ms + CLOCK_TOLERANCE_MS,
    })
}

/// What a history read may cover and still be tried again as a whole when it was too slow. While it fails,
/// each covers more, so none fails for ever.
const LONG_READ_MS: i64 = 24 * 3_600_000;
/// How often a list that takes too long is logged.
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// What one site's history read found.
#[derive(Debug, Default)]
pub struct History {
    pub events: Vec<TopologyEvent>,
    /// Where the read started: what history [`batch`] drops reaches back to.
    pub since_ms: i64,
    /// The interval read in full.
    pub covered: Option<(i64, i64)>,
    pub gaps: Vec<TopologyGap>,
    /// The controller has an event list.
    pub supported: bool,
}

impl History {
    /// Sets what a read whose oldest event is at `oldest` covered, and its gaps: all of it when it `reached`
    /// the end of the list.
    fn cover(&mut self, now_ms: i64, oldest: i64, reached: bool, malformed: bool) {
        if malformed {
            self.gaps.push(TopologyGap {
                from_ms: self.since_ms,
                to_ms: now_ms,
                reason: "truncated".into(),
            });
        } else if reached {
            self.covered = Some((self.since_ms, now_ms));
        } else {
            // More than the pages read hold: the next one may hold more events sharing `oldest`, so drop
            // events at `cut` and claim coverage strictly after `cut`.
            let cut = oldest.max(self.since_ms);
            self.events.retain(|e| e.at_ms > cut);
            self.covered = cut
                .checked_add(1)
                .filter(|&from| from <= now_ms)
                .map(|from| (from, now_ms));
            self.gaps.push(TopologyGap {
                from_ms: self.since_ms,
                to_ms: cut,
                reason: "truncated".into(),
            });
        }
    }
}

/// Logs that the list took too long, unless it did so within the hour (`warned`).
fn warn_slow(pages: usize, warned: &mut Option<Instant>) {
    if warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
        *warned = Some(Instant::now());
        tracing::warn!(
            pages,
            "UniFi's client event list took too long to read; some wireless moves may be missing"
        );
    }
}

/// Reads `site`'s history from `since_ms` to `now_ms`, page by page (module docs), until `deadline`.
/// `Err`: the read failed; nothing it read is used. When only the time ran out, a read of more than
/// [`LONG_READ_MS`] keeps the pages that came: it might never get all of them. That it ran out is logged
/// once an hour; `warned`: when it last was.
pub async fn read_history(
    client: &ControllerClient,
    site: &str,
    since_ms: i64,
    now_ms: i64,
    deadline: Instant,
    ids: &Ids,
    warned: &mut Option<Instant>,
) -> Result<History, ControllerError> {
    let path = picket_unifi::api::system_log_path(site);
    let mut seen = BTreeSet::new();
    let mut malformed = false;
    let mut out = History {
        supported: true,
        since_ms,
        ..Default::default()
    };
    let mut oldest = now_ms;
    let mut reached = false;
    for page in 0..MAX_HISTORY_PAGES {
        // This POST queries a bounded interval. It never changes the controller.
        let body = serde_json::json!({"timestampFrom":since_ms, "timestampTo":now_ms,
            "pageNumber":page, "pageSize":HISTORY_PAGE});
        let call = client.call(http::Method::POST, &path, Some(&body), MAX_LIST_BYTES);
        let Ok(reply) = timeout_at(deadline, call).await else {
            warn_slow(page, warned);
            if page > 0 && now_ms - since_ms > LONG_READ_MS {
                break;
            }
            return Err(ControllerError::new(
                code::TIMEOUT,
                "reading the event list timed out",
            ));
        };
        let reply = reply?;
        let list = match super::client::decode::<LogPage>(&path, &reply) {
            Ok(l) => l.data,
            Err(e) => {
                // Missing or refused is no moment's failure: the interval is a gap, and the
                // cursor moves on.
                let reason = match e.code.as_str() {
                    code::NOT_FOUND => "unsupported",
                    code::FORBIDDEN | code::UNAUTHORIZED => "forbidden",
                    _ => return Err(e),
                };
                return Ok(History {
                    since_ms,
                    gaps: vec![TopologyGap {
                        from_ms: since_ms,
                        to_ms: now_ms,
                        reason: reason.into(),
                    }],
                    ..Default::default()
                });
            }
        };
        let n = list.len();
        let mut fresh = false;
        for w in &list {
            if !(since_ms..=now_ms).contains(&w.timestamp) {
                continue;
            }
            if !seen.insert(w.id.clone()) {
                continue;
            }
            fresh = true;
            oldest = oldest.min(w.timestamp);
            if let Some(kind) = wireless_kind(&w.event) {
                if let Some(event) = history_event(w, kind, now_ms, ids) {
                    out.events.push(event);
                } else {
                    malformed = true;
                }
            }
        }
        if n < HISTORY_PAGE {
            reached = true;
            break;
        }
        if !fresh {
            malformed = true;
            break;
        }
    }
    out.cover(now_ms, oldest, reached, malformed);
    Ok(out)
}

/// Where a MAC was at a snapshot: what a snapshot event carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    device: bool,
    name: Option<String>,
    network: Option<String>,
    wired: Option<bool>,
    uplink: Uplink,
    ips: Vec<std::net::IpAddr>,
}

/// The places of a complete read's active clients and connected devices, by MAC.
pub fn places(site: &SiteInventory) -> BTreeMap<String, Place> {
    let mut out = BTreeMap::new();
    for c in site.clients.iter().filter(|c| c.active) {
        out.insert(
            c.mac.clone(),
            Place {
                device: false,
                name: c.name.clone().or_else(|| c.hostname.clone()),
                network: c.network_id.clone(),
                wired: Some(c.wired),
                uplink: c.uplink.clone(),
                ips: c.ips.clone(),
            },
        );
    }
    for d in site.devices.iter().filter(|d| d.connected) {
        out.insert(
            d.mac.clone(),
            Place {
                device: true,
                name: Some(d.name.clone()).filter(|n| !n.is_empty()),
                network: None,
                wired: None,
                uplink: d.uplink.clone(),
                ips: d.ips.clone(),
            },
        );
    }
    out
}

/// True when history event `e` puts its MAC in the same place as snapshot `p`.
fn event_matches_place(e: &TopologyEvent, p: &Place) -> bool {
    let differs = |event: Option<&String>, place: Option<&String>| event.is_some() && event != place;
    e.kind != TopologyKind::Disconnected
        && e.wired == p.wired
        && e.uplink.switch_mac == p.uplink.switch_mac
        && e.uplink.port == p.uplink.port
        && e.uplink.ap_mac == p.uplink.ap_mac
        && !differs(e.uplink.essid.as_ref(), p.uplink.essid.as_ref())
        && !differs(e.network.as_ref(), p.network.as_ref())
}

/// MACs in `now` whose intervening history changed their place while port history is unavailable:
/// their current snapshot must be included even when `now == base`, so a device that left and
/// returned to the same port is not left misplaced or disconnected.
fn history_changed(now: &BTreeMap<String, Place>, history: &History, at_ms: i64) -> BTreeSet<String> {
    if history.supported {
        return BTreeSet::new();
    }
    let mut latest: BTreeMap<&str, (i64, bool)> = BTreeMap::new();
    for e in &history.events {
        if e.source != TopologySource::History || e.at_ms > at_ms {
            continue;
        }
        let Some(p) = now.get(&e.mac) else {
            continue;
        };
        let changed = !event_matches_place(e, p);
        match latest.get_mut(e.mac.as_str()) {
            Some((t, c)) if e.at_ms > *t => {
                *t = e.at_ms;
                *c = changed;
            }
            Some((t, c)) if e.at_ms == *t => {
                *c |= changed;
            }
            Some(_) => {}
            None => {
                latest.insert(e.mac.as_str(), (e.at_ms, changed));
            }
        }
    }
    latest
        .into_iter()
        .filter(|(_, (_, changed))| *changed)
        .map(|(m, _)| m.to_owned())
        .collect()
}

/// MACs in `now` whose history events after `at_ms` changed their place while port history is
/// unavailable: dropping them from the stored snapshot base forces the next read to re-emit their
/// snapshot if they return to the same place after the history cursor advances past those events.
pub fn post_snapshot_changed(now: &BTreeMap<String, Place>, history: &History, at_ms: i64) -> Vec<String> {
    if history.supported {
        return Vec::new();
    }
    let mut changed = BTreeSet::new();
    for e in &history.events {
        if e.source != TopologySource::History || e.at_ms <= at_ms {
            continue;
        }
        if now.get(&e.mac).is_some_and(|p| !event_matches_place(e, p)) {
            changed.insert(e.mac.clone());
        }
    }
    changed.into_iter().collect()
}

/// The snapshot events of `now` against `base` (module docs): every MAC when there is no base,
/// plus any MAC in `reemit` whose intervening history changed its place.
/// Reserve snapshot space before filtering stale observations so that any
/// move that suppresses an observation will fit in this same batch.
fn snapshot_events(
    base: Option<&BTreeMap<String, Place>>,
    now: &BTreeMap<String, Place>,
    reemit: &BTreeSet<String>,
    read_id: &str,
    at_ms: i64,
) -> Vec<TopologyEvent> {
    let mut out = Vec::new();
    for (m, p) in now {
        if !reemit.contains(m) && base.and_then(|b| b.get(m)) == Some(p) {
            continue;
        }
        out.push(TopologyEvent {
            key: format!("s:{read_id}:{m}"),
            at_ms,
            mac: m.clone(),
            kind: TopologyKind::Observed,
            source: TopologySource::Snapshot,
            device: p.device,
            name: p.name.clone(),
            network: p.network.clone(),
            wired: p.wired,
            uplink: p.uplink.clone(),
            ips: p.ips.clone(),
            clock_ahead: false,
        });
    }
    for (m, p) in base.into_iter().flatten() {
        if now.contains_key(m) {
            continue;
        }
        out.push(TopologyEvent {
            key: format!("s:{read_id}:{m}"),
            at_ms,
            mac: m.clone(),
            kind: TopologyKind::Disconnected,
            source: TopologySource::Snapshot,
            device: p.device,
            ..Default::default()
        });
    }
    out
}

/// If a diff would lose departures, let Core infer them from the full
/// inventory at this snapshot's time. Include even clients held for port lag, and—when port
/// history is unavailable—devices whose intervening history changed their place.
pub fn snapshot(
    base: Option<&BTreeMap<String, Place>>,
    now: &BTreeMap<String, Place>,
    history: Option<&History>,
    read_id: &str,
    at_ms: i64,
) -> (Vec<TopologyEvent>, Option<Vec<String>>) {
    let reemit = history.map_or_else(BTreeSet::new, |h| history_changed(now, h, at_ms));
    if let Some(base) = base {
        let diff = snapshot_events(Some(base), now, &reemit, read_id, at_ms);
        if diff.len() <= MAX_TOPOLOGY_EVENTS {
            return (diff, None);
        }
    }
    (
        snapshot_events(None, now, &reemit, read_id, at_ms),
        Some(now.keys().cloned().collect()),
    )
}

/// Where the next history read of a site starts, and the gap an absence longer than the
/// backfill leaves (module docs).
pub fn history_start(cursor: Option<crate::state::HistoryCursor>, now_ms: i64) -> (i64, Option<TopologyGap>) {
    let floor = now_ms - TOPOLOGY_BACKFILL_MS;
    match cursor {
        None => (floor, None),
        Some(c) if c.through_ms < floor => (
            floor,
            Some(TopologyGap {
                from_ms: c.through_ms,
                to_ms: floor,
                reason: "backfill_bound".into(),
            }),
        ),
        Some(c) if c.caught_up => {
            let from = (c.through_ms - TOPOLOGY_OVERLAP_MS).max(floor);
            (c.resume_ms.map_or(from, |r| r.max(from)).min(now_ms), None)
        }
        Some(c) => (c.through_ms.min(now_ms), None),
    }
}

/// One site's history from the event list (`None`: its read failed) and the port timeline read
/// from `since_ms` (module docs): the events, the interval both read in full, and where the
/// site's cursor moves once core acknowledges the batch (`None`: it stays).
pub fn combine(since_ms: i64, now_ms: i64, list: Option<History>, ports: Ports) -> (History, Option<i64>) {
    let readable = ports.status == Status::Readable;
    // One interval: what follows the last window the timeline couldn't read in full.
    let ports_from = ports.gaps.iter().map(|g| g.to_ms).fold(since_ms, i64::max);
    let ports_cov = (readable && ports.reached > ports_from).then_some((ports_from, ports.reached));
    let mut out = History {
        supported: readable,
        since_ms,
        ..Default::default()
    };
    let mut list_cov = None;
    let listed = list.is_some();
    if let Some(l) = list {
        list_cov = l.covered;
        out.gaps = l.gaps;
        // The system log supplies wireless events. Its observations are
        // independent of the port timeline's coverage.
        out.events = l.events;
    }
    out.covered = match (list_cov, ports_cov) {
        (Some((a, b)), Some((c, d))) if a.max(c) <= b.min(d) => Some((a.max(c), b.min(d))),
        _ => None,
    };
    out.gaps.extend(ports.gaps);
    out.events.extend(ports.events);
    let cursor = match ports.status {
        Status::Readable if listed => Some(ports.reached),
        Status::Unavailable(_) if listed => Some(now_ms),
        _ => None,
    };
    (out, cursor)
}

/// How long after a port event a snapshot place that contradicts it is held back.
pub use picket_api::unifi::PORT_LAG_MS;
/// Most MACs whose latest port event a site remembers.
const MAX_RECENT_PORTS: usize = 4096;

/// A MAC's latest port event: when, and the switch and port (`None`: it was unplugged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortSeen {
    pub at_ms: i64,
    pub at: Option<(String, u16)>,
}

/// The places of `now` that a port event within [`PORT_LAG_MS`] before `at_ms` contradicts
/// (module docs), each with the place core keeps for it from that event (`None`: it left). A
/// wireless place, or a wired one without a port, contradicts no port event.
pub fn stale(
    now: &BTreeMap<String, Place>,
    recent: Option<&HashMap<String, PortSeen>>,
    at_ms: i64,
) -> BTreeMap<String, Option<Place>> {
    let mut out = BTreeMap::new();
    for (m, seen) in recent.into_iter().flatten() {
        if !(0..=PORT_LAG_MS).contains(&at_ms.saturating_sub(seen.at_ms)) {
            continue;
        }
        let Some(p) = now.get(m) else { continue };
        if p.wired == Some(false) {
            continue;
        }
        let here = p.uplink.switch_mac.clone().zip(p.uplink.port);
        if here.is_none() || here == seen.at {
            continue;
        }
        let kept = seen.at.as_ref().map(|(sw, port)| Place {
            device: p.device,
            name: None,
            network: None,
            wired: p.wired,
            uplink: Uplink {
                switch_mac: Some(sw.clone()),
                port: Some(*port),
                ..Default::default()
            },
            ips: vec![],
        });
        out.insert(m.clone(), kept);
    }
    out
}

/// The wireless places of `now` that a wireless event between the read's start (`from_ms`) and
/// its snapshot (`at_ms`) contradicts (module docs): the client roamed or left after the active
/// list was read. Each with the place core keeps for it from the latest such event (`None`: it
/// left).
pub fn roamed(
    now: &BTreeMap<String, Place>,
    events: &[TopologyEvent],
    from_ms: i64,
    at_ms: i64,
) -> BTreeMap<String, Option<Place>> {
    let mut latest: BTreeMap<&str, &TopologyEvent> = BTreeMap::new();
    for e in events {
        if e.source != TopologySource::History
            || e.device
            || e.wired != Some(false)
            || !(from_ms..=at_ms).contains(&e.at_ms)
        {
            continue;
        }
        // The last of one time wins, as core orders them.
        let l = latest.entry(e.mac.as_str()).or_insert(e);
        if e.at_ms >= l.at_ms {
            *l = e;
        }
    }
    let mut out = BTreeMap::new();
    for (m, e) in latest {
        let Some(p) = now.get(m).filter(|p| p.wired == Some(false)) else {
            continue;
        };
        let left = e.kind == TopologyKind::Disconnected;
        let differs = |event: Option<&String>, place: Option<&String>| event.is_some() && event != place;
        if !left
            && e.uplink.ap_mac == p.uplink.ap_mac
            && !differs(e.uplink.essid.as_ref(), p.uplink.essid.as_ref())
            && !differs(e.network.as_ref(), p.network.as_ref())
        {
            continue;
        }
        let kept = (!left).then(|| Place {
            device: false,
            name: None,
            network: e.network.clone(),
            wired: Some(false),
            uplink: e.uplink.clone(),
            ips: vec![],
        });
        out.insert(m.to_owned(), kept);
    }
    out
}

/// One site's batch from its snapshot events and history, within [`MAX_TOPOLOGY_EVENTS`]: past
/// it the oldest history goes, and the interval it held becomes a `truncated` gap.
pub fn batch(
    batch_id: String,
    generation: &str,
    site: &str,
    snapshot: Option<(&str, i64, Vec<TopologyEvent>)>,
    history: Option<History>,
    extra_gap: Option<TopologyGap>,
) -> Topology {
    let mut t = Topology {
        batch_id,
        generation: generation.to_owned(),
        site: site.to_owned(),
        ..Default::default()
    };
    if let Some((read, at, events)) = snapshot {
        t.snapshot_read = Some(read.to_owned());
        t.snapshot_ms = Some(at);
        t.events = events;
        // A complete site has at most MAX_SITE_CLIENTS + MAX_SITE_DEVICES
        // entries. Larger diffs have already been replaced by a full snapshot.
        debug_assert!(t.events.len() <= MAX_TOPOLOGY_EVENTS);
    }
    t.gaps.extend(extra_gap);
    if let Some(mut h) = history {
        let room = MAX_TOPOLOGY_EVENTS - t.events.len();
        if h.events.len() > room {
            h.events.sort_by_key(|e| std::cmp::Reverse(e.at_ms));
            let dropped_to = h.events[room].at_ms;
            h.events.truncate(room);
            // Drop any kept events sharing the dropped millisecond so one millisecond is never
            // split across kept events and the truncated gap.
            h.events.retain(|e| e.at_ms > dropped_to);
            // Dropped, with or without an interval read in full: no event there is complete.
            let (from, gap_to) = match h.covered {
                Some((from, to)) if dropped_to >= from => {
                    let cut = dropped_to.min(to);
                    h.covered = cut
                        .checked_add(1)
                        .filter(|&next| next <= to)
                        .map(|next| (next, to));
                    (from, cut)
                }
                Some(_) | None => (h.since_ms, dropped_to.max(h.since_ms)),
            };
            h.gaps.push(TopologyGap {
                from_ms: from,
                to_ms: gap_to,
                reason: "truncated".into(),
            });
        }
        if let Some((from, to)) = h.covered {
            t.history_from_ms = Some(from);
            t.history_to_ms = Some(to);
        }
        t.gaps.extend(h.gaps);
        t.events.extend(h.events);
    }
    t
}

/// The snapshot base per site: the places of the last batch core acknowledged, under one
/// controller generation (another generation has no base).
/// Also each site's latest port event per MAC, for [`stale`].
#[derive(Debug, Default)]
pub struct Tracker {
    generation: String,
    base: BTreeMap<String, SnapshotBase>,
    ports: BTreeMap<String, HashMap<String, PortSeen>>,
}

// Reconcile omitted departures after the port history has settled, and rebuild
// unchanged rows that Core may have expired during a prolonged outage.
const FULL_SNAPSHOT_MS: i64 = 60 * 60_000;

#[derive(Debug)]
struct SnapshotBase {
    full_at: i64,
    places: BTreeMap<String, Place>,
}

impl Tracker {
    fn valid_base(&self, generation: &str, site: &str, at_ms: i64) -> Option<&SnapshotBase> {
        let base = self.base.get(site)?;
        (self.generation == generation && (0..FULL_SNAPSHOT_MS).contains(&at_ms.saturating_sub(base.full_at)))
            .then_some(base)
    }

    pub fn base(&self, generation: &str, site: &str, at_ms: i64) -> Option<&BTreeMap<String, Place>> {
        self.valid_base(generation, site, at_ms).map(|b| &b.places)
    }

    fn generation(&mut self, generation: &str) {
        if self.generation != generation {
            self.base.clear();
            self.ports.clear();
            generation.clone_into(&mut self.generation);
        }
    }

    /// Core acknowledged `site`'s batch built from `places` under `generation`, with the places
    /// `held` back ([`stale`]) as core keeps them.
    pub fn acknowledged(
        &mut self,
        generation: &str,
        site: &str,
        at_ms: i64,
        mut places: BTreeMap<String, Place>,
        held: BTreeMap<String, Option<Place>>,
        ports: HashMap<String, PortSeen>,
    ) {
        self.generation(generation);
        self.ports.insert(site.to_owned(), ports);
        for (m, p) in held {
            match p {
                Some(p) => places.insert(m, p),
                None => places.remove(&m),
            };
        }
        let full_at = self
            .valid_base(generation, site, at_ms)
            .map_or(at_ms, |b| b.full_at);
        self.base
            .insert(site.to_owned(), SnapshotBase { full_at, places });
    }

    /// The latest port event per MAC that `site`'s timeline gave under `generation`.
    pub fn ports(&self, generation: &str, site: &str) -> Option<&HashMap<String, PortSeen>> {
        (self.generation == generation)
            .then(|| self.ports.get(site))
            .flatten()
    }

    /// Prepare port evidence from acknowledged history and the events actually
    /// being sent. Discard it with the batch if Core refuses the upload.
    pub fn pending_ports(
        &self,
        generation: &str,
        site: &str,
        events: &[TopologyEvent],
        now_ms: i64,
    ) -> HashMap<String, PortSeen> {
        let mut seen = self.ports(generation, site).cloned().unwrap_or_default();
        for e in events {
            if e.source != TopologySource::History
                || !(e.device || e.wired == Some(true))
                || seen.get(&e.mac).is_some_and(|s| s.at_ms > e.at_ms)
            {
                continue;
            }
            let at = e.uplink.switch_mac.clone().zip(e.uplink.port);
            seen.insert(
                e.mac.clone(),
                PortSeen {
                    at_ms: e.at_ms,
                    at: (e.kind != TopologyKind::Disconnected).then_some(at).flatten(),
                },
            );
        }
        seen.retain(|_, s| now_ms.saturating_sub(s.at_ms) <= PORT_LAG_MS);
        if seen.len() > MAX_RECENT_PORTS {
            let mut keys: Vec<_> = seen.iter().map(|(mac, s)| (s.at_ms, mac.as_str())).collect();
            let from = keys.len() - MAX_RECENT_PORTS;
            let (_, (time, mac), _) = keys.select_nth_unstable(from);
            let floor = (*time, (*mac).to_owned());
            seen.retain(|m, s| (s.at_ms, m.as_str()) >= (floor.0, floor.1.as_str()));
        }
        seen
    }

    /// Forget every base (the controller or its key changed): the next batch sends every MAC.
    pub fn clear(&mut self) {
        self.base.clear();
        self.ports.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireless_events_use_client_and_access_point_parameters() {
        let mut w: LogEntry = serde_json::from_value(serde_json::json!({
            "id":"event1","timestamp":1800000000000_i64,"event":"CLIENT_CONNECTED_WIRELESS",
            "parameters":{"CLIENT":{"id":"02:00:00:00:00:10"},"DEVICE":{"id":"02:00:00:00:00:11"},
                "WLAN":{"name":"Guest"},"NETWORK":{"id":"n1"}}
        }))
        .unwrap();
        let ev = history_event(&w, wireless_kind(&w.event).unwrap(), w.timestamp, &Ids::default()).unwrap();
        assert_eq!(ev.mac, "02:00:00:00:00:10");
        assert_eq!(ev.network.as_deref(), Some("n1"));
        assert_eq!(ev.uplink.ap_mac.as_deref(), Some("02:00:00:00:00:11"));
        assert_eq!(ev.uplink.essid.as_deref(), Some("Guest"));
        let left = wireless_kind("CLIENT_DISCONNECTED_WIRELESS").unwrap();
        assert_eq!(
            history_event(&w, left, w.timestamp, &Ids::default())
                .unwrap()
                .uplink,
            Uplink::default()
        );
        assert!(wireless_kind("DEVICE_ONLINE").is_none());
        w.parameters = serde_json::Value::Null;
        assert!(history_event(&w, left, w.timestamp, &Ids::default()).is_none());
    }

    #[test]
    fn snapshots_send_only_changes_and_departures() {
        let site: SiteInventory = serde_json::from_value(serde_json::json!({
            "id": "s1", "name": "default",
            "clients": [
                {"mac": "aa:00:00:00:00:01", "active": true, "wired": true, "network_id": "n1",
                 "uplink": {"switch_mac": "dd:00:00:00:00:01", "port": 3}, "ips": ["192.168.1.10"]},
                {"mac": "aa:00:00:00:00:02", "active": false},
            ],
            "devices": [{"mac": "dd:00:00:00:00:01", "name": "sw", "connected": true,
                         "uplink": {"switch_mac": "dd:00:00:00:00:09", "port": 1}}],
        }))
        .unwrap();
        let p1 = places(&site);
        assert_eq!(p1.len(), 2, "inactive clients aren't placed");
        let none = BTreeSet::new();
        let first = snapshot_events(None, &p1, &none, "r1", 10);
        assert_eq!(first.len(), 2);
        assert!(first.iter().any(|e| e.device && e.mac == "dd:00:00:00:00:01"));
        assert!(snapshot_events(Some(&p1), &p1, &none, "r2", 20).is_empty());
        let mut moved = site.clone();
        moved.clients[0].uplink.port = Some(4);
        moved.devices.clear();
        let p2 = places(&moved);
        let diff = snapshot_events(Some(&p1), &p2, &none, "r3", 30);
        assert_eq!(diff.len(), 2);
        assert!(
            diff.iter()
                .any(|e| e.kind == TopologyKind::Observed && e.uplink.port == Some(4))
        );
        assert!(diff.iter().any(|e| e.kind == TopologyKind::Disconnected
            && e.mac == "dd:00:00:00:00:01"
            && e.key == "s:r3:dd:00:00:00:00:01"));
    }

    fn complete(through_ms: i64) -> crate::state::HistoryCursor {
        crate::state::HistoryCursor {
            through_ms,
            caught_up: true,
            resume_ms: None,
        }
    }

    /// Two hours, two days, a year: a history end stored while the clock was ahead holds no later
    /// read back, and the first right one replaces it.
    #[test]
    fn a_history_end_ahead_of_the_clock_is_read_again() {
        use crate::state::{HistoryCursor, TopologyCursor};
        let hour = 3_600_000;
        let now = 1_800_000_000_000;
        for ahead in [2 * hour, 48 * hour, 8760 * hour] {
            for caught_up in [true, false] {
                let wrong = HistoryCursor {
                    through_ms: now + ahead,
                    caught_up,
                    resume_ms: None,
                };
                let mut c = None;
                TopologyCursor::advance(&mut c, "g", "s", complete(now));
                assert!(!TopologyCursor::forget_ahead(&mut c, now), "a right one stays");
                TopologyCursor::advance(&mut c, "g", "s", wrong);
                let t = now + 60_000;
                assert!(TopologyCursor::forget_ahead(&mut c, t), "{ahead}");
                let stored = TopologyCursor::get(c.as_ref(), "g", "s");
                assert_eq!(history_start(stored, t), (t - TOPOLOGY_BACKFILL_MS, None));
                TopologyCursor::advance(&mut c, "g", "s", complete(t));
                assert_eq!(TopologyCursor::get(c.as_ref(), "g", "s"), Some(complete(t)));
            }
        }
        // A step within the overlap: nothing is read twice for it, and no read starts after now.
        for caught_up in [true, false] {
            let near = HistoryCursor {
                through_ms: now + 60_000,
                caught_up,
                resume_ms: None,
            };
            assert!(!near.ahead(now));
            let from = history_start(Some(near), now).0;
            assert!((now - TOPOLOGY_OVERLAP_MS..=now).contains(&from), "{from}");
        }
    }

    #[test]
    fn history_resumes_with_overlap_and_flags_long_absences() {
        let now = 100 * 3_600_000;
        assert_eq!(history_start(None, now), (now - TOPOLOGY_BACKFILL_MS, None));
        let c = now - 3_600_000;
        assert_eq!(
            history_start(Some(complete(c)), now),
            (c - TOPOLOGY_OVERLAP_MS, None)
        );
        // Dense history exhausts the request limit after only one minute.
        // Even across a restart the next batch starts where that one ended.
        let mut cursor = None;
        for minute in 1..=12 {
            let through_ms = c + minute * 60_000;
            crate::state::TopologyCursor::advance(
                &mut cursor,
                "g",
                "s",
                crate::state::HistoryCursor {
                    through_ms,
                    caught_up: false,
                    resume_ms: None,
                },
            );
            cursor = serde_json::from_slice(&serde_json::to_vec(&cursor).unwrap()).unwrap();
            let saved = crate::state::TopologyCursor::get(cursor.as_ref(), "g", "s");
            assert_eq!(history_start(saved, now), (through_ms, None));
        }
        // A read after a completed one that stops inside the overlap: the next goes on from where
        // it stopped, not from the overlap's start again, until one passes the end.
        let mut cursor = None;
        crate::state::TopologyCursor::advance(&mut cursor, "g", "s", complete(c));
        let mut from = c - TOPOLOGY_OVERLAP_MS;
        for step in [60_000, 120_000] {
            assert_eq!(
                history_start(crate::state::TopologyCursor::get(cursor.as_ref(), "g", "s"), now).0,
                from
            );
            let partial = crate::state::HistoryCursor {
                through_ms: from + step,
                caught_up: false,
                resume_ms: None,
            };
            crate::state::TopologyCursor::advance(&mut cursor, "g", "s", partial);
            cursor = serde_json::from_slice(&serde_json::to_vec(&cursor).unwrap()).unwrap();
            from += step;
        }
        let saved = crate::state::TopologyCursor::get(cursor.as_ref(), "g", "s").unwrap();
        assert_eq!(
            (saved.through_ms, saved.caught_up),
            (c, true),
            "the acknowledged end stays"
        );
        assert_eq!(history_start(Some(saved), now).0, from);
        crate::state::TopologyCursor::advance(&mut cursor, "g", "s", complete(c + 1));
        assert_eq!(
            history_start(crate::state::TopologyCursor::get(cursor.as_ref(), "g", "s"), now).0,
            c + 1 - TOPOLOGY_OVERLAP_MS,
            "a read past the end overlaps it again"
        );

        let old = now - TOPOLOGY_BACKFILL_MS - 5;
        let (since, gap) = history_start(Some(complete(old)), now);
        assert_eq!(since, now - TOPOLOGY_BACKFILL_MS);
        let g = gap.unwrap();
        assert_eq!(
            (g.from_ms, g.to_ms, g.reason.as_str()),
            (old, since, "backfill_bound")
        );
    }

    #[test]
    fn a_batch_over_its_bound_drops_the_oldest_history_as_a_gap() {
        let ev = |i: i64| TopologyEvent {
            key: format!("h:{i}"),
            at_ms: 1000 + i,
            mac: "aa:00:00:00:00:01".into(),
            kind: TopologyKind::Connected,
            source: TopologySource::History,
            ..Default::default()
        };
        let snap: Vec<TopologyEvent> = (0..10)
            .map(|i| TopologyEvent {
                key: format!("s:r:{i}"),
                ..ev(i)
            })
            .collect();
        let n = MAX_TOPOLOGY_EVENTS as i64;
        let mut events: Vec<_> = (0..n).map(ev).collect();
        events[0] = port_ev("p:lost", 1000, "02:00:00:00:00:01", Some(8));
        let h = History {
            events: events.clone(),
            since_ms: 500,
            covered: Some((500, 1000 + n)),
            gaps: vec![],
            supported: true,
        };
        let t = batch(
            "b1".into(),
            "g1",
            "s1",
            Some(("r", 5, snap.clone())),
            Some(h),
            None,
        );
        assert_eq!(t.events.len(), MAX_TOPOLOGY_EVENTS);
        let tracker = Tracker::default();
        assert!(
            tracker.pending_ports("g1", "s1", &t.events, 1000 + n).is_empty(),
            "a dropped move cannot override a snapshot"
        );
        let kept_from = 1000 + 10;
        let dropped_to = kept_from - 1;
        assert_eq!(t.history_from_ms, Some(kept_from));
        assert_eq!(t.gaps.len(), 1);
        assert_eq!((t.gaps[0].from_ms, t.gaps[0].to_ms), (500, dropped_to));
        assert!(t.check().is_ok(), "{:?}", t.check());
        // Without an interval read in full (no port timeline) the dropped part is a gap too.
        let h = History {
            events,
            since_ms: 500,
            covered: None,
            gaps: vec![],
            supported: false,
        };
        let t = batch("b2".into(), "g1", "s1", Some(("r", 5, snap)), Some(h), None);
        assert_eq!(t.history_from_ms, None);
        let g: Vec<_> = t
            .gaps
            .iter()
            .map(|g| (g.from_ms, g.to_ms, g.reason.as_str()))
            .collect();
        assert_eq!(g, [(500, dropped_to, "truncated")]);
        assert!(t.check().is_ok(), "{:?}", t.check());
    }

    #[test]
    fn batch_truncation_does_not_split_events_sharing_a_millisecond() {
        let ev = |key: &str, at_ms: i64| TopologyEvent {
            key: key.into(),
            at_ms,
            mac: "aa:00:00:00:00:01".into(),
            kind: TopologyKind::Connected,
            source: TopologySource::History,
            ..Default::default()
        };
        let room = MAX_TOPOLOGY_EVENTS;
        // Boundary millisecond 2000 appears both inside `..room` and in `room..`, plus newer
        // events at 2001. None of the events at 2000 may survive, and coverage must begin at 2001.
        let mut events = Vec::with_capacity(room + 5);
        for i in 0..(room - 3) {
            events.push(ev(&format!("new-{i}"), 2001));
        }
        for i in 0..8 {
            events.push(ev(&format!("tie-{i}"), 2000));
        }
        let h = History {
            events,
            since_ms: 1000,
            covered: Some((1000, 3000)),
            gaps: vec![],
            supported: true,
        };
        let t = batch("b-tie".into(), "g1", "s1", None, Some(h), None);
        assert!(t.events.iter().all(|e| e.at_ms > 2000));
        assert_eq!(t.events.len(), room - 3);
        assert_eq!((t.history_from_ms, t.history_to_ms), (Some(2001), Some(3000)));
        assert_eq!(t.gaps.len(), 1);
        assert_eq!((t.gaps[0].from_ms, t.gaps[0].to_ms), (1000, 2000));
        assert!(t.check().is_ok(), "{:?}", t.check());

        // When all events share `to`, coverage becomes None instead of claiming `to`.
        let all_at_to = (0..(room + 2)).map(|i| ev(&format!("at-to-{i}"), 3000)).collect();
        let h = History {
            events: all_at_to,
            since_ms: 1000,
            covered: Some((1000, 3000)),
            gaps: vec![],
            supported: true,
        };
        let t = batch("b-to".into(), "g1", "s1", None, Some(h), None);
        assert!(t.events.is_empty());
        assert_eq!((t.history_from_ms, t.history_to_ms), (None, None));
        assert_eq!((t.gaps[0].from_ms, t.gaps[0].to_ms), (1000, 3000));
        assert!(t.check().is_ok(), "{:?}", t.check());
    }

    #[tokio::test]
    async fn page_truncation_does_not_split_events_sharing_a_millisecond() {
        use picket_api::unifi::ControllerConfig;
        use picket_unifi::testkit::{KEY, Server, Site};
        let total = MAX_HISTORY_PAGES * HISTORY_PAGE + 2;
        let mut events = Vec::with_capacity(total);
        // First 5 events at 2001, remaining events all share millisecond 2000 across the page limit.
        for i in 0..total {
            let at = if i < 5 { 2001 } else { 2000 };
            events.push(serde_json::json!({
                "id": format!("e-{i}"),
                "timestamp": at,
                "event": "CLIENT_CONNECTED_WIRELESS",
                "parameters": {
                    "CLIENT": {"id": format!("00:00:00:00:{:02x}:{:02x}", i / 256, i % 256)},
                    "DEVICE": {"id": "aa:bb:cc:dd:ee:01"},
                    "NETWORK": {"id": "lan"}
                }
            }));
        }
        let site = Site {
            id: "s1".into(),
            name: "default".into(),
            role: "admin".into(),
            events: Some(events),
            ..Default::default()
        };
        let srv = Server::start(vec![site], std::time::Duration::ZERO).await;
        let cfg = ControllerConfig {
            url: srv.url(),
            pin_sha256: Some(srv.leaf_sha256.iter().map(|b| format!("{b:02x}")).collect()),
            ..Default::default()
        };
        let client = ControllerClient::new(&cfg, KEY).unwrap();
        let later = Instant::now() + std::time::Duration::from_secs(60);
        let h = read_history(&client, "default", 1000, 3000, later, &Ids::default(), &mut None)
            .await
            .unwrap();
        assert!(h.events.iter().all(|e| e.at_ms > 2000));
        assert_eq!(h.events.len(), 5);
        assert_eq!(h.covered, Some((2001, 3000)));
        assert_eq!(h.gaps.len(), 1);
        assert_eq!((h.gaps[0].from_ms, h.gaps[0].to_ms), (1000, 2000));
    }

    fn port_ev(key: &str, at: i64, mac: &str, port: Option<u16>) -> TopologyEvent {
        TopologyEvent {
            key: key.into(),
            at_ms: at,
            mac: mac.into(),
            kind: if port.is_some() {
                TopologyKind::Connected
            } else {
                TopologyKind::Disconnected
            },
            source: TopologySource::History,
            wired: Some(true),
            uplink: Uplink {
                switch_mac: port.map(|_| "dd:00:00:00:00:01".into()),
                port,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// The batch claims what both lists read in full; wired moves come from the timeline while
    /// it reads; the cursor follows the timeline, or stays while a list fails for a moment.
    #[test]
    fn history_coverage_is_what_both_lists_read() {
        let (since, now) = (1_000, 10_000);
        let list = || History {
            events: vec![TopologyEvent {
                wired: Some(false),
                ..port_ev("h:wifi", 2_500, "aa:00:00:00:00:02", None)
            }],
            since_ms: since,
            covered: Some((since, now)),
            gaps: vec![],
            supported: true,
        };
        let ports = |status, reached| Ports {
            events: vec![port_ev("p:1", 3_000, "aa:00:00:00:00:01", Some(4))],
            reached,
            gaps: vec![],
            status,
        };
        let keys = |h: &History| h.events.iter().map(|e| e.key.clone()).collect::<Vec<_>>();

        let (h, cursor) = combine(since, now, Some(list()), ports(Status::Readable, 6_000));
        assert_eq!(
            h.covered,
            Some((since, 6_000)),
            "the timeline stopped at its budget"
        );
        assert_eq!(keys(&h), ["h:wifi", "p:1"]);
        assert!(h.supported);
        assert_eq!(cursor, Some(6_000));

        let unsupported = Ports {
            events: vec![],
            reached: now,
            gaps: vec![TopologyGap {
                from_ms: since,
                to_ms: now,
                reason: "ports_unsupported".into(),
            }],
            status: Status::Unavailable("ports_unsupported"),
        };
        let (h, cursor) = combine(since, now, Some(list()), unsupported);
        assert_eq!(h.covered, None, "no wired coverage is claimed");
        assert_eq!(keys(&h), ["h:wifi"], "wireless events are still kept");
        assert_eq!(h.gaps.len(), 1);
        assert!(!h.supported);
        assert_eq!(cursor, Some(now), "the gap was reported");

        let (h, cursor) = combine(since, now, Some(list()), ports(Status::Unknown, since));
        assert_eq!((h.covered, cursor), (None, None), "a transient timeline failure");
        let (h, cursor) = combine(since, now, None, ports(Status::Readable, now));
        assert_eq!((h.covered, cursor), (None, None), "a failed event list");
        assert_eq!(keys(&h), ["p:1"], "what the timeline read still goes");

        let mut full = ports(Status::Readable, now);
        full.gaps.push(TopologyGap {
            from_ms: 2_000,
            to_ms: 2_100,
            reason: "truncated".into(),
        });
        let (h, _) = combine(since, now, Some(list()), full);
        assert_eq!(
            h.covered,
            Some((2_100, now)),
            "nothing before a truncated window is claimed"
        );
        assert_eq!(h.gaps.len(), 1);

        assert_eq!(keys(&h), ["h:wifi", "p:1"]);
        let mut cut = list();
        cut.covered = Some((4_000, now));
        let (h, _) = combine(since, now, Some(cut), ports(Status::Readable, now));
        assert_eq!(
            h.covered,
            Some((4_000, now)),
            "the event list's truncation narrows it"
        );
    }

    #[test]
    fn a_full_turnover_sends_every_current_mac_for_reconciliation() {
        use picket_api::unifi::MAX_SITE_CLIENTS;
        let group = |prefix: u8| {
            (0..=MAX_SITE_CLIENTS)
                .map(|i| {
                    let mac = format!("02:00:00:{prefix:02x}:{:02x}:{:02x}", i / 256, i % 256);
                    (
                        mac,
                        Place {
                            device: i == 0,
                            name: None,
                            network: None,
                            wired: Some(true),
                            uplink: Uplink::default(),
                            ips: vec![],
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let old = group(1);
        let now = group(2);
        assert!(old.len() + now.len() > MAX_TOPOLOGY_EVENTS);
        let (events, macs) = snapshot(Some(&old), &now, None, "read", 100);
        assert_eq!(events.len(), now.len());
        assert!(events.iter().all(|e| e.kind == TopologyKind::Observed));
        assert!(macs.as_ref().unwrap().iter().eq(now.keys()));
        let mut t = batch("b".into(), "gen", "s", Some(("read", 100, events)), None, None);
        t.snapshot_macs = macs;
        assert_eq!(t.check(), Ok(()));
    }

    #[test]
    fn recent_ports_are_bounded_even_with_equal_timestamps() {
        let tracker = Tracker::default();
        let mut events: Vec<_> = (0..=MAX_RECENT_PORTS)
            .map(|i| {
                let mac = format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256);
                port_ev(&format!("p:{i}"), 10, &mac, Some(1))
            })
            .collect();
        events[0].at_ms += 1;
        let seen = tracker.pending_ports("gen", "site", &events, 11);
        assert_eq!(seen.len(), MAX_RECENT_PORTS);
        assert!(
            seen.contains_key(&events[0].mac),
            "keep the newest even if it sorts first"
        );
        events.reverse();
        assert_eq!(tracker.pending_ports("gen", "site", &events, 11), seen);
    }

    /// A snapshot that still shows a wired MAC on its old port, within the lag after a port
    /// event, is held back: core keeps the port event, and the base is what core holds. After
    /// the lag the snapshot goes if it still disagrees.
    #[test]
    fn port_events_win_over_stale_snapshots() {
        let place = |port: u16, wired: Option<bool>| Place {
            device: false,
            name: Some("desk".into()),
            network: None,
            wired,
            uplink: Uplink {
                switch_mac: Some("dd:00:00:00:00:01".into()),
                port: Some(port),
                ..Default::default()
            },
            ips: vec![],
        };
        let mut t = Tracker::default();
        let base = BTreeMap::from([
            ("aa:00:00:00:00:01".to_string(), place(3, Some(true))),
            ("aa:00:00:00:00:02".to_string(), place(5, Some(true))),
        ]);
        let at = 100 * 60_000;
        let recent = t.pending_ports(
            "g1",
            "s1",
            &[
                port_ev("p:old", at - 120_000, "aa:00:00:00:00:01", Some(9)),
                port_ev("p:1", at - 60_000, "aa:00:00:00:00:01", Some(4)),
                port_ev("p:2", at - 30_000, "aa:00:00:00:00:02", None),
                port_ev("p:3", at - 30_000, "aa:00:00:00:00:03", Some(1)),
            ],
            at,
        );
        t.acknowledged("g1", "s1", at, base.clone(), BTreeMap::new(), recent);
        // The read still shows both on their old ports; a third is on Wi-Fi now.
        let mut now = base.clone();
        now.insert("aa:00:00:00:00:03".into(), place(1, Some(false)));
        let earlier = stale(&now, t.ports("g1", "s1"), at - 30_001);
        assert!(
            !earlier.contains_key("aa:00:00:00:00:02"),
            "a later disconnect cannot suppress an earlier observation"
        );
        let held = stale(&now, t.ports("g1", "s1"), at);
        assert_eq!(held.len(), 2, "{held:?}");
        assert_eq!(held["aa:00:00:00:00:01"].as_ref().unwrap().uplink.port, Some(4));
        assert_eq!(held["aa:00:00:00:00:02"], None, "unplugged");
        let (mut ev, macs) = snapshot(None, &now, None, "r1", at);
        ev.retain(|e| !held.contains_key(&e.mac));
        assert_eq!(
            ev.iter().map(|e| e.mac.as_str()).collect::<Vec<_>>(),
            ["aa:00:00:00:00:03"],
            "only what no port event contradicts"
        );
        // Without a base the batch still names every MAC the read showed, held ones included,
        // so core marks none of them departed; with one, the diff carries the departures.
        assert_eq!(
            macs.as_ref().unwrap().as_slice(),
            ["aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"]
        );
        assert_eq!(snapshot(Some(&base), &now, None, "r1", at).1, None);
        let mut b = batch("b1".into(), "g1", "s1", Some(("r1", at, ev)), None, None);
        b.snapshot_macs = macs;
        assert_eq!(b.check(), Ok(()));
        assert_eq!(b.snapshot_macs.as_ref().map(Vec::len), Some(3));
        let recent = t.pending_ports("g1", "s1", &[], at);
        t.acknowledged("g1", "s1", at, now.clone(), held, recent);
        let b = t.base("g1", "s1", at).unwrap();
        assert_eq!(b["aa:00:00:00:00:01"].uplink.port, Some(4));
        assert!(!b.contains_key("aa:00:00:00:00:02"));

        // The next read shows the move, with the name the port event didn't carry.
        let mut moved = now.clone();
        moved.insert("aa:00:00:00:00:01".into(), place(4, Some(true)));
        let held = stale(&moved, t.ports("g1", "s1"), at + 60_000);
        assert!(!held.contains_key("aa:00:00:00:00:01"));
        let ev = snapshot_events(
            t.base("g1", "s1", at + 60_000),
            &moved,
            &BTreeSet::new(),
            "r2",
            at + 60_000,
        );
        assert!(ev.iter().all(|e| e.mac != "aa:00:00:00:00:03"), "unchanged");
        let sent = ev.iter().find(|e| e.mac == "aa:00:00:00:00:01").unwrap();
        assert_eq!((sent.uplink.port, sent.name.as_deref()), (Some(4), Some("desk")));

        // Past the lag a disagreeing snapshot is believed.
        let late = at + PORT_LAG_MS + 1;
        assert!(stale(&now, t.ports("g1", "s1"), late).is_empty());
        assert!(t.pending_ports("g1", "s1", &[], late).is_empty(), "forgotten");
        assert!(t.ports("g2", "s1").is_none(), "another generation has none");
    }

    /// A new controller generation reusing the site id starts from nothing: no snapshot base,
    /// no history cursor, so nothing the old controller said is diffed against or resumed.
    /// A wireless client that roamed or left after the active list was read is held back with
    /// the place its event gives; an event before the read, or one that agrees, holds nothing.
    #[test]
    fn a_roam_during_the_read_holds_back_the_snapshot() {
        let wifi = |ap: &str| Place {
            device: false,
            name: Some("phone".into()),
            network: Some("n1".into()),
            wired: Some(false),
            uplink: Uplink {
                ap_mac: Some(ap.into()),
                essid: Some("home".into()),
                ..Default::default()
            },
            ips: vec![],
        };
        let now = BTreeMap::from([
            ("aa:00:00:00:00:01".to_owned(), wifi("f0:00:00:00:00:01")),
            ("aa:00:00:00:00:02".to_owned(), wifi("f0:00:00:00:00:01")),
            ("aa:00:00:00:00:03".to_owned(), wifi("f0:00:00:00:00:01")),
            ("aa:00:00:00:00:04".to_owned(), wifi("f0:00:00:00:00:01")),
        ]);
        let ev = |mac: &str, at: i64, kind: TopologyKind, ap: Option<&str>| TopologyEvent {
            key: format!("h:{mac}:{at}"),
            at_ms: at,
            mac: mac.into(),
            kind,
            source: TopologySource::History,
            network: Some("n1".into()),
            wired: Some(false),
            uplink: Uplink {
                ap_mac: ap.map(Into::into),
                ..Default::default()
            },
            ..Default::default()
        };
        let (start, at) = (1_000, 2_000);
        let events = [
            // Roamed during the read, then roamed again.
            ev(
                "aa:00:00:00:00:01",
                1_200,
                TopologyKind::Roamed,
                Some("f0:00:00:00:00:09"),
            ),
            ev(
                "aa:00:00:00:00:01",
                1_500,
                TopologyKind::Roamed,
                Some("f0:00:00:00:00:02"),
            ),
            // Left during the read.
            ev("aa:00:00:00:00:02", 1_300, TopologyKind::Disconnected, None),
            // Before the read started.
            ev(
                "aa:00:00:00:00:03",
                900,
                TopologyKind::Roamed,
                Some("f0:00:00:00:00:02"),
            ),
            // As the snapshot has it.
            ev(
                "aa:00:00:00:00:04",
                1_400,
                TopologyKind::Connected,
                Some("f0:00:00:00:00:01"),
            ),
            // Two at one time: the last counts, as core orders them.
            ev(
                "aa:00:00:00:00:03",
                1_600,
                TopologyKind::Connected,
                Some("f0:00:00:00:00:01"),
            ),
            ev("aa:00:00:00:00:03", 1_600, TopologyKind::Disconnected, None),
            // Another network on the same access point.
            TopologyEvent {
                network: Some("n2".into()),
                ..ev(
                    "aa:00:00:00:00:05",
                    1_700,
                    TopologyKind::Connected,
                    Some("f0:00:00:00:00:01"),
                )
            },
        ];
        let mut now = now;
        now.insert("aa:00:00:00:00:05".to_owned(), wifi("f0:00:00:00:00:01"));
        let held = roamed(&now, &events, start, at);
        assert_eq!(held.len(), 4, "{held:?}");
        assert_eq!(held["aa:00:00:00:00:03"], None);
        assert_eq!(
            held["aa:00:00:00:00:05"].as_ref().unwrap().network.as_deref(),
            Some("n2")
        );
        let moved = held["aa:00:00:00:00:01"].as_ref().unwrap();
        assert_eq!(moved.uplink.ap_mac.as_deref(), Some("f0:00:00:00:00:02"));
        assert_eq!(moved.wired, Some(false));
        assert_eq!(held["aa:00:00:00:00:02"], None, "it left");
    }

    #[test]
    fn another_generation_has_no_base_or_cursor() {
        let mut t = Tracker::default();
        let p = BTreeMap::from([(
            "aa:00:00:00:00:01".to_string(),
            Place {
                device: false,
                name: None,
                network: None,
                wired: Some(true),
                uplink: Uplink::default(),
                ips: vec![],
            },
        )]);
        t.acknowledged("g1", "s1", 0, p.clone(), BTreeMap::new(), HashMap::new());
        assert_eq!(t.base("g1", "s1", 1), Some(&p));
        t.acknowledged("g1", "s1", 1, p.clone(), BTreeMap::new(), HashMap::new());
        assert!(t.base("g1", "s1", FULL_SNAPSHOT_MS - 1).is_some());
        assert!(
            t.base("g1", "s1", FULL_SNAPSHOT_MS).is_none(),
            "a diff never extends the full snapshot deadline"
        );
        assert_eq!(t.base("g2", "s1", 1), None);
        t.acknowledged("g2", "s2", 0, p.clone(), BTreeMap::new(), HashMap::new());
        assert_eq!(t.base("g1", "s1", 1), None, "the old generation's bases go");

        let mut c = None;
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", complete(100));
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", complete(50));
        assert_eq!(
            crate::state::TopologyCursor::get(c.as_ref(), "g1", "s1").map(|c| (c.through_ms, c.caught_up)),
            Some((100, true)),
            "never back"
        );
        assert_eq!(crate::state::TopologyCursor::get(c.as_ref(), "g2", "s1"), None);
        crate::state::TopologyCursor::advance(&mut c, "g2", "s1", complete(10));
        assert_eq!(
            crate::state::TopologyCursor::get(c.as_ref(), "g2", "s1"),
            Some(complete(10))
        );
        assert_eq!(crate::state::TopologyCursor::get(c.as_ref(), "g1", "s1"), None);
    }

    #[test]
    fn unchanged_wired_device_reemits_snapshot_after_intervening_history_without_port_history() {
        let mac = "02:00:00:00:00:77".to_string();
        let wired_port3 = Place {
            device: false,
            name: Some("Desk".into()),
            network: Some("lan".into()),
            wired: Some(true),
            uplink: Uplink {
                switch_mac: Some("02:00:00:00:00:aa".into()),
                port: Some(3),
                ..Default::default()
            },
            ips: vec!["192.0.2.77".parse().unwrap()],
        };
        let base = BTreeMap::from([(mac.clone(), wired_port3.clone())]);
        let now = base.clone();

        // Intervening Wi-Fi roam and disconnect while port history is unavailable.
        let hist = History {
            supported: false,
            since_ms: 100,
            events: vec![
                TopologyEvent {
                    key: "h:wifi".into(),
                    at_ms: 150,
                    mac: mac.clone(),
                    kind: TopologyKind::Connected,
                    source: TopologySource::History,
                    wired: Some(false),
                    uplink: Uplink {
                        ap_mac: Some("02:00:00:00:00:bb".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                TopologyEvent {
                    key: "h:disc".into(),
                    at_ms: 180,
                    mac: mac.clone(),
                    kind: TopologyKind::Disconnected,
                    source: TopologySource::History,
                    wired: Some(false),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let (ev, macs) = snapshot(Some(&base), &now, Some(&hist), "r2", 200);
        assert_eq!(macs, None);
        assert_eq!(ev.len(), 1, "device returning to same port must re-emit snapshot");
        assert_eq!(ev[0].mac, mac);
        assert_eq!(ev[0].uplink.port, Some(3));
        assert_eq!(ev[0].wired, Some(true));

        // When port history IS supported, the port timeline reports the return itself.
        let supported_hist = History {
            supported: true,
            ..hist
        };
        let (ev_sup, _) = snapshot(Some(&base), &now, Some(&supported_hist), "r3", 200);
        assert!(ev_sup.is_empty(), "port history covers returns when supported");

        // A disconnect occurring just after the snapshot (at_ms < e.at_ms <= now_ms) is flagged so
        // the stored base drops the MAC and the next read re-emits its snapshot on return.
        let post_hist = History {
            supported: false,
            since_ms: 100,
            events: vec![TopologyEvent {
                key: "h:post-disc".into(),
                at_ms: 205,
                mac: mac.clone(),
                kind: TopologyKind::Disconnected,
                source: TopologySource::History,
                wired: Some(false),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(post_snapshot_changed(&now, &post_hist, 200), vec![mac.clone()]);
        assert!(
            post_snapshot_changed(
                &now,
                &History {
                    supported: true,
                    ..post_hist
                },
                200,
            )
            .is_empty()
        );
    }
}
