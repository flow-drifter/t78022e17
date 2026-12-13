//! Event-time topology (#729): where each client and UniFi device was attached, and when, sent
//! to core separately from the inventory (`POST /v1/unifi/topology`, one batch per site).
//!
//! The controller worker collects it in the same serialised pass as the read, so it never adds
//! a concurrent controller request, and nothing on the DNS path waits on it:
//!
//! - **Snapshot events**: each complete read's active clients and connected devices, as a diff
//!   against the last batch core acknowledged ([`Tracker`]): an `observed` event for each MAC
//!   that is new or moved, a `disconnected` one for each MAC no longer listed. After a restart
//!   and once an hour, send a full snapshot. Core drops repeated observations.
//!   Without a base the batch also lists every MAC the read showed ([`snapshot_macs`]), so core
//!   marks as departed those it still holds connected that left while no base was kept.
//! - **History events**: the controller's event list (`api/s/<site>/stat/event`), newest first,
//!   in pages of [`HISTORY_PAGE`], for wireless connects, roams and disconnects (event times in
//!   milliseconds), and the wired port timeline ([`super::ports`]) for cable moves. The event
//!   list's wired connects and disconnects are used only while the timeline can't be read. Each
//!   read resumes at the site's cursor (`state.json`), overlapping completed reads by
//!   [`TOPOLOGY_OVERLAP_MS`]. It
//!   reaches back at most [`TOPOLOGY_BACKFILL_MS`]; core drops repeated events by key.
//! - **Coverage** ([`combine`]): a batch claims one interval both lists read in full (after the
//!   last timeline window that wasn't), and only that. The cursor moves, once core acknowledges the batch, to the end the timeline reached
//!   or reported as a gap; it stays where it was while either list fails for a moment, so the
//!   next read covers the interval again.
//! - **Gaps** are explicit: past [`MAX_HISTORY_PAGES`] pages the older part is `truncated`, a
//!   controller without the event list makes the interval `unsupported`, one without a readable
//!   timeline `ports_unsupported`, `ports_forbidden` or `ports_unrecognised`, and an edge away
//!   for longer than the backfill leaves `backfill_bound`.
//! - **Port events first**: the controller's topology can show a client or device on its old
//!   port for minutes after a cable move. A snapshot place that a port event within
//!   [`PORT_LAG_MS`] before the read contradicts is held back ([`stale`]): core keeps the port
//!   event's place, and the snapshot is sent once the lag has passed if it still disagrees.
//!   A MAC that leaves while held back may get no snapshot departure.

use std::collections::{BTreeMap, HashMap};

use serde::Deserialize;

use picket_api::unifi::{
    CLOCK_TOLERANCE_MS, ControllerError, HISTORY_PAGE, MAX_HISTORY_PAGES, MAX_TOPOLOGY_EVENTS, SiteInventory,
    TOPOLOGY_BACKFILL_MS, TOPOLOGY_OVERLAP_MS, Topology, TopologyEvent, TopologyGap, TopologyKind,
    TopologySource, Uplink,
};

use super::client::{ControllerClient, code};
use super::ports::{Ports, Status};
use super::read::{Legacy, MAX_LIST_BYTES, clean, legacy, loose_u16, mac};

/// The controller's event list for `site`: events of the last `within_h` hours, newest first.
pub fn events_path(site: &str, within_h: i64, start: usize) -> String {
    legacy(
        site,
        &format!("stat/event?within={within_h}&_sort=-time&_start={start}&_limit={HISTORY_PAGE}"),
    )
}

/// One event of the controller's list (only the fields Picket reads).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct WEvent {
    #[serde(rename = "_id")]
    pub id: String,
    /// `EVT_WU_Connected`, `EVT_LU_Disconnected`, `EVT_WG_Roam`, …
    pub key: String,
    /// Unix milliseconds.
    pub time: Option<i64>,
    /// The client (`user`), or a guest (`guest`).
    pub user: Option<String>,
    pub guest: Option<String>,
    pub ap: Option<String>,
    pub ap_to: Option<String>,
    pub sw: Option<String>,
    #[serde(deserialize_with = "loose_u16")]
    pub port: Option<u16>,
    pub ssid: Option<String>,
    pub network_id: Option<String>,
}

/// The topology event a controller event gives, if it is a connect, roam or disconnect of a
/// client on a port or an access point. `now_ms`: the edge's time at the read.
pub fn history_event(w: &WEvent, now_ms: i64) -> Option<TopologyEvent> {
    let rest = w.key.strip_prefix("EVT_")?;
    let (who, what) = rest.split_once('_')?;
    let wired = match who {
        "LU" | "LG" => true,
        "WU" | "WG" => false,
        _ => return None,
    };
    let kind = match what {
        "Connected" => TopologyKind::Connected,
        "Roam" if !wired => TopologyKind::Roamed,
        "Disconnected" => TopologyKind::Disconnected,
        _ => return None,
    };
    let at_ms = w.time.filter(|t| *t > 0)?;
    let m = mac(w.user.as_deref().or(w.guest.as_deref())?)?;
    if w.id.is_empty() || w.id.len() > 64 || w.id.chars().any(char::is_control) {
        return None;
    }
    let uplink = if kind == TopologyKind::Disconnected {
        Uplink::default()
    } else if wired {
        Uplink {
            switch_mac: w.sw.as_deref().and_then(mac),
            port: w.port,
            ..Default::default()
        }
    } else {
        let ap = if kind == TopologyKind::Roamed {
            w.ap_to.as_deref()
        } else {
            w.ap.as_deref()
        };
        Uplink {
            ap_mac: ap.and_then(mac),
            essid: w.ssid.as_deref().map(clean).filter(|s| !s.is_empty()),
            ..Default::default()
        }
    };
    let network = w
        .network_id
        .as_deref()
        .filter(|n| picket_api::unifi::is_object_id(n))
        .map(str::to_owned);
    Some(TopologyEvent {
        key: format!("h:{}", w.id),
        at_ms,
        mac: m,
        kind,
        source: TopologySource::History,
        device: false,
        name: None,
        network,
        wired: Some(wired),
        uplink,
        ips: vec![],
        clock_ahead: at_ms > now_ms + CLOCK_TOLERANCE_MS,
    })
}

/// What one site's history read found.
#[derive(Debug, Default)]
pub struct History {
    pub events: Vec<TopologyEvent>,
    /// The interval read in full.
    pub covered: Option<(i64, i64)>,
    pub gaps: Vec<TopologyGap>,
    /// The controller has an event list.
    pub supported: bool,
}

/// Reads `site`'s history from `since_ms` to `now_ms`, page by page (module docs). `Err`: the
/// read failed; nothing it read is used.
pub async fn read_history(
    client: &ControllerClient,
    site: &str,
    since_ms: i64,
    now_ms: i64,
) -> Result<History, ControllerError> {
    let within_h = ((now_ms - since_ms).max(0) / 3_600_000 + 1).min(TOPOLOGY_BACKFILL_MS / 3_600_000 + 1);
    let mut out = History {
        supported: true,
        ..Default::default()
    };
    let mut oldest = now_ms;
    let mut reached = false;
    for page in 0..MAX_HISTORY_PAGES {
        let path = events_path(site, within_h, page * HISTORY_PAGE);
        let list = match client.get::<Legacy<WEvent>>(&path, MAX_LIST_BYTES).await {
            Ok(l) => l.ok(&path)?,
            Err(e) if e.code == code::NOT_FOUND => {
                return Ok(History {
                    gaps: vec![TopologyGap {
                        from_ms: since_ms,
                        to_ms: now_ms,
                        reason: "unsupported".into(),
                    }],
                    ..Default::default()
                });
            }
            Err(e) => return Err(e),
        };
        let n = list.len();
        for w in &list {
            let Some(t) = w.time else { continue };
            oldest = oldest.min(t);
            if t < since_ms {
                reached = true;
                continue;
            }
            if let Some(e) = history_event(w, now_ms) {
                out.events.push(e);
            }
        }
        if reached || n < HISTORY_PAGE {
            reached = true;
            break;
        }
    }
    if reached {
        out.covered = Some((since_ms, now_ms));
    } else {
        // More than the pages hold: what was read covers from its oldest event on.
        out.covered = Some((oldest.max(since_ms), now_ms));
        out.gaps.push(TopologyGap {
            from_ms: since_ms,
            to_ms: oldest.max(since_ms),
            reason: "truncated".into(),
        });
    }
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

/// The snapshot events of `now` against `base` (module docs): every MAC when there is no base.
/// Places in `held` ([`stale`]) send nothing.
pub fn snapshot_events(
    base: Option<&BTreeMap<String, Place>>,
    now: &BTreeMap<String, Place>,
    held: &BTreeMap<String, Option<Place>>,
    read_id: &str,
    at_ms: i64,
) -> Vec<TopologyEvent> {
    let mut out = Vec::new();
    for (m, p) in now {
        if base.and_then(|b| b.get(m)) == Some(p) || held.contains_key(m) {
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

/// Every MAC of a complete read's `now` when there is no `base` to diff against (module docs):
/// held places included, since core keeps their port event's place rather than a departure.
pub fn snapshot_macs(
    base: Option<&BTreeMap<String, Place>>,
    now: &BTreeMap<String, Place>,
) -> Option<Vec<String>> {
    base.is_none().then(|| now.keys().cloned().collect())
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
        Some(c) if c.caught_up => ((c.through_ms - TOPOLOGY_OVERLAP_MS).max(floor), None),
        Some(c) => (c.through_ms, None),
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
        ..Default::default()
    };
    let mut list_cov = None;
    let listed = list.is_some();
    if let Some(l) = list {
        list_cov = l.covered;
        out.gaps = l.gaps;
        // Wired moves come from the timeline while it can be read.
        out.events = l
            .events
            .into_iter()
            .filter(|e| !(readable && e.wired == Some(true)))
            .collect();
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
        if at_ms - seen.at_ms > PORT_LAG_MS {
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
            uplink: Uplink {
                switch_mac: Some(sw.clone()),
                port: Some(*port),
                ..Default::default()
            },
            ..p.clone()
        });
        out.insert(m.clone(), kept);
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
        t.events.truncate(MAX_TOPOLOGY_EVENTS);
    }
    t.gaps.extend(extra_gap);
    if let Some(mut h) = history {
        let room = MAX_TOPOLOGY_EVENTS - t.events.len();
        if h.events.len() > room {
            h.events.sort_by_key(|e| std::cmp::Reverse(e.at_ms));
            h.events.truncate(room);
            if let Some((from, to)) = h.covered {
                let kept_from = h.events.last().map_or(to, |e| e.at_ms).max(from);
                h.gaps.push(TopologyGap {
                    from_ms: from,
                    to_ms: kept_from,
                    reason: "truncated".into(),
                });
                h.covered = Some((kept_from, to));
            }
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
    ) {
        self.generation(generation);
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

    /// Notes `site`'s port events, forgetting those older than [`PORT_LAG_MS`] before `now_ms`
    /// and, past [`MAX_RECENT_PORTS`] MACs, the oldest.
    pub fn note_ports(&mut self, generation: &str, site: &str, events: &[TopologyEvent], now_ms: i64) {
        self.generation(generation);
        let seen = self.ports.entry(site.to_owned()).or_default();
        for e in events {
            if seen.get(&e.mac).is_some_and(|s| s.at_ms > e.at_ms) {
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
        seen.retain(|_, s| now_ms - s.at_ms <= PORT_LAG_MS);
        if seen.len() > MAX_RECENT_PORTS {
            let mut times: Vec<i64> = seen.values().map(|s| s.at_ms).collect();
            let from = times.len() - MAX_RECENT_PORTS;
            let (_, floor, _) = times.select_nth_unstable(from);
            let floor = *floor;
            seen.retain(|_, s| s.at_ms >= floor);
        }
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

    fn w(id: &str, key: &str, time: i64, extra: serde_json::Value) -> WEvent {
        let mut v = serde_json::json!({"_id": id, "key": key, "time": time});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn controller_events_become_port_and_wireless_moves() {
        let now = 1_000_000;
        let e = history_event(
            &w(
                "e1",
                "EVT_LU_Connected",
                900_000,
                serde_json::json!({"user": "AA:BB:CC:00:00:01", "sw": "dd:00:00:00:00:01", "port": "7"}),
            ),
            now,
        )
        .unwrap();
        assert_eq!(e.key, "h:e1");
        assert_eq!(e.mac, "aa:bb:cc:00:00:01");
        assert_eq!(e.kind, TopologyKind::Connected);
        assert_eq!(e.wired, Some(true));
        assert_eq!(e.uplink.switch_mac.as_deref(), Some("dd:00:00:00:00:01"));
        assert_eq!(e.uplink.port, Some(7));
        assert!(!e.clock_ahead);
        let r = history_event(
            &w("e2", "EVT_WG_Roam", now + 60_000, serde_json::json!({"guest": "aa:bb:cc:00:00:02", "ap_from": "dd:00:00:00:00:02", "ap_to": "dd:00:00:00:00:03", "ssid": "Guest"})),
            now,
        )
        .unwrap();
        assert_eq!(r.kind, TopologyKind::Roamed);
        assert_eq!(r.uplink.ap_mac.as_deref(), Some("dd:00:00:00:00:03"));
        assert_eq!(r.uplink.essid.as_deref(), Some("Guest"));
        assert!(r.clock_ahead, "a controller clock ahead is flagged");
        let d = history_event(
            &w(
                "e3",
                "EVT_WU_Disconnected",
                1,
                serde_json::json!({"user": "aa:bb:cc:00:00:02", "ap": "dd:00:00:00:00:03"}),
            ),
            now,
        )
        .unwrap();
        assert_eq!(d.kind, TopologyKind::Disconnected);
        assert_eq!(d.uplink, Uplink::default());
        for (key, extra) in [
            (
                "EVT_WU_RoamRadio",
                serde_json::json!({"user": "aa:bb:cc:00:00:02"}),
            ),
            (
                "EVT_SW_Lost_Contact",
                serde_json::json!({"sw": "dd:00:00:00:00:01"}),
            ),
            ("EVT_LU_Connected", serde_json::json!({"user": "not-a-mac"})),
        ] {
            assert!(history_event(&w("x", key, 5, extra), now).is_none(), "{key}");
        }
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
        let none = BTreeMap::new();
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
                },
            );
            cursor = serde_json::from_slice(&serde_json::to_vec(&cursor).unwrap()).unwrap();
            let saved = crate::state::TopologyCursor::get(cursor.as_ref(), "g", "s");
            assert_eq!(history_start(saved, now), (through_ms, None));
        }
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
        let h = History {
            events: (0..n).map(ev).collect(),
            covered: Some((500, 1000 + n)),
            gaps: vec![],
            supported: true,
        };
        let t = batch("b1".into(), "g1", "s1", Some(("r", 5, snap)), Some(h), None);
        assert_eq!(t.events.len(), MAX_TOPOLOGY_EVENTS);
        let kept_from = 1000 + 10;
        assert_eq!(t.history_from_ms, Some(kept_from));
        assert_eq!(t.gaps.len(), 1);
        assert_eq!((t.gaps[0].from_ms, t.gaps[0].to_ms), (500, kept_from));
        assert!(t.check().is_ok(), "{:?}", t.check());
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
            events: vec![
                port_ev("h:wired", 2_000, "aa:00:00:00:00:01", Some(3)),
                TopologyEvent {
                    wired: Some(false),
                    ..port_ev("h:wifi", 2_500, "aa:00:00:00:00:02", None)
                },
            ],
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
        assert_eq!(
            keys(&h),
            ["h:wifi", "p:1"],
            "the event list's wired move is dropped"
        );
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
        assert_eq!(
            keys(&h),
            ["h:wired", "h:wifi"],
            "the event list's wired moves are kept"
        );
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

        let mut cut = list();
        cut.covered = Some((4_000, now));
        let (h, _) = combine(since, now, Some(cut), ports(Status::Readable, now));
        assert_eq!(
            h.covered,
            Some((4_000, now)),
            "the event list's truncation narrows it"
        );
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
        t.acknowledged("g1", "s1", at, base.clone(), BTreeMap::new());
        t.note_ports(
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
        // The read still shows both on their old ports; a third is on Wi-Fi now.
        let mut now = base.clone();
        now.insert("aa:00:00:00:00:03".into(), place(1, Some(false)));
        let held = stale(&now, t.ports("g1", "s1"), at);
        assert_eq!(held.len(), 2, "{held:?}");
        assert_eq!(held["aa:00:00:00:00:01"].as_ref().unwrap().uplink.port, Some(4));
        assert_eq!(held["aa:00:00:00:00:02"], None, "unplugged");
        let ev = snapshot_events(None, &now, &held, "r1", at);
        assert_eq!(
            ev.iter().map(|e| e.mac.as_str()).collect::<Vec<_>>(),
            ["aa:00:00:00:00:03"],
            "only what no port event contradicts"
        );
        // Without a base the batch still names every MAC the read showed, held ones included,
        // so core marks none of them departed; with one, the diff carries the departures.
        assert_eq!(
            snapshot_macs(None, &now).unwrap(),
            ["aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"]
        );
        assert_eq!(snapshot_macs(Some(&base), &now), None);
        let mut b = batch("b1".into(), "g1", "s1", Some(("r1", at, ev)), None, None);
        b.snapshot_macs = snapshot_macs(None, &now);
        assert_eq!(b.check(), Ok(()));
        assert_eq!(b.snapshot_macs.as_ref().map(Vec::len), Some(3));
        t.acknowledged("g1", "s1", at, now.clone(), held);
        let b = t.base("g1", "s1", at).unwrap();
        assert_eq!(b["aa:00:00:00:00:01"].uplink.port, Some(4));
        assert!(!b.contains_key("aa:00:00:00:00:02"));

        // The next read shows the move: it goes.
        let mut moved = now.clone();
        moved.insert("aa:00:00:00:00:01".into(), place(4, Some(true)));
        let held = stale(&moved, t.ports("g1", "s1"), at + 60_000);
        assert!(!held.contains_key("aa:00:00:00:00:01"));
        let ev = snapshot_events(t.base("g1", "s1", at + 60_000), &moved, &held, "r2", at + 60_000);
        assert!(ev.iter().all(|e| e.mac != "aa:00:00:00:00:03"), "unchanged");

        // Past the lag a disagreeing snapshot is believed.
        let late = at + PORT_LAG_MS + 1;
        assert!(stale(&now, t.ports("g1", "s1"), late).is_empty());
        t.note_ports("g1", "s1", &[], late);
        assert!(t.ports("g1", "s1").unwrap().is_empty(), "forgotten");
        assert!(t.ports("g2", "s1").is_none(), "another generation has none");
    }

    /// A new controller generation reusing the site id starts from nothing: no snapshot base,
    /// no history cursor, so nothing the old controller said is diffed against or resumed.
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
        t.acknowledged("g1", "s1", 0, p.clone(), BTreeMap::new());
        assert_eq!(t.base("g1", "s1", 1), Some(&p));
        t.acknowledged("g1", "s1", 1, p.clone(), BTreeMap::new());
        assert!(t.base("g1", "s1", FULL_SNAPSHOT_MS - 1).is_some());
        assert!(
            t.base("g1", "s1", FULL_SNAPSHOT_MS).is_none(),
            "a diff never extends the full snapshot deadline"
        );
        assert_eq!(t.base("g2", "s1", 1), None);
        t.acknowledged("g2", "s2", 0, p.clone(), BTreeMap::new());
        assert_eq!(t.base("g1", "s1", 1), None, "the old generation's bases go");

        let mut c = None;
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", complete(100));
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", complete(50));
        assert_eq!(
            crate::state::TopologyCursor::get(c.as_ref(), "g1", "s1"),
            Some(complete(100)),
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
}
