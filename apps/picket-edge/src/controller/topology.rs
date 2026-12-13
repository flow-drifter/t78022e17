//! Event-time topology (#729): where each client and UniFi device was attached, and when, sent
//! to core separately from the inventory (`POST /v1/unifi/topology`, one batch per site).
//!
//! The controller worker collects it in the same serialised pass as the read, so it never adds
//! a concurrent controller request, and nothing on the DNS path waits on it:
//!
//! - **Snapshot events**: each complete read's active clients and connected devices, as a diff
//!   against the last batch core acknowledged ([`Tracker`]): an `observed` event for each MAC
//!   that is new or moved, a `disconnected` one for each MAC no longer listed. After a restart
//!   the base is empty, so every MAC is sent once; core drops events that repeat a MAC's state.
//! - **History events**: the controller's event list (`api/s/<site>/stat/event`), newest first,
//!   in pages of [`HISTORY_PAGE`], for wired port and wireless connects, roams and disconnects
//!   (event times in milliseconds). Each read resumes at the history end core acknowledged for
//!   the site (`state.json`), [`TOPOLOGY_OVERLAP_MS`] earlier, and reaches back at most
//!   [`TOPOLOGY_BACKFILL_MS`]; core drops repeated events by key.
//! - **Gaps** are explicit: past [`MAX_HISTORY_PAGES`] pages the older part is `truncated`, a
//!   controller without the event list makes the interval `unsupported`, and an edge away for
//!   longer than the backfill leaves `backfill_bound`. A failed history read sends no gap: the
//!   cursor stays, and the next read covers the interval again.

use std::collections::BTreeMap;

use serde::Deserialize;

use picket_api::unifi::{
    CLOCK_TOLERANCE_MS, ControllerError, HISTORY_PAGE, MAX_HISTORY_PAGES, MAX_TOPOLOGY_EVENTS, SiteInventory,
    TOPOLOGY_BACKFILL_MS, TOPOLOGY_OVERLAP_MS, Topology, TopologyEvent, TopologyGap, TopologyKind,
    TopologySource, Uplink,
};

use super::client::{ControllerClient, code};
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
pub fn snapshot_events(
    base: Option<&BTreeMap<String, Place>>,
    now: &BTreeMap<String, Place>,
    read_id: &str,
    at_ms: i64,
) -> Vec<TopologyEvent> {
    let mut out = Vec::new();
    for (m, p) in now {
        if base.and_then(|b| b.get(m)) == Some(p) {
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

/// Where the next history read of a site starts, and the gap an absence longer than the
/// backfill leaves (module docs).
pub fn history_start(cursor: Option<i64>, now_ms: i64) -> (i64, Option<TopologyGap>) {
    let floor = now_ms - TOPOLOGY_BACKFILL_MS;
    match cursor {
        None => (floor, None),
        Some(c) if c < floor => (
            floor,
            Some(TopologyGap {
                from_ms: c,
                to_ms: floor,
                reason: "backfill_bound".into(),
            }),
        ),
        Some(c) => ((c - TOPOLOGY_OVERLAP_MS).max(floor), None),
    }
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
#[derive(Debug, Default)]
pub struct Tracker {
    generation: String,
    base: BTreeMap<String, BTreeMap<String, Place>>,
}

impl Tracker {
    pub fn base(&self, generation: &str, site: &str) -> Option<&BTreeMap<String, Place>> {
        (self.generation == generation)
            .then(|| self.base.get(site))
            .flatten()
    }

    /// Core acknowledged `site`'s batch built from `places` under `generation`.
    pub fn acknowledged(&mut self, generation: &str, site: &str, places: BTreeMap<String, Place>) {
        if self.generation != generation {
            self.base.clear();
            generation.clone_into(&mut self.generation);
        }
        self.base.insert(site.to_owned(), places);
    }

    /// Forget every base (the controller or its key changed): the next batch sends every MAC.
    pub fn clear(&mut self) {
        self.base.clear();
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
        let first = snapshot_events(None, &p1, "r1", 10);
        assert_eq!(first.len(), 2);
        assert!(first.iter().any(|e| e.device && e.mac == "dd:00:00:00:00:01"));
        assert!(snapshot_events(Some(&p1), &p1, "r2", 20).is_empty());
        let mut moved = site.clone();
        moved.clients[0].uplink.port = Some(4);
        moved.devices.clear();
        let p2 = places(&moved);
        let diff = snapshot_events(Some(&p1), &p2, "r3", 30);
        assert_eq!(diff.len(), 2);
        assert!(
            diff.iter()
                .any(|e| e.kind == TopologyKind::Observed && e.uplink.port == Some(4))
        );
        assert!(diff.iter().any(|e| e.kind == TopologyKind::Disconnected
            && e.mac == "dd:00:00:00:00:01"
            && e.key == "s:r3:dd:00:00:00:00:01"));
    }

    #[test]
    fn history_resumes_with_overlap_and_flags_long_absences() {
        let now = 100 * 3_600_000;
        assert_eq!(history_start(None, now), (now - TOPOLOGY_BACKFILL_MS, None));
        let c = now - 3_600_000;
        assert_eq!(history_start(Some(c), now), (c - TOPOLOGY_OVERLAP_MS, None));
        let old = now - TOPOLOGY_BACKFILL_MS - 5;
        let (since, gap) = history_start(Some(old), now);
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
        t.acknowledged("g1", "s1", p.clone());
        assert_eq!(t.base("g1", "s1"), Some(&p));
        assert_eq!(t.base("g2", "s1"), None);
        t.acknowledged("g2", "s2", p.clone());
        assert_eq!(t.base("g1", "s1"), None, "the old generation's bases go");

        let mut c = None;
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", 100);
        crate::state::TopologyCursor::advance(&mut c, "g1", "s1", 50);
        assert_eq!(
            crate::state::TopologyCursor::get(c.as_ref(), "g1", "s1"),
            Some(100),
            "never back"
        );
        assert_eq!(crate::state::TopologyCursor::get(c.as_ref(), "g2", "s1"), None);
        crate::state::TopologyCursor::advance(&mut c, "g2", "s1", 10);
        assert_eq!(
            crate::state::TopologyCursor::get(c.as_ref(), "g2", "s1"),
            Some(10)
        );
        assert_eq!(crate::state::TopologyCursor::get(c.as_ref(), "g1", "s1"), None);
    }
}
