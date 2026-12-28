//! Event-time topology: a controlled clock replays a site's moves over the query window and
//! checks each record's context at its own time.

use super::{
    Confidence, DeviceContext, ENRICH_BATCH, ENRICH_MS, Facts, Identity, Location, MAX_CANDIDATES,
    capture_in, context_at, enrich_in, load, store_batch, store_membership, ts_ms,
};
use crate::logs::record::Rec;
use picket_api::unifi::{
    MAX_NEIGHBOURS, PORT_LAG_MS, Topology, TopologyAck, TopologyEvent, TopologyGap, TopologyKind,
    TopologySource, Uplink,
};
use rusqlite::{Connection, params};

const H: i64 = 3_600_000;
/// The window's start: everything below is at `T0 + n * H`.
const T0: i64 = 1_780_000_000_000;
const SITE: &str = "s1";
const GEN: &str = "g1";
const EDGE: &str = "e1";
const ASSIGNMENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

const LAPTOP: &str = "aa:00:00:00:00:01";
const PHONE: &str = "aa:00:00:00:00:02";
const HOST: &str = "aa:00:00:00:00:03";
const GUEST1: &str = "aa:00:00:00:00:04";
const GUEST2: &str = "aa:00:00:00:00:05";
const SW1: &str = "dd:00:00:00:00:01";
const GW: &str = "dd:00:00:00:00:09";
const AP1: &str = "dd:00:00:00:00:11";
const AP2: &str = "dd:00:00:00:00:12";

fn ts(ms: i64) -> String {
    ts_ms(ms)
}

fn db() -> Connection {
    let mut c = Connection::open_in_memory().unwrap();
    crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
    c.execute(
        "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
         VALUES (?1, ?2, ?3, ?4, ?5, '{}')",
        params![EDGE, ASSIGNMENT, GEN, SITE, ts(T0 - 100 * H)],
    )
    .unwrap();
    c
}

fn ev(
    key: &str,
    at: i64,
    mac: &str,
    kind: TopologyKind,
    source: TopologySource,
    uplink: Uplink,
) -> TopologyEvent {
    TopologyEvent {
        key: key.into(),
        at_ms: at,
        mac: mac.into(),
        kind,
        source,
        wired: Some(uplink.switch_mac.is_some()),
        uplink,
        network: Some("n1".into()),
        ..Default::default()
    }
}

fn port(sw: &str, p: u16) -> Uplink {
    Uplink {
        switch_mac: Some(sw.into()),
        port: Some(p),
        ..Default::default()
    }
}

fn ap(a: &str) -> Uplink {
    Uplink {
        ap_mac: Some(a.into()),
        essid: Some("Home".into()),
        ..Default::default()
    }
}

fn connected(key: &str, at: i64, mac: &str, u: Uplink) -> TopologyEvent {
    ev(key, at, mac, TopologyKind::Connected, TopologySource::History, u)
}

fn observed(key: &str, at: i64, mac: &str, u: Uplink, ips: &[&str]) -> TopologyEvent {
    TopologyEvent {
        ips: ips.iter().map(|i| i.parse().unwrap()).collect(),
        ..ev(key, at, mac, TopologyKind::Observed, TopologySource::Snapshot, u)
    }
}

fn left(key: &str, at: i64, mac: &str, source: TopologySource) -> TopologyEvent {
    TopologyEvent {
        network: None,
        wired: None,
        ..ev(
            key,
            at,
            mac,
            TopologyKind::Disconnected,
            source,
            Uplink::default(),
        )
    }
}

fn device(key: &str, at: i64, mac: &str, name: &str, u: Uplink) -> TopologyEvent {
    TopologyEvent {
        device: true,
        name: Some(name.into()),
        network: None,
        wired: None,
        ..ev(key, at, mac, TopologyKind::Observed, TopologySource::Snapshot, u)
    }
}

fn history(id: &str, from: i64, to: i64, events: Vec<TopologyEvent>) -> Topology {
    Topology {
        batch_id: id.into(),
        generation: GEN.into(),
        site: SITE.into(),
        history_from_ms: Some(from),
        history_to_ms: Some(to),
        events,
        ..Default::default()
    }
}

fn snapshot(id: &str, at: i64, events: Vec<TopologyEvent>) -> Topology {
    Topology {
        batch_id: id.into(),
        generation: GEN.into(),
        site: SITE.into(),
        snapshot_read: Some(format!("r{id}")),
        snapshot_ms: Some(at),
        events,
        ..Default::default()
    }
}

fn rec(at: i64, mac: Option<&str>, ip: &str) -> Rec {
    Rec {
        edge: EDGE.into(),
        boot: "b1".into(),
        seq: at,
        ts: ts(at),
        client_ip: ip.into(),
        mac: mac.map(str::to_owned),
        network: Some("n1".into()),
        assignment: Some(ASSIGNMENT.into()),
        selected: Some("network_profile".into()),
        profile: Some("home".into()),
        device_key: mac.map(|m| format!("mac:{m}")),
        ..Default::default()
    }
}

fn at(c: &Connection, r: &Rec) -> DeviceContext {
    context_at(c, &Facts::of(r), &ts(T0 + 100 * H)).unwrap()
}

fn store(c: &Connection, t: &Topology) -> TopologyAck {
    t.check().unwrap();
    store_batch(c, t, T0 + 72 * H).unwrap()
}

/// Moves over 72 hours, history read in full: each record gets where its device was at its own
/// time, at 24 h, 48 h and near 72 h; never a later position for an earlier time.
#[test]
fn replays_at_24_48_and_near_72_hours() {
    let c = db();
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 72 * H,
            vec![
                connected("h:1", T0 + H, LAPTOP, port(SW1, 3)),
                connected("h:2", T0 + 30 * H, LAPTOP, port(SW1, 5)),
                connected("h:3", T0 + 2 * H, PHONE, ap(AP1)),
                ev(
                    "h:4",
                    T0 + 40 * H,
                    PHONE,
                    TopologyKind::Roamed,
                    TopologySource::History,
                    ap(AP2),
                ),
                left("h:5", T0 + 60 * H, PHONE, TopologySource::History),
            ],
        ),
    );

    let l24 = at(&c, &rec(T0 + 24 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!((l24.switch_mac.as_deref(), l24.port), (Some(SW1), Some(3)));
    assert_eq!(l24.location, Location::Observed);
    assert_eq!(l24.identity, Identity::Observed);
    assert_eq!(l24.confidence, Confidence::Observed);
    assert_eq!(l24.site.as_deref(), Some(SITE));
    assert_eq!(l24.assignment.as_deref(), Some(ASSIGNMENT));
    assert_eq!(l24.located_at, Some(ts(T0 + H)));
    let l48 = at(&c, &rec(T0 + 48 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(l48.port, Some(5), "the move at 30 h");

    let p24 = at(&c, &rec(T0 + 24 * H, Some(PHONE), "192.168.1.11"));
    assert_eq!((p24.ap_mac.as_deref(), p24.wired), (Some(AP1), Some(false)));
    assert_eq!(p24.essid.as_deref(), Some("Home"));
    let p48 = at(&c, &rec(T0 + 48 * H, Some(PHONE), "192.168.1.11"));
    assert_eq!(p48.ap_mac.as_deref(), Some(AP2), "the roam at 40 h");
    // Near the window's end the phone had left: its last place, stale.
    let p72 = at(&c, &rec(T0 + 72 * H - 60_000, Some(PHONE), "192.168.1.11"));
    assert_eq!(p72.location, Location::Stale);
    assert_eq!(p72.ap_mac.as_deref(), Some(AP2));
    assert!(p72.flags.contains(&"disconnected".to_string()), "{:?}", p72.flags);

    // A device first seen at 20 h has no location at 10 h: a later position never establishes
    // an earlier one.
    store(
        &c,
        &history(
            "b2",
            T0 + 72 * H,
            T0 + 72 * H,
            vec![connected("h:6", T0 + 20 * H, HOST, port(SW1, 7))],
        ),
    );
    let early = at(&c, &rec(T0 + 10 * H, Some(HOST), "192.168.1.12"));
    assert_eq!(early.location, Location::Unknown);
    assert_eq!(early.confidence, Confidence::Unknown);
    assert_eq!(early.gap.as_deref(), Some("not_observed"));
    assert_eq!(early.port, None);
}

/// Bridged guests share their host's port: each is its own device, listed as the others'
/// neighbours, under the switch and the gateway above it. A translating host shows only itself.
#[test]
fn shared_ports_bridges_and_nested_guests() {
    let c = db();
    store(
        &c,
        &snapshot(
            "b1",
            T0 + H,
            vec![
                device("s:1:sw", T0 + H, SW1, "Office switch", port(GW, 1)),
                device("s:1:gw", T0 + H, GW, "Gateway", Uplink::default()),
                observed("s:1:h", T0 + H, HOST, port(SW1, 7), &["192.168.1.20"]),
                observed("s:1:g1", T0 + H, GUEST1, port(SW1, 7), &["192.168.1.21"]),
                observed("s:1:g2", T0 + H, GUEST2, port(SW1, 7), &["192.168.1.22"]),
                observed("s:1:l", T0 + H, LAPTOP, port(SW1, 3), &["192.168.1.10"]),
            ],
        ),
    );
    store(&c, &snapshot("b2", T0 + H + 5 * 60_000, vec![]));
    let g1 = at(&c, &rec(T0 + H + 60_000, Some(GUEST1), "192.168.1.21"));
    assert_eq!(g1.mac.as_deref(), Some(GUEST1), "a guest stays its own device");
    assert_eq!(g1.location, Location::Observed, "two snapshots cover the time");
    let n: Vec<&str> = g1.neighbours.iter().map(|n| n.mac.as_str()).collect();
    assert_eq!(
        n,
        [HOST, GUEST2],
        "the others on port 7, not the laptop on port 3"
    );
    let parents: Vec<(&str, Option<u16>)> = g1.parents.iter().map(|h| (h.mac.as_str(), h.port)).collect();
    assert_eq!(parents, [(SW1, Some(7)), (GW, Some(1))]);
    assert_eq!(g1.parents[0].name.as_deref(), Some("Office switch"));

    // The host's own records name the host: no hidden guest is invented behind it.
    let host = at(&c, &rec(T0 + H + 60_000, Some(HOST), "192.168.1.20"));
    assert_eq!(host.mac.as_deref(), Some(HOST));
    assert_eq!(host.neighbours.len(), 2);

    // A crowded port is capped.
    let crowd: Vec<TopologyEvent> = (0..MAX_NEIGHBOURS + 3)
        .map(|i| {
            observed(
                &format!("s:3:{i}"),
                T0 + 2 * H,
                &format!("bb:00:00:00:00:{i:02x}"),
                port(SW1, 9),
                &[],
            )
        })
        .collect();
    store(&c, &snapshot("b3", T0 + 2 * H, crowd));
    let one = at(
        &c,
        &rec(T0 + 2 * H + 1, Some("bb:00:00:00:00:00"), "192.168.1.30"),
    );
    assert_eq!(one.neighbours.len(), MAX_NEIGHBOURS);
    assert!(one.flags.contains(&"neighbours_truncated".to_string()));
}

/// Without a MAC on the record, the source address names the one device whose snapshot held it
/// at the time; an address two devices held names none, and a reused address never carries a
/// device over.
#[test]
fn addresses_are_inferred_only_when_one_device_held_them() {
    let c = db();
    let ip = "192.168.1.50";
    store(
        &c,
        &snapshot(
            "b1",
            T0 + H,
            vec![observed("s:1:l", T0 + H, LAPTOP, port(SW1, 3), &[ip])],
        ),
    );
    store(
        &c,
        &snapshot(
            "b2",
            T0 + 5 * H,
            vec![left("s:2:l", T0 + 5 * H, LAPTOP, TopologySource::Snapshot)],
        ),
    );
    store(
        &c,
        &snapshot(
            "b3",
            T0 + 6 * H,
            vec![observed("s:3:p", T0 + 6 * H, PHONE, ap(AP1), &[ip])],
        ),
    );

    let a = at(&c, &rec(T0 + 2 * H, None, ip));
    assert_eq!((a.mac.as_deref(), a.identity), (Some(LAPTOP), Identity::Inferred));
    assert_eq!(a.confidence, Confidence::Stale, "no snapshot covers 2 h");
    let b = at(&c, &rec(T0 + 6 * H + 1, None, ip));
    assert_eq!((b.mac.as_deref(), b.identity), (Some(PHONE), Identity::Inferred));
    assert_eq!(b.ap_mac.as_deref(), Some(AP1));
    let gone = at(&c, &rec(T0 + 5 * H + 1, None, ip));
    assert_eq!(gone.mac, None, "between the two holders the address names no one");

    // Both hold it at once: reused, so neither.
    store(
        &c,
        &snapshot(
            "b4",
            T0 + 7 * H,
            vec![observed("s:4:l", T0 + 7 * H, LAPTOP, port(SW1, 3), &[ip])],
        ),
    );
    let both = at(&c, &rec(T0 + 7 * H + 1, None, ip));
    assert_eq!(both.mac, None);
    assert_eq!(both.identity, Identity::Unknown);
    assert!(both.flags.contains(&"address_reused".to_string()));
    assert_eq!(both.gap.as_deref(), Some("no_identity"));
    // Another network's address is never this one's.
    let mut other = rec(T0 + 6 * H + 1, None, ip);
    other.network = Some("n2".into());
    assert_eq!(at(&c, &other).mac, None);
}

/// Times the edge couldn't read stay gaps with their reason, and missing evidence stays unknown.
#[test]
fn missing_evidence_and_gaps_are_explicit() {
    let c = db();
    let mut t = history(
        "b1",
        T0 + 10 * H,
        T0 + 20 * H,
        vec![connected("h:1", T0 + H, LAPTOP, port(SW1, 3))],
    );
    t.gaps.push(TopologyGap {
        from_ms: T0,
        to_ms: T0 + 10 * H,
        reason: "truncated".into(),
    });
    store(&c, &t);
    let in_gap = at(&c, &rec(T0 + 5 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(in_gap.location, Location::Stale);
    assert_eq!(in_gap.gap.as_deref(), Some("truncated"));
    assert_eq!(in_gap.port, Some(3), "the last place it had, marked stale");
    let after = at(&c, &rec(T0 + 30 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(
        (after.location, after.gap.as_deref()),
        (Location::Stale, Some("not_observed"))
    );
    let never = at(&c, &rec(T0 + 15 * H, Some(PHONE), "192.168.1.11"));
    assert_eq!(never.location, Location::Unknown);

    // A record naming no assignment: identity only, never a site guessed from an assignment
    // issued to its edge before its time.
    let mut none = rec(T0 + 15 * H, Some(PHONE), "192.168.1.11");
    none.assignment = None;
    let s = at(&c, &none);
    assert_eq!(
        (s.site.as_deref(), s.gap.as_deref()),
        (None, Some("no_assignment"))
    );
    assert_eq!(s.location, Location::Unknown);
    // One naming an assignment core no longer keeps, or another edge's: an explicit gap too.
    let mut gone = rec(T0 + 15 * H, Some(LAPTOP), "192.168.1.10");
    gone.assignment = Some("b".repeat(64));
    let g = at(&c, &gone);
    assert_eq!(
        (g.site.as_deref(), g.gap.as_deref()),
        (None, Some("assignment_unknown"))
    );
    let mut elsewhere = rec(T0 + 15 * H, Some(LAPTOP), "192.168.1.10");
    elsewhere.edge = "e2".into();
    assert_eq!(at(&c, &elsewhere).gap.as_deref(), Some("assignment_unknown"));
}

/// A replaced controller (new generation) reusing the site id and the same MACs: each record
/// joins only the history of the controller its assignment was built under, and an alert's
/// late enrichment stays in its own generation.
#[test]
fn a_new_generation_never_joins_another_generations_history() {
    let c = db();
    const NEW: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    c.execute(
        "INSERT INTO unifi_assignments(edge_id, assignment_id, generation, site_id, created_at, body_json)
         VALUES (?1, ?2, 'g2', ?3, ?4, '{}')",
        params![EDGE, NEW, SITE, ts(T0 + 10 * H)],
    )
    .unwrap();
    // The old controller saw the laptop on port 3, the new one on port 8, same site id.
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 20 * H,
            vec![connected("h:1", T0 + H, LAPTOP, port(SW1, 3))],
        ),
    );
    let mut second = history(
        "b2",
        T0 + 10 * H,
        T0 + 20 * H,
        vec![
            // The same controller event id: kept, as it is another controller's.
            connected("h:1", T0 + 11 * H, LAPTOP, port(SW1, 8)),
        ],
    );
    second.generation = "g2".into();
    assert_eq!(store(&c, &second).stored, 1);

    let old = at(&c, &rec(T0 + 12 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(old.port, Some(3), "the old assignment's controller");
    assert_eq!(old.generation.as_deref(), Some(GEN));
    let mut r = rec(T0 + 12 * H, Some(LAPTOP), "192.168.1.10");
    r.assignment = Some(NEW.into());
    let new = at(&c, &r);
    assert_eq!(new.port, Some(8), "the new controller's");
    // Before the new controller's history starts, its own topology knows nothing: the old
    // controller's rows never fill it.
    let mut early = rec(T0 + 5 * H, Some(LAPTOP), "192.168.1.10");
    early.assignment = Some(NEW.into());
    let e = at(&c, &early);
    assert_eq!((e.location, e.port), (Location::Unknown, None));

    // An alert of the new generation is enriched only by its own generation's batches.
    let a = alert(&c, "k1");
    let mut late = rec(T0 + 30 * H, Some(PHONE), "192.168.1.11");
    late.assignment = Some(NEW.into());
    capture_in(&c, a, &late, &ts(T0 + 30 * H)).unwrap();
    store(
        &c,
        &history(
            "b3",
            T0 + 20 * H,
            T0 + 31 * H,
            vec![connected("h:9", T0 + 29 * H, PHONE, ap(AP1))],
        ),
    );
    assert_eq!(enrich_in(&c, GEN, SITE, T0 + 31 * H).unwrap().ids().len(), 0);
    assert_eq!(load(&c, a).unwrap().unwrap().location, Location::Unknown);
    let mut mine = history(
        "b4",
        T0 + 20 * H,
        T0 + 31 * H,
        vec![connected("h:9", T0 + 29 * H, PHONE, ap(AP2))],
    );
    mine.generation = "g2".into();
    store(&c, &mine);
    assert_eq!(enrich_in(&c, "g2", SITE, T0 + 31 * H).unwrap().ids().len(), 1);
    assert_eq!(load(&c, a).unwrap().unwrap().ap_mac.as_deref(), Some(AP2));
}

/// Resumed, overlapping and repeated batches store each change once.
#[test]
fn overlapping_and_repeated_batches_store_once() {
    let c = db();
    let first = history(
        "b1",
        T0,
        T0 + 2 * H,
        vec![
            connected("h:1", T0 + H, LAPTOP, port(SW1, 3)),
            connected("h:2", T0 + H + 1, PHONE, ap(AP1)),
        ],
    );
    assert_eq!(store(&c, &first).stored, 2);
    let again = store(&c, &first);
    assert_eq!(
        (again.stored, again.duplicates),
        (0, 2),
        "sent again after a lost ack"
    );
    // The next read overlaps the last ten minutes and adds one move.
    let next = history(
        "b2",
        T0 + 2 * H - 10 * 60_000,
        T0 + 3 * H,
        vec![
            connected("h:2", T0 + H + 1, PHONE, ap(AP1)),
            connected("h:3", T0 + 2 * H + 1, LAPTOP, port(SW1, 4)),
        ],
    );
    let a = store(&c, &next);
    assert_eq!((a.stored, a.duplicates), (1, 1));
    // A snapshot repeating a device's state adds nothing; spans merge into one.
    let s = store(
        &c,
        &snapshot(
            "b3",
            T0 + 3 * H,
            vec![observed("s:3:l", T0 + 3 * H, LAPTOP, port(SW1, 4), &[])],
        ),
    );
    assert_eq!((s.stored, s.duplicates), (0, 1));
    let rows: i64 = c
        .query_row("SELECT count(*) FROM unifi_topology", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 3);
    let spans: Vec<(i64, i64)> = c
        .prepare("SELECT from_ms, to_ms FROM unifi_topology_spans WHERE kind = 'history'")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(spans, [(T0, T0 + 3 * H)]);
}

/// Events too close to the record to order against it, or from a controller clock ahead, are
/// flagged.
#[test]
fn clock_ambiguous_observations_are_flagged() {
    let c = db();
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 2 * H,
            vec![
                connected("h:1", T0 + H, LAPTOP, port(SW1, 3)),
                connected("h:2", T0 + H + 2_000, LAPTOP, port(SW1, 4)),
            ],
        ),
    );
    let r = at(&c, &rec(T0 + H + 1_000, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(r.port, Some(3));
    assert!(r.flags.contains(&"clock_ambiguous".to_string()), "{:?}", r.flags);
    let clear = at(&c, &rec(T0 + H + 30_000, Some(LAPTOP), "192.168.1.10"));
    assert!(clear.flags.is_empty(), "{:?}", clear.flags);
    let mut ahead = connected("h:3", T0 + H + 60_000, PHONE, ap(AP1));
    ahead.clock_ahead = true;
    store(&c, &history("b2", T0, T0 + 2 * H, vec![ahead]));
    let p = at(&c, &rec(T0 + H + 70_000, Some(PHONE), "192.168.1.11"));
    assert!(p.flags.contains(&"clock_ambiguous".to_string()));
}

fn alert(c: &Connection, key: &str) -> i64 {
    c.execute(
        "INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen, count, state)
         VALUES ('security', 'warning', 'category_blocked', ?1, 't', '{}', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z', 1, 'open')",
        [key],
    )
    .unwrap();
    c.last_insert_rowid()
}

/// An alert keeps the context of its first record, filled late from event-time evidence while
/// it may be, and keeps it once the history is purged.
#[test]
fn alert_context_is_enriched_late_and_survives_purge() {
    let c = db();
    let a = alert(&c, "k1");
    let r = rec(T0 + 3 * H, Some(LAPTOP), "192.168.1.10");
    capture_in(&c, a, &r, &ts(T0 + 3 * H)).unwrap();
    let first = load(&c, a).unwrap().unwrap();
    assert_eq!(first.location, Location::Unknown);
    assert_eq!(first.record, r.api_id());
    // Its first record's context stays: a later record doesn't replace it.
    capture_in(
        &c,
        a,
        &rec(T0 + 4 * H, Some(PHONE), "192.168.1.11"),
        &ts(T0 + 4 * H),
    )
    .unwrap();
    assert_eq!(load(&c, a).unwrap().unwrap().mac.as_deref(), Some(LAPTOP));

    // The history arrives late (the edge was away), covering the record's time.
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 5 * H,
            vec![connected("h:1", T0 + H, LAPTOP, port(SW1, 3))],
        ),
    );
    assert_eq!(enrich_in(&c, GEN, SITE, T0 + 5 * H).unwrap().ids().len(), 1);
    let filled = load(&c, a).unwrap().unwrap();
    assert_eq!((filled.location, filled.port), (Location::Observed, Some(3)));
    assert_eq!(filled.confidence, Confidence::Observed);

    // Past the bound, nothing changes any more.
    let b = alert(&c, "k2");
    capture_in(
        &c,
        b,
        &rec(T0 + 10 * H, Some(PHONE), "192.168.1.11"),
        &ts(T0 + 10 * H),
    )
    .unwrap();
    store(
        &c,
        &history(
            "b2",
            T0 + 5 * H,
            T0 + 20 * H,
            vec![connected("h:2", T0 + 9 * H, PHONE, ap(AP1))],
        ),
    );
    assert_eq!(
        enrich_in(&c, GEN, SITE, T0 + 10 * H + ENRICH_MS + 1)
            .unwrap()
            .ids()
            .len(),
        0
    );
    assert_eq!(load(&c, b).unwrap().unwrap().location, Location::Unknown);

    // History purged: the alerts keep what they saw.
    c.execute_batch("DELETE FROM unifi_topology; DELETE FROM unifi_topology_ips; DELETE FROM unifi_topology_spans; DELETE FROM unifi_assignments;")
        .unwrap();
    let kept = load(&c, a).unwrap().unwrap();
    assert_eq!(kept, filled);
}

/// A record without UniFi evidence gets no context: topology never names a
/// device for it, nor for a record the query log keeps without one.
#[test]
fn records_without_unifi_evidence_get_no_context() {
    let c = db();
    store(
        &c,
        &snapshot(
            "b1",
            T0 + H,
            vec![observed("s:1:l", T0 + H, LAPTOP, port(SW1, 3), &["192.168.1.10"])],
        ),
    );
    let a = alert(&c, "k1");
    let plain = Rec {
        edge: EDGE.into(),
        ts: ts(T0 + H + 1),
        client_ip: "192.168.1.10".into(),
        ..Default::default()
    };
    assert!(!Facts::of(&plain).recorded());
    capture_in(&c, a, &plain, &ts(T0 + H)).unwrap();
    assert!(load(&c, a).unwrap().is_none());
}

/// Each complete read's memberships are kept apart from the topology: a record gets what its
/// device was a member of at its own time, never a later read's, and a read that no longer lists
/// it leaves none. Port labels come from snapshots and name a history row's port too.
#[test]
fn memberships_and_port_labels_at_the_record_time() {
    use picket_api::unifi::{ClientInfo, DeviceInfo, Group, SiteInventory};
    let c = db();
    let inv = |groups: &[&str], tagged: bool, listed: bool| SiteInventory {
        id: SITE.into(),
        clients: listed
            .then(|| ClientInfo {
                mac: LAPTOP.into(),
                groups: groups.iter().map(|g| (*g).to_owned()).collect(),
                ..Default::default()
            })
            .into_iter()
            .collect(),
        devices: vec![DeviceInfo {
            mac: SW1.into(),
            icon: Some(if tagged { "a" } else { "b" }.repeat(64)),
            ..Default::default()
        }],
        tags: vec![Group {
            id: "t-infra".into(),
            name: "Infra".into(),
            members: if tagged { vec![SW1.into()] } else { vec![] },
        }],
        ..Default::default()
    };
    assert_eq!(
        store_membership(&c, GEN, &inv(&["g2", "g1"], true, true), "r1", T0 + H).unwrap(),
        2
    );
    assert_eq!(
        store_membership(&c, GEN, &inv(&["g1", "g2"], true, true), "r2", T0 + 2 * H).unwrap(),
        0,
        "unchanged"
    );
    assert_eq!(
        store_membership(&c, GEN, &inv(&["g1"], false, true), "r3", T0 + 5 * H).unwrap(),
        2
    );
    assert_eq!(
        store_membership(&c, GEN, &inv(&[], false, false), "r4", T0 + 8 * H).unwrap(),
        1,
        "no longer listed"
    );
    // Another generation's reads are another history.
    assert_eq!(
        store_membership(&c, "g2", &inv(&["g9"], false, true), "r5", T0 + 3 * H).unwrap(),
        2
    );

    store(
        &c,
        &snapshot(
            "b1",
            T0 + H,
            vec![
                observed(
                    "s:1:l",
                    T0 + H,
                    LAPTOP,
                    Uplink {
                        port_name: Some("Desk".into()),
                        ..port(SW1, 3)
                    },
                    &[],
                ),
                device(
                    "s:1:sw",
                    T0 + H,
                    SW1,
                    "Office switch",
                    Uplink {
                        port_name: Some("Uplink".into()),
                        ..port(GW, 1)
                    },
                ),
            ],
        ),
    );
    // A history move to another port the snapshot labelled for another device earlier.
    store(
        &c,
        &snapshot(
            "b2",
            T0 + H + 1,
            vec![observed(
                "s:2:p",
                T0 + H + 1,
                PHONE,
                Uplink {
                    port_name: Some("Lab".into()),
                    ..port(SW1, 7)
                },
                &[],
            )],
        ),
    );
    store(
        &c,
        &history(
            "b3",
            T0,
            T0 + 10 * H,
            vec![connected("h:1", T0 + 4 * H, LAPTOP, port(SW1, 7))],
        ),
    );

    let before = at(&c, &rec(T0 + 30 * 60_000, Some(LAPTOP), "192.168.1.10"));
    assert!(
        before.membership.is_empty() && before.membership_at.is_none(),
        "no read before it"
    );
    let r = at(&c, &rec(T0 + 3 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(r.membership, ["g1", "g2"]);
    assert_eq!(
        r.membership_at,
        Some(ts(T0 + H)),
        "the read where it last changed"
    );
    assert_eq!((r.port, r.port_name.as_deref()), (Some(3), Some("Desk")));
    assert_eq!(r.parents[0].port_name.as_deref(), Some("Desk"));
    assert_eq!(
        r.parents[1].port_name.as_deref(),
        Some("Uplink"),
        "the switch's own uplink port"
    );
    let moved = at(&c, &rec(T0 + 6 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!(moved.membership, ["g1"]);
    assert!(moved.icon.is_none(), "clients have no picture");
    let switch = |at_ms| rec(at_ms, Some(SW1), "192.168.1.2");
    assert_eq!(at(&c, &switch(T0 + 6 * H)).icon, Some("b".repeat(64)));
    assert_eq!(
        (moved.port, moved.port_name.as_deref()),
        (Some(7), Some("Lab")),
        "a history row takes the port's label"
    );
    let gone = at(&c, &rec(T0 + 9 * H, Some(LAPTOP), "192.168.1.10"));
    assert!(gone.membership.is_empty());
    assert_eq!(
        gone.membership_at, None,
        "the latest read didn't list it: no read time is claimed"
    );

    // Kept with an alert.
    let a = alert(&c, "k1");
    capture_in(
        &c,
        a,
        &rec(T0 + 3 * H, Some(LAPTOP), "192.168.1.10"),
        &ts(T0 + 3 * H),
    )
    .unwrap();
    let kept = load(&c, a).unwrap().unwrap();
    assert_eq!(kept.membership, ["g1", "g2"]);
    assert_eq!(kept.port_name.as_deref(), Some("Desk"));
    assert_eq!(kept.parents[1].port_name.as_deref(), Some("Uplink"));
    let a = alert(&c, "k2");
    capture_in(&c, a, &switch(T0 + 3 * H), &ts(T0 + 3 * H)).unwrap();
    assert_eq!(load(&c, a).unwrap().unwrap().icon, Some("a".repeat(64)));
}

#[test]
fn enrichment_rotates_past_unresolved_alerts() {
    let c = db();
    for i in 0..ENRICH_BATCH {
        let id = alert(&c, &format!("other-{i}"));
        capture_in(&c, id, &rec(T0 + H, Some(PHONE), "192.0.2.1"), &ts(T0 + H)).unwrap();
    }
    let id = alert(&c, "late");
    capture_in(
        &c,
        id,
        &rec(T0 + 2 * H, Some(LAPTOP), "192.0.2.2"),
        &ts(T0 + 2 * H),
    )
    .unwrap();
    store(
        &c,
        &history(
            "batch",
            T0,
            T0 + 3 * H,
            vec![connected("h:1", T0 + H, LAPTOP, port(SW1, 3))],
        ),
    );
    assert_eq!(enrich_in(&c, GEN, SITE, T0 + 3 * H).unwrap().ids().len(), 0);
    assert_eq!(enrich_in(&c, GEN, SITE, T0 + 3 * H).unwrap().ids().len(), 1);
    assert_eq!(load(&c, id).unwrap().unwrap().port, Some(3));
}

#[test]
fn late_address_reuse_invalidates_an_inference_and_empty_snapshots_clear_ips() {
    let c = db();
    let ip = "192.0.2.10";
    let r = rec(T0 + H, None, ip);
    store(
        &c,
        &snapshot("s1", T0, vec![observed("s:1", T0, LAPTOP, port(SW1, 3), &[ip])]),
    );
    let id = alert(&c, "late");
    capture_in(&c, id, &r, &ts(T0 + H)).unwrap();
    assert_eq!(load(&c, id).unwrap().unwrap().identity, Identity::Inferred);
    store(
        &c,
        &snapshot(
            "s2",
            T0 + 1000,
            vec![observed("s:2", T0 + 1000, PHONE, port(SW1, 4), &[ip])],
        ),
    );
    enrich_in(&c, GEN, SITE, T0 + 2 * H).unwrap();
    let ctx = load(&c, id).unwrap().unwrap();
    assert!(ctx.mac.is_none() && ctx.flags.iter().any(|f| f == "address_reused"));
    store(
        &c,
        &snapshot(
            "s3",
            T0 + 2 * H,
            vec![observed("s:3", T0 + 2 * H, PHONE, port(SW1, 4), &[])],
        ),
    );
    assert_eq!(at(&c, &rec(T0 + 3 * H, None, ip)).mac.as_deref(), Some(LAPTOP));
}

/// A move read from the history says nothing about addresses: the snapshot after it that shows the
/// device without its address still clears it.
#[test]
fn a_snapshot_after_a_history_move_clears_an_address() {
    let c = db();
    let ip = "192.0.2.10";
    store(
        &c,
        &snapshot("s1", T0, vec![observed("s:1", T0, LAPTOP, port(SW1, 3), &[ip])]),
    );
    store(
        &c,
        &history(
            "h1",
            T0,
            T0 + H,
            vec![connected("h:1", T0 + H, LAPTOP, port(SW1, 4))],
        ),
    );
    assert_eq!(at(&c, &rec(T0 + H + 1000, None, ip)).mac.as_deref(), Some(LAPTOP));
    let s = store(
        &c,
        &snapshot(
            "s2",
            T0 + 2 * H,
            vec![observed("s:2", T0 + 2 * H, LAPTOP, port(SW1, 4), &[])],
        ),
    );
    assert_eq!(s.stored, 1);
    assert_eq!(at(&c, &rec(T0 + 3 * H, None, ip)).mac, None);
}

/// A record that names no network was inferred to a device on one; a late snapshot showing
/// another device with its address on another network still makes the inference ambiguous.
#[test]
fn a_recheck_of_an_inference_uses_the_records_own_network() {
    let c = db();
    let ip = "192.0.2.10";
    let n1 = "bbbbbbbbbbbbbbbbbbbbbbbb";
    let n2 = "cccccccccccccccccccccccc";
    let on = |mut e: TopologyEvent, n: &str| {
        e.network = Some(n.into());
        e
    };
    store(
        &c,
        &snapshot(
            "s1",
            T0,
            vec![on(observed("s:1", T0, LAPTOP, port(SW1, 3), &[ip]), n1)],
        ),
    );
    let mut r = rec(T0 + H, None, ip);
    r.network = None;
    let id = alert(&c, "late");
    capture_in(&c, id, &r, &ts(T0 + H)).unwrap();
    let first = load(&c, id).unwrap().unwrap();
    assert_eq!(
        (first.mac.as_deref(), first.identity, first.network.as_deref()),
        (Some(LAPTOP), Identity::Inferred, Some(n1)),
        "the network shown is the located row's"
    );
    store(
        &c,
        &snapshot(
            "s2",
            T0 + 1000,
            vec![on(observed("s:2", T0 + 1000, PHONE, port(SW1, 4), &[ip]), n2)],
        ),
    );
    enrich_in(&c, GEN, SITE, T0 + 2 * H).unwrap();
    let ctx = load(&c, id).unwrap().unwrap();
    assert!(
        ctx.mac.is_none() && ctx.flags.iter().any(|f| f == "address_reused"),
        "{ctx:?}"
    );
}

/// A topology row id is never reused: addresses retention has yet to remove with a deleted
/// row never join a new one.
#[test]
fn a_new_topology_row_never_takes_a_deleted_rows_addresses() {
    let c = db();
    let ip = "192.0.2.10";
    store(
        &c,
        &snapshot("s1", T0, vec![observed("s:1", T0, LAPTOP, port(SW1, 3), &[ip])]),
    );
    let old: i64 = c
        .query_row("SELECT max(id) FROM unifi_topology", [], |r| r.get(0))
        .unwrap();
    // Retention removed the row; its addresses go in a later step.
    c.execute("DELETE FROM unifi_topology WHERE id = ?1", [old])
        .unwrap();
    store(
        &c,
        &snapshot(
            "s2",
            T0 + H,
            vec![observed("s:2", T0 + H, PHONE, port(SW1, 4), &[])],
        ),
    );
    let joined: i64 = c
        .query_row(
            "SELECT count(*) FROM unifi_topology_ips i JOIN unifi_topology t ON t.id = i.topology_id",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(joined, 0);
    assert!(at(&c, &rec(T0 + 2 * H, None, ip)).mac.is_none());
}

#[test]
fn a_truncated_candidate_lookup_cannot_establish_unique_identity() {
    let c = db();
    let ip = "192.0.2.10";
    let events = (0..=MAX_CANDIDATES)
        .map(|i| {
            let mac = format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256);
            let mut e = observed(&format!("s:{i}"), T0, &mac, port(SW1, 1), &[ip]);
            if i != 0 {
                e.network = Some("n2".into());
            }
            e
        })
        .collect();
    store(&c, &snapshot("s1", T0, events));
    let ctx = at(&c, &rec(T0 + H, None, ip));
    assert!(ctx.mac.is_none() && ctx.flags.iter().any(|f| f == "address_reused"));
}

/// A snapshot the edge couldn't diff (after a restart) lists every MAC its read showed: one core
/// still holds connected that the read left out departed then, so neither the address it held
/// nor the port it shared names it afterwards. A MAC the history moved within the controller's
/// lag before the read stays where the history put it; a resent batch stores nothing more.
#[test]
fn a_restart_snapshot_marks_unlisted_macs_departed() {
    let c = db();
    let ip = "192.168.1.50";
    store(
        &c,
        &snapshot(
            "b1",
            T0 + H,
            vec![
                observed("s:1:l", T0 + H, LAPTOP, port(SW1, 3), &[ip]),
                observed("s:1:g", T0 + H, GUEST1, port(SW1, 3), &["192.168.1.51"]),
                observed("s:1:p", T0 + H, PHONE, ap(AP1), &["192.168.1.52"]),
            ],
        ),
    );
    let read = T0 + 10 * H;
    // Plugged in just before the read, which doesn't show it yet.
    store(
        &c,
        &history(
            "b2",
            T0 + H,
            read,
            vec![connected("p:1", read - PORT_LAG_MS / 2, HOST, port(SW1, 4))],
        ),
    );
    let restart = Topology {
        snapshot_macs: Some(vec![GUEST1.into(), PHONE.into()]),
        ..snapshot(
            "b3",
            read,
            vec![
                observed("s:3:g", read, GUEST1, port(SW1, 3), &["192.168.1.51"]),
                observed("s:3:p", read, PHONE, ap(AP1), &["192.168.1.52"]),
            ],
        )
    };
    let ack = store(&c, &restart);
    assert_eq!((ack.stored, ack.duplicates), (1, 2), "only the laptop left");
    assert_eq!(store(&c, &restart).stored, 0, "a resent batch adds nothing");

    let before = at(&c, &rec(T0 + 5 * H, None, ip));
    assert_eq!(
        before.mac.as_deref(),
        Some(LAPTOP),
        "its history before the read stays"
    );
    let after = at(&c, &rec(read + 1, None, ip));
    assert_eq!(after.mac, None, "the address names no one once it left");
    let laptop = at(&c, &rec(read + 1, Some(LAPTOP), ip));
    assert!(laptop.flags.contains(&"disconnected".to_string()));
    assert_eq!(laptop.location, Location::Stale);
    let guest = at(&c, &rec(read + 1, Some(GUEST1), "192.168.1.51"));
    assert!(guest.neighbours.is_empty(), "{:?}", guest.neighbours);
    let guest_before = at(&c, &rec(T0 + 5 * H, Some(GUEST1), "192.168.1.51"));
    assert_eq!(guest_before.neighbours.len(), 1);
    let host = at(&c, &rec(read + 1, Some(HOST), "192.168.1.53"));
    assert_eq!(
        (host.port, host.flags.contains(&"disconnected".to_string())),
        (Some(4), false)
    );
    assert_eq!(
        at(&c, &rec(read + 1, Some(PHONE), "192.168.1.52"))
            .ap_mac
            .as_deref(),
        Some(AP1)
    );

    // The controller still omits the recently moved device on the next full read.
    let later = read + H;
    let followup = Topology {
        snapshot_macs: restart.snapshot_macs.clone(),
        ..snapshot("b4", later, vec![])
    };
    assert_eq!(store(&c, &followup).stored, 1);
    let host = at(&c, &rec(later + 1, Some(HOST), "192.168.1.53"));
    assert!(host.flags.iter().any(|f| f == "disconnected"));

    // Only with a snapshot, and only MACs.
    let mut bad = restart.clone();
    bad.snapshot_read = None;
    bad.snapshot_ms = None;
    assert!(bad.check().is_err());
    let mut bad = restart;
    bad.snapshot_macs = Some(vec!["AA:00:00:00:00:01".into()]);
    assert!(bad.check().is_err());
}

/// A renamed device that stays where it is takes its new name from the read that shows it.
#[test]
fn a_rename_in_place_is_kept() {
    let c = db();
    let named = |key: &str, at: i64, name: &str| TopologyEvent {
        name: Some(name.into()),
        ..observed(key, at, LAPTOP, port(SW1, 3), &["192.168.1.10"])
    };
    store(&c, &snapshot("b1", T0, vec![named("s:1", T0, "old")]));
    store(
        &c,
        &snapshot("b2", T0 + 2 * H, vec![named("s:2", T0 + 2 * H, "new")]),
    );
    let name = |t: i64| at(&c, &rec(t, Some(LAPTOP), "192.168.1.10")).name;
    assert_eq!(name(T0 + H).as_deref(), Some("old"));
    assert_eq!(name(T0 + 3 * H).as_deref(), Some("new"));
}

/// A device that left keeps its last place, without whoever took the port after it.
#[test]
fn a_departed_device_has_no_neighbours() {
    let c = db();
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 4 * H,
            vec![
                connected("h:1", T0, LAPTOP, port(SW1, 3)),
                left("h:2", T0 + H, LAPTOP, TopologySource::History),
                connected("h:3", T0 + 2 * H, PHONE, port(SW1, 3)),
            ],
        ),
    );
    let ctx = at(&c, &rec(T0 + 3 * H, Some(LAPTOP), "192.168.1.10"));
    assert_eq!((ctx.port, ctx.location), (Some(3), Location::Stale));
    assert!(ctx.neighbours.is_empty(), "{:?}", ctx.neighbours);
}

/// Records can reach an alert out of order: it keeps the earliest one's context.
#[test]
fn an_earlier_record_replaces_the_kept_context() {
    let c = db();
    store(
        &c,
        &history(
            "b1",
            T0,
            T0 + 4 * H,
            vec![
                connected("h:1", T0, LAPTOP, port(SW1, 3)),
                connected("h:2", T0, GUEST1, port(SW1, 3)),
                connected("h:3", T0 + 2 * H, LAPTOP, port(SW1, 8)),
                connected("h:4", T0 + 2 * H, GUEST2, port(SW1, 8)),
            ],
        ),
    );
    let a = alert(&c, "k1");
    let kept = |hours: i64| {
        let r = rec(T0 + hours * H, Some(LAPTOP), "192.168.1.10");
        capture_in(&c, a, &r, &ts(T0 + 4 * H)).unwrap();
        let ctx = load(&c, a).unwrap().unwrap();
        (
            ctx.port,
            ctx.neighbours.iter().map(|n| n.mac.clone()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(kept(3), (Some(8), vec![GUEST2.to_owned()]));
    assert_eq!(kept(1), (Some(3), vec![GUEST1.to_owned()]));
    assert_eq!(kept(3), (Some(3), vec![GUEST1.to_owned()]), "a later one doesn't");
}

/// Late history that still doesn't cover the record moves the alert to the later place it shows.
#[test]
fn enrichment_takes_a_more_recent_stale_place() {
    let c = db();
    store(
        &c,
        &history("b1", T0, T0 + 1, vec![connected("h:1", T0, LAPTOP, port(SW1, 3))]),
    );
    let a = alert(&c, "k1");
    let r = rec(T0 + 3 * H, Some(LAPTOP), "192.168.1.10");
    capture_in(&c, a, &r, &ts(T0 + 3 * H)).unwrap();
    let place = || {
        let ctx = load(&c, a).unwrap().unwrap();
        (ctx.location, ctx.port)
    };
    assert_eq!(place(), (Location::Stale, Some(3)));
    store(
        &c,
        &history(
            "b2",
            T0 + H,
            T0 + 2 * H,
            vec![connected("h:2", T0 + H, LAPTOP, port(SW1, 7))],
        ),
    );
    assert_eq!(enrich_in(&c, GEN, SITE, T0 + 3 * H).unwrap().ids().len(), 1);
    assert_eq!(place(), (Location::Stale, Some(7)));
}

#[test]
fn device_display_name_prefers_topology_then_site_snapshot() {
    let c = db();
    // 1. Topology event with a client name wins at query time.
    let mut named_ev = connected("h:named", T0, LAPTOP, port(SW1, 3));
    named_ev.name = Some("Alice Laptop".into());
    store(&c, &history("b1", T0, T0 + 2 * H, vec![named_ev]));
    let r_laptop = rec(T0 + H, Some(LAPTOP), "192.168.1.10");
    assert_eq!(
        super::device_display_name(&c, &r_laptop).unwrap().as_deref(),
        Some("Alice Laptop")
    );

    // 2. When topology has no name for a client, falls back to indexed `unifi_membership`
    // populated by `store_membership` (preferring name over hostname, and supporting devices too).
    let site: picket_api::unifi::SiteInventory = serde_json::from_value(serde_json::json!({
        "id": SITE,
        "name": "default",
        "desc": "Home",
        "networks": [],
        "clients": [
            {"mac": PHONE, "hostname": "bob-phone", "active": true},
            {"mac": HOST, "name": "Living Room TV", "hostname": "tv-host", "active": true}
        ],
        "devices": [
            {"mac": SW1, "name": "Office Switch", "type": "usw", "connected": true}
        ],
        "groups": [],
        "tags": []
    }))
    .unwrap();
    store_membership(&c, GEN, &site, "r1", T0).unwrap();
    assert_eq!(
        super::device_display_name(&c, &rec(T0 + H, Some(PHONE), "192.168.1.11"))
            .unwrap()
            .as_deref(),
        Some("bob-phone")
    );
    assert_eq!(
        super::device_display_name(&c, &rec(T0 + H, Some(HOST), "192.168.1.12"))
            .unwrap()
            .as_deref(),
        Some("Living Room TV")
    );
    assert_eq!(
        super::device_display_name(&c, &rec(T0 + H, Some(SW1), "192.168.1.2"))
            .unwrap()
            .as_deref(),
        Some("Office Switch")
    );
    // 3. Unknown device returns None so callers fall back to raw device/MAC.
    assert_eq!(
        super::device_display_name(&c, &rec(T0 + H, Some(GUEST1), "192.168.1.99")).unwrap(),
        None
    );
}

#[test]
fn vpn_query_with_network_excludes_snapshot_without_network() {
    let c = db();
    let mut no_net = observed("s:1", T0, LAPTOP, port(SW1, 3), &["192.0.2.50"]);
    no_net.network = None;
    store(&c, &snapshot("s1", T0, vec![no_net]));

    let mut vpn_rec = rec(T0 + H, None, "192.0.2.50");
    vpn_rec.network = Some("vpn".into());
    let ctx = context_at(&c, &Facts::of(&vpn_rec), &ts(T0 + H)).unwrap();
    assert_eq!(ctx.identity, Identity::Unknown);
    assert_eq!(ctx.mac, None);

    // Without a network on the record, the network-less snapshot can still match.
    let mut plain_rec = rec(T0 + H, None, "192.0.2.50");
    plain_rec.network = None;
    let ctx = context_at(&c, &Facts::of(&plain_rec), &ts(T0 + H)).unwrap();
    assert_eq!(ctx.identity, Identity::Inferred);
    assert_eq!(ctx.mac.as_deref(), Some(LAPTOP));
}

#[test]
fn wifi_roam_uses_last_connected_snapshot_name() {
    let c = db();
    let mut snap = observed("s:1", T0, PHONE, ap(AP1), &["192.0.2.11"]);
    snap.name = Some("Phone Alpha".into());
    store(&c, &snapshot("s1", T0, vec![snap]));
    let mut roam = connected("h:roam", T0 + 10_000, PHONE, ap(AP2));
    roam.name = None;
    store(&c, &history("h1", T0, T0 + 60_000, vec![roam]));

    let ctx = context_at(
        &c,
        &Facts::of(&rec(T0 + 20_000, Some(PHONE), "192.0.2.11")),
        &ts(T0 + 20_000),
    )
    .unwrap();
    assert_eq!(ctx.ap_mac.as_deref(), Some(AP2));
    assert_eq!(ctx.name.as_deref(), Some("Phone Alpha"));

    // A newer connected snapshot that intentionally cleared the name does not resurrect the old one.
    let mut cleared = observed("s:2", T0 + 30_000, PHONE, ap(AP2), &["192.0.2.11"]);
    cleared.name = None;
    store(&c, &snapshot("s2", T0 + 30_000, vec![cleared]));
    let ctx = context_at(
        &c,
        &Facts::of(&rec(T0 + 35_000, Some(PHONE), "192.0.2.11")),
        &ts(T0 + 35_000),
    )
    .unwrap();
    assert_eq!(ctx.name, None);
}

#[test]
fn mac_for_addr_excludes_device_that_moved_to_another_network() {
    let c = db();
    let mut snap = observed("s:1", T0, PHONE, ap(AP1), &["192.0.2.25"]);
    snap.network = Some("lan".into());
    store(&c, &snapshot("s1", T0, vec![snap]));

    let mut moved = connected("h:move", T0 + 10_000, PHONE, ap(AP2));
    moved.network = Some("guest".into());
    store(&c, &history("h1", T0, T0 + 60_000, vec![moved]));

    // Query on `lan` without MAC must not match PHONE now on `guest`.
    let mut on_lan = rec(T0 + 20_000, None, "192.0.2.25");
    on_lan.network = Some("lan".into());
    let ctx = context_at(&c, &Facts::of(&on_lan), &ts(T0 + 20_000)).unwrap();
    assert_eq!(ctx.mac, None);

    // Query without a network must also not match PHONE after it left the snapshot's network.
    let mut no_net = rec(T0 + 20_000, None, "192.0.2.25");
    no_net.network = None;
    let ctx = context_at(&c, &Facts::of(&no_net), &ts(T0 + 20_000)).unwrap();
    assert_eq!(ctx.mac, None);
}

#[test]
fn removed_port_label_is_stored_and_not_recovered_from_obsolete_snapshot() {
    let c = db();
    let mut labelled = observed("s:1", T0, LAPTOP, port(SW1, 3), &["192.0.2.10"]);
    labelled.uplink.port_name = Some("Desk 3".into());
    store(&c, &snapshot("s1", T0, vec![labelled]));

    let mut removed = observed("s:2", T0 + 10_000, LAPTOP, port(SW1, 3), &["192.0.2.10"]);
    removed.uplink.port_name = None;
    let ack = store_batch(&c, &snapshot("s2", T0 + 10_000, vec![removed]), T0 + 10_000).unwrap();
    assert_eq!(
        ack.duplicates, 0,
        "clearing a port label must not be treated as unchanged"
    );

    // Snapshot itself shows no label.
    let ctx = context_at(
        &c,
        &Facts::of(&rec(T0 + 15_000, Some(LAPTOP), "192.0.2.10")),
        &ts(T0 + 15_000),
    )
    .unwrap();
    assert_eq!(ctx.port_name, None);

    // Later history row on the same port must not recover the obsolete "Desk 3" label.
    store(
        &c,
        &history(
            "h1",
            T0 + 10_000,
            T0 + 30_000,
            vec![connected("h:1", T0 + 20_000, GUEST1, port(SW1, 3))],
        ),
    );
    let ctx = context_at(
        &c,
        &Facts::of(&rec(T0 + 25_000, Some(GUEST1), "192.0.2.15")),
        &ts(T0 + 25_000),
    )
    .unwrap();
    assert_eq!(ctx.port, Some(3));
    assert_eq!(ctx.port_name, None);
}

#[test]
fn capture_in_orders_sub_millisecond_queries_correctly() {
    let c = db();
    store(
        &c,
        &snapshot(
            "s1",
            T0,
            vec![
                observed("s:1", T0, LAPTOP, port(SW1, 3), &["192.0.2.10"]),
                observed("s:2", T0, PHONE, port(SW1, 8), &["192.0.2.11"]),
            ],
        ),
    );
    let a = alert(&c, "subms");
    let mut later = rec(T0 + H, Some(PHONE), "192.0.2.11");
    later.seq = 2;
    later.ts = format!("{}.000900Z", &ts(T0 + H)[..19]);
    let mut earlier = rec(T0 + H, Some(LAPTOP), "192.0.2.10");
    earlier.seq = 1;
    earlier.ts = format!("{}.000100Z", &ts(T0 + H)[..19]);

    capture_in(&c, a, &later, &ts(T0 + H)).unwrap();
    assert_eq!(load(&c, a).unwrap().unwrap().mac.as_deref(), Some(PHONE));

    // Earlier query in the exact same millisecond replaces the later one.
    capture_in(&c, a, &earlier, &ts(T0 + H)).unwrap();
    let kept = load(&c, a).unwrap().unwrap();
    assert_eq!(kept.mac.as_deref(), Some(LAPTOP));
    assert_eq!(kept.at, earlier.ts);

    // Re-capturing the later query does not overwrite the earlier one.
    capture_in(&c, a, &later, &ts(T0 + H)).unwrap();
    assert_eq!(load(&c, a).unwrap().unwrap().mac.as_deref(), Some(LAPTOP));
}

#[test]
fn late_disconnection_clears_stale_port_neighbours_during_enrichment() {
    let c = db();
    store(
        &c,
        &snapshot(
            "s1",
            T0,
            vec![
                observed("s:1", T0, LAPTOP, port(SW1, 3), &["192.0.2.10"]),
                observed("s:2", T0, GUEST1, port(SW1, 3), &["192.0.2.15"]),
            ],
        ),
    );
    let a = alert(&c, "disc-nb");
    // Uncovered time -> Stale location, so enrich_until_ms stays active.
    capture_in(&c, a, &rec(T0 + H, Some(LAPTOP), "192.0.2.10"), &ts(T0 + H)).unwrap();
    let before = load(&c, a).unwrap().unwrap();
    assert_eq!(before.location, Location::Stale);
    assert_eq!(before.neighbours.len(), 1);
    assert!(!before.flags.iter().any(|f| f == "disconnected"));

    // Late disconnection arrives before the query time (still without covering the query).
    let disc = TopologyEvent {
        key: "h:disc".into(),
        at_ms: T0 + 10_000,
        mac: LAPTOP.into(),
        kind: TopologyKind::Disconnected,
        source: TopologySource::History,
        ..Default::default()
    };
    store(&c, &history("h1", T0, T0 + 20_000, vec![disc]));

    let touched = enrich_in(&c, GEN, SITE, T0 + 2 * H).unwrap();
    assert!(touched.ids().contains(&a));
    let after = load(&c, a).unwrap().unwrap();
    assert!(after.flags.iter().any(|f| f == "disconnected"));
    assert!(after.neighbours.is_empty(), "stale neighbours must be cleared");
}

#[test]
fn late_membership_updates_stale_groups_on_alert_without_location_change() {
    let c = db();
    store(
        &c,
        &snapshot(
            "s1",
            T0,
            vec![observed("s:1", T0, LAPTOP, port(SW1, 3), &["192.0.2.10"])],
        ),
    );
    let site_with = |groups: &[&str], listed: bool| -> picket_api::unifi::SiteInventory {
        let clients = if listed {
            serde_json::json!([{"mac": LAPTOP, "name": "Laptop", "groups": groups, "active": true}])
        } else {
            serde_json::json!([])
        };
        serde_json::from_value(serde_json::json!({
            "id": SITE, "name": "default", "desc": "Home",
            "networks": [], "clients": clients, "devices": [], "groups": [], "tags": []
        }))
        .unwrap()
    };
    store_membership(&c, GEN, &site_with(&["g-old"], true), "r1", T0).unwrap();

    let a = alert(&c, "late-mem");
    capture_in(&c, a, &rec(T0 + H, Some(LAPTOP), "192.0.2.10"), &ts(T0 + H)).unwrap();
    assert_eq!(load(&c, a).unwrap().unwrap().membership, vec!["g-old"]);

    // Newer membership at or before query time changes groups while location stays unchanged.
    store_membership(&c, GEN, &site_with(&["g-new"], true), "r2", T0 + 10_000).unwrap();
    let touched = enrich_in(&c, GEN, SITE, T0 + 2 * H).unwrap();
    assert!(touched.ids().contains(&a));
    assert_eq!(load(&c, a).unwrap().unwrap().membership, vec!["g-new"]);

    // Unlisting the device clears membership as well.
    store_membership(&c, GEN, &site_with(&[], false), "r3", T0 + 20_000).unwrap();
    let touched = enrich_in(&c, GEN, SITE, T0 + 2 * H).unwrap();
    assert!(touched.ids().contains(&a));
    let after = load(&c, a).unwrap().unwrap();
    assert!(after.membership.is_empty());
    assert!(after.membership_at.is_none());
}
