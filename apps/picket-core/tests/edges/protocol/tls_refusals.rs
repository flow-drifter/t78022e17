//! `tls_version_refused` reports (core.md §9): one alert per device, titles, grouping, unlogged
//! counts, deleted edges, and hourly refusals that never crowd out other events.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn tls_version_refusals_raise_one_alert_per_device_and_resolve_after_a_quiet_day() {
    // api.md §5 `tls_version_refused` → core.md §9-style `edge_tls_version_refused`.
    use picket_core::alerts::{AlertState, AlertType, Severity};
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let ev = |seq: u64, device: Value, client: &str, listener: &str, transport: &str, refused: u64| {
        json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "kind": "tls_version_refused",
               "listener": listener, "transport": transport, "source_addr": client, "device": device,
               "sni": "dns.home.arpa", "offered": "tls12", "refused": refused})
    };
    let batch = [
        ev(1, json!("old-printer"), "192.168.1.50", "lan-dot", "dot", 1),
        // The same device from another address and listener: the same alert, its latest details.
        ev(2, json!("old-printer"), "192.168.1.51", "lan-doh", "doh", 3),
        // A device with no name and no MAC: keyed on its address.
        ev(3, Value::Null, "::ffff:192.168.1.60", "lan-dot", "dot", 1),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let key = format!("edge_tls_version_refused:{}:old-printer", a.id);
    let alert = c.state.alerts.get_by_key(&key).await.unwrap().expect("raised");
    assert_eq!(
        (alert.alert_type, alert.severity, alert.state),
        (AlertType::Operational, Severity::Warning, AlertState::Open)
    );
    assert_eq!(alert.count, 4, "the handshakes the records stand for");
    assert_eq!(alert.edge.as_deref(), Some(a.id.as_str()));
    assert_eq!(
        alert.details,
        json!({"edge": a.id, "device": "old-printer", "mac": null, "source_addr": "192.168.1.51", "listener": "lan-doh",
               "transport": "doh", "sni": "dns.home.arpa", "offered": "tls12"})
    );
    assert!(
        alert.title.contains("old-printer offers no TLS 1.3"),
        "{}",
        alert.title
    );
    let by_addr = format!("edge_tls_version_refused:{}:192.168.1.60", a.id);
    let other = c
        .state
        .alerts
        .get_by_key(&by_addr)
        .await
        .unwrap()
        .expect("raised");
    assert_eq!(other.details["device"], Value::Null);
    assert_eq!(other.count, 1);
    // Each record is on the edge's page; a resent one changes nothing.
    assert_eq!(a.post_logs(&batch[..1]).await.status(), 200);
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'tls_version_refused'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(3));
    assert_eq!(c.state.alerts.get_by_key(&key).await.unwrap().unwrap().count, 4);
    // A day without a new refusal resolves it; the other alert, refused just now, stays open.
    let k = key.clone();
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_hours(25));
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    assert!(!alert_open(&c, &key).await);
    assert!(alert_open(&c, &by_addr).await);
    // The device trying again reopens it.
    let again = ev(4, json!("old-printer"), "192.168.1.51", "lan-dot", "dot", 2);
    assert_eq!(a.post_logs(&[again]).await.status(), 200);
    let reopened = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!((reopened.state, reopened.count), (AlertState::Open, 6));
}

/// A `tls_version_refused` event record.
fn tls_refused(seq: u64, fields: Value) -> Value {
    let mut e = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": seq, "kind": "tls_version_refused",
                       "listener": "lan-dot", "transport": "dot", "source_addr": "192.168.1.50", "device": null,
                       "sni": "dns.home.arpa", "offered": "tls12", "refused": 1});
    e.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    e
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_refusal_title_claims_only_what_the_client_lacked() {
    // Review of edge wire pass 2: a hello without signature algorithms is refused before rustls
    // looks at its versions (it may offer TLS 1.3 with only a PSK), so its title claims no
    // version, and a reason core doesn't know, or none, claims nothing (decision record 0090).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let cases = [
        (
            "192.168.1.51",
            json!("tls11_or_older"),
            "192.168.1.51 offers no TLS 1.3, so listener lan-dot refuses it",
        ),
        (
            "192.168.1.52",
            json!("no_tls13"),
            "192.168.1.52 offers no TLS 1.3, so listener lan-dot refuses it",
        ),
        (
            "192.168.1.53",
            json!("no_signature_algorithms"),
            "192.168.1.53 sends no TLS signature algorithms, so listener lan-dot refuses its handshake",
        ),
        (
            "192.168.1.54",
            json!("a_later_reason"),
            "listener lan-dot refuses the TLS handshake of 192.168.1.54",
        ),
        (
            "192.168.1.55",
            Value::Null,
            "listener lan-dot refuses the TLS handshake of 192.168.1.55",
        ),
    ];
    let batch: Vec<Value> = (1..)
        .zip(&cases)
        .map(|(seq, (client, offered, _))| {
            tls_refused(
                seq,
                json!({"source_addr": client, "offered": offered, "sni": null}),
            )
        })
        .collect();
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    for (client, offered, title) in cases {
        let key = format!("edge_tls_version_refused:{}:{client}", a.id);
        let alert = c
            .state
            .alerts
            .get_by_key(&key)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{key}"));
        assert_eq!(alert.title, format!("Edge edge-a: {title}"), "{offered}");
        assert_eq!(alert.details["offered"], offered);
        assert_eq!(alert.details["sni"], Value::Null);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_refusal_alerts_group_by_mac_then_name_and_keep_unicode_names() {
    // Review r10 U5: devices behind one client name are told apart by their MACs; T4: a name of
    // 128 characters (config's limit) in any script keeps its grouping.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let name = "子供のタブレット".repeat(6); // 48 characters, 144 bytes
    let batch = [
        tls_refused(
            1,
            json!({"device": "kids", "mac": "02:00:00:00:00:01", "source_addr": "192.168.1.51"}),
        ),
        tls_refused(
            2,
            json!({"device": "kids", "mac": "02:00:00:00:00:02", "source_addr": "192.168.1.52"}),
        ),
        tls_refused(3, json!({"device": name, "source_addr": "192.168.1.60"})),
        tls_refused(4, json!({"device": name, "source_addr": "fd00::60"})),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    for mac in ["02:00:00:00:00:01", "02:00:00:00:00:02"] {
        let key = format!("edge_tls_version_refused:{}:{mac}", a.id);
        let alert = c
            .state
            .alerts
            .get_by_key(&key)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{key}"));
        assert_eq!(
            (alert.details["mac"].as_str(), alert.details["device"].as_str()),
            (Some(mac), Some("kids"))
        );
        assert_eq!(alert.count, 1);
    }
    let key = format!("edge_tls_version_refused:{}:{name}", a.id);
    let alert = c
        .state
        .alerts
        .get_by_key(&key)
        .await
        .unwrap()
        .expect("keyed on the name");
    assert_eq!(alert.count, 2, "its IPv4 and IPv6 refusals are one device");
}

#[tokio::test(flavor = "multi_thread")]
async fn unlogged_tls_refusals_are_counted() {
    // Review r10 T3/U2: refusals the edge's full table couldn't attribute reach a core counter.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let batch = [
        tls_refused(1, json!({"unlogged": 5})),
        tls_refused(2, json!({"unlogged": 2, "source_addr": "192.168.1.9"})),
    ];
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let total: f64 = c
        .state
        .metrics
        .counters
        .totals()
        .into_iter()
        .filter(|((n, l), _)| n == "tls_refused_unlogged" && l.get("edge") == Some(&a.id))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(total, 7.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn unlogged_tls_refusals_from_a_clean_stop_are_counted_without_an_alert() {
    // Issue #130: on a clean stop the edge reports refusals no record carried (no pending pair
    // to attach them to) as a `tls_refusals_unlogged` event: counted, attributed to no device.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let ev = json!({"t": "event", "ts": ts(Timestamp::now()), "boot": "b1", "seq": 1,
                    "kind": "tls_refusals_unlogged", "unlogged": 4});
    assert_eq!(a.post_logs(&[ev]).await.status(), 200);
    let total: f64 = c
        .state
        .metrics
        .counters
        .totals()
        .into_iter()
        .filter(|((n, l), _)| n == "tls_refused_unlogged" && l.get("edge") == Some(&a.id))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(total, 4.0);
    let raised: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM alerts WHERE kind = 'edge_tls_version_refused' AND edge_id = ?1",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(raised, Some(0), "no device, no alert");
    let stored: Option<i64> = q1(
        &c,
        "SELECT count(*) FROM edge_events WHERE edge_id = ?1 AND kind = 'tls_refusals_unlogged'",
        vec![a.id.clone()],
    )
    .await;
    assert_eq!(stored, Some(1), "on the edge's page");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_edges_tls_refusal_alerts_resolve_and_keep_their_history() {
    // Issue #130: the 24 h quiet rule runs over configured edges, so a deleted edge's
    // `edge_tls_version_refused` alerts are resolved by the deleted-edge sweep instead, per
    // device, keeping their history and severity; a live edge's alert keeps the quiet rule.
    use picket_core::alerts::{AlertState, Severity};
    let c = common::start_core(plain()).await;
    let gone = FakeEdge::registered(&c, "gone").await;
    let kept = FakeEdge::registered(&c, "kept").await;
    let devices = [
        json!({"mac": "02:00:00:00:00:01", "source_addr": "192.168.1.51"}),
        json!({"device": "old-printer", "source_addr": "192.168.1.52"}),
    ];
    for (seq, d) in (1u64..).zip(&devices) {
        assert_eq!(gone.post_logs(&[tls_refused(seq, d.clone())]).await.status(), 200);
    }
    assert_eq!(
        kept.post_logs(&[tls_refused(1, devices[1].clone())])
            .await
            .status(),
        200
    );
    let gone_keys = [
        format!("edge_tls_version_refused:{}:02:00:00:00:00:01", gone.id),
        format!("edge_tls_version_refused:{}:old-printer", gone.id),
    ];
    let kept_key = format!("edge_tls_version_refused:{}:old-printer", kept.id);
    for key in gone_keys.iter().chain([&kept_key]) {
        assert!(alert_open(&c, key).await, "{key}");
    }
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(gone.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    for key in &gone_keys {
        let al = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
        assert_eq!(
            (al.state, al.severity),
            (AlertState::Resolved, Severity::Warning),
            "{key}"
        );
        assert_eq!(al.edge.as_deref(), Some(gone.id.as_str()), "{key}");
        let (_, history, _) = c.state.alerts.get(al.id).await.unwrap();
        let changes: Vec<&str> = history.iter().map(|h| h.change.as_str()).collect();
        assert_eq!(changes, ["raised", "resolved"], "{key}");
        assert_eq!(history[1].detail, Some(json!({"edge_deleted": true})), "{key}");
    }
    // The live edge's alert, refused just now, stays open until a quiet day has passed.
    assert!(alert_open(&c, &kept_key).await);
    let k = kept_key.clone();
    c.state
        .db
        .write(move |conn| {
            let old = ts(Timestamp::now() - jiff::SignedDuration::from_hours(25));
            conn.execute(
                "UPDATE alerts SET last_seen = ?2 WHERE dedupe_key = ?1",
                rusqlite::params![k, old],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    picket_core::edges::status::watch_once(&c.state).await.unwrap();
    let al = c.state.alerts.get_by_key(&kept_key).await.unwrap().unwrap();
    assert_eq!(al.state, AlertState::Resolved);
    let (_, history, _) = c.state.alerts.get(al.id).await.unwrap();
    assert_eq!(
        history.last().unwrap().detail,
        Some(json!({"by": "24 h without a refused handshake"}))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hourly_tls_refusals_never_crowd_other_events_off_the_edge_page() {
    // Review r10 U4: the edge page shows 72 h of events (core.md §9); refusal events, up to one
    // per listener and client an hour, take only a capped part of it.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_hours(10);
    let mut batch =
        vec![json!({"t": "event", "ts": ts(t0), "boot": "b1", "seq": 1, "kind": "panic", "task": "x"})];
    for i in 0..80u64 {
        let mut e = tls_refused(2 + i, json!({"source_addr": format!("192.168.1.{}", 10 + i)}));
        e["ts"] = json!(ts(t0 + jiff::SignedDuration::from_mins(i as i64)));
        batch.push(e);
    }
    assert_eq!(a.post_logs(&batch).await.status(), 200);
    let v = picket_core::edges::status::view(&c.state, &a.id).await.unwrap();
    assert!(
        v.events.iter().any(|e| e.kind == "panic"),
        "{:?}",
        v.events.iter().map(|e| &e.kind).collect::<Vec<_>>()
    );
    let refusals = v
        .events
        .iter()
        .filter(|e| e.kind == "tls_version_refused")
        .count();
    assert!(refusals > 0 && refusals <= 20, "{refusals}");
    assert!(v.events.windows(2).all(|w| w[0].at >= w[1].at), "newest first");
}

/// The alert names a device as UniFi does, by its MAC address or by the address it asked from, and as the edge does
/// where UniFi has no name. Its key and details stay as they were, so that an alert from before goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_refusal_has_unifis_name_of_the_device() {
    const MAC: &str = "02:00:00:00:00:01";
    const OTHER: &str = "02:00:00:00:00:02";
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let refused = |seq: u64, mac: &str| tls_refused(seq, json!({"device": mac, "mac": mac}));
    assert_eq!(
        a.post_logs(&[refused(1, MAC), refused(2, OTHER)]).await.status(),
        200
    );
    let get = async |mac: &str| {
        let key = format!("edge_tls_version_refused:{}:{mac}", a.id);
        c.state.alerts.get_by_key(&key).await.unwrap().unwrap()
    };
    let before = get(MAC).await;
    assert!(
        before.title.contains(&format!("{MAC} offers no TLS 1.3")),
        "{}",
        before.title
    );

    common::unifi::list_clients(&c, &[(&a, &[("printer", MAC)])]).await;
    assert_eq!(
        a.post_logs(&[refused(3, MAC), refused(4, OTHER)]).await.status(),
        200
    );
    let named = get(MAC).await;
    assert!(
        named.title.contains("name of printer offers no TLS 1.3"),
        "{}",
        named.title
    );
    assert_eq!((named.id, named.count), (before.id, 2));
    assert_eq!(named.details, before.details);
    let other = get(OTHER).await;
    assert!(
        other.title.contains(&format!("{OTHER} offers no TLS 1.3")),
        "{}",
        other.title
    );
}
