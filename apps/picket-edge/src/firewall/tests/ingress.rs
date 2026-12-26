//! Per-device entries go to the interface their source is verified on (#729): the kernel matches
//! each interface's entries only on traffic that interface receives, so the same source address
//! on another network never uses them. An address whose interface can't be told gets none.

use super::*;

use crate::dns::interfaces::Table;
use picket_api::helper::LocalDst;

const T: Duration = Duration::from_secs(5);
const A: Mac = [0x02, 0, 0, 0, 0, 0x0a];
const B: Mac = [0x02, 0, 0, 0, 0, 0x0b];
/// br0's and br10's interface indexes.
const BR0: u32 = 2;
const BR10: u32 = 3;

fn br(name: &str) -> Option<IfName> {
    IfName::new(name)
}

/// A client without its tasks protecting br0 (192.168.1.0/24) and br10 (192.168.10.0/24).
fn two_networks() -> (Arc<FwClient>, mpsc::Receiver<Op>, tempfile::TempDir) {
    networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.10.0/24", BR10)],
    )
}

/// A client without its tasks with br0 and br10 in `modes`, holding `nets`.
fn networks(
    modes: (&str, &str),
    nets: &[(&str, u32)],
) -> (Arc<FwClient>, mpsc::Receiver<Op>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
    let c = FwClient::new(
        FwTuning::default(),
        Neighbours::new(),
        Interfaces::new(),
        Conditions::new(logs.clone()),
        logs.clone(),
        Clock::fixed(true),
        AllowsStore::load(&d.path().join("allows.json"), logs),
    );
    c.set_needed(true);
    let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
        "unifi": {
            "networks": [
                {"network": "iot", "destination": modes.0},
                {"network": "lan", "destination": modes.1},
            ],
        },
        "firewall": {
            "ack_wait_ms": 3000,
        },
    }))
    .unwrap();
    let a = site();
    let held = a.held();
    let ing = crate::network_dns::ingress(&cfg, held.as_ref().map(|h| h.assignment.as_ref()), &links());
    c.view.store(Arc::new(View::with(&cfg, &ing)));
    c.interfaces.set(Table {
        names: [(BR0, Arc::from("br0")), (BR10, Arc::from("br10"))]
            .into_iter()
            .collect(),
        nets: nets.iter().map(|(n, i)| (n.parse().unwrap(), *i)).collect(),
        ..Table::default()
    });
    c.fast_up.store(true, Relaxed);
    let rx = c.fast_rx.lock().unwrap().take().unwrap();
    (c, rx, d)
}

fn strict() -> ProfileFirewall {
    ProfileFirewall {
        confirm_before_answer: true,
        ..ProfileFirewall::default()
    }
}

/// One answer for `dst` to `client` (the device `mac`, else its address), arrived on `hint`:
/// every op it sends is acked. Returns its outcome and the keys it sent.
async fn answer(
    c: &Arc<FwClient>,
    rx: &mut mpsc::Receiver<Op>,
    client: &str,
    mac: Option<Mac>,
    hint: Option<u32>,
    dst: &str,
) -> (FwOutcome, Vec<FwKey>) {
    answer_with(c, rx, client, mac, hint, dst, &OpResult::Ok).await
}

/// [`answer`], every op it sends completed with `res`.
async fn answer_with(
    c: &Arc<FwClient>,
    rx: &mut mpsc::Receiver<Op>,
    client: &str,
    mac: Option<Mac>,
    hint: Option<u32>,
    dst: &str,
    res: &OpResult,
) -> (FwOutcome, Vec<FwKey>) {
    let client: IpAddr = client.parse().unwrap();
    let dst: IpAddr = dst.parse().unwrap();
    let c2 = Arc::clone(c);
    let mut task = tokio::spawn(async move {
        let device = mac.map_or(DeviceKey::Addr(client), DeviceKey::Mac);
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: 300,
        }];
        c2.ensure(&FwRequest {
            client,
            ingress: hint,
            device: &device,
            profile: "p",
            firewall: &strict(),
            addrs: &addrs,
            ttl_cap: None,
        })
        .await
    });
    let mut sent = Vec::new();
    let out = loop {
        tokio::select! {
            r = &mut task => break r.unwrap(),
            Some(op) = rx.recv() => {
                sent.push(op.key);
                c.complete(op, res);
            }
        }
    };
    while let Ok(op) = rx.try_recv() {
        sent.push(op.key);
        c.complete(op, res);
    }
    (out, sent)
}

/// Completes every op queued now with `Ok`; returns them.
fn drain(c: &FwClient, rx: &mut mpsc::Receiver<Op>) -> Vec<(OpKind, FwKey)> {
    let mut ops = Vec::new();
    while let Ok(op) = rx.try_recv() {
        ops.push((op.kind, op.key));
        c.complete(op, &OpResult::Ok);
    }
    ops
}

/// Grants `mac`'s IP allow for `dst` on `ip`, acking what it sends.
async fn grant(
    c: &Arc<FwClient>,
    rx: &mut mpsc::Receiver<Op>,
    mac: Mac,
    ip: IpAddr,
    dst: IpAddr,
) -> Result<Vec<FwKey>, String> {
    let c2 = Arc::clone(c);
    let device = crate::neighbours::format_mac(&mac);
    let mut task = tokio::spawn(async move { c2.grant_allow(&device, &[ip], dst, 600).await });
    loop {
        tokio::select! {
            r = &mut task => break r.unwrap(),
            Some(op) = rx.recv() => c.complete(op, &OpResult::Ok),
        }
    }
}

fn key(src: &str, dst: &str, ingress: &str) -> FwKey {
    FwKey {
        set: SetId::P4,
        src: Some(src.parse().unwrap()),
        dst: dst.parse().unwrap(),
        ingress: br(ingress),
    }
}

#[tokio::test]
async fn each_device_gets_entries_on_the_interface_it_is_verified_on() {
    let (c, mut rx, _d) = two_networks();
    c.neighbours.replace_on(&[
        ("192.168.1.10".parse().unwrap(), A, BR0),
        ("192.168.10.10".parse().unwrap(), B, BR10),
    ]);
    // By the device's MAC on its link, by the query's interface, by the subnet holding it.
    for (client, mac, hint, on) in [
        ("192.168.1.10", Some(A), None, "br0"),
        ("192.168.10.10", Some(B), Some(BR10), "br10"),
        ("192.168.10.20", None, None, "br10"),
        ("10.9.9.9", None, Some(BR0), "br0"),
    ] {
        let (o, sent) = answer(&c, &mut rx, client, mac, hint, "8.8.8.8").await;
        assert_eq!(o.refusal, None, "{client}");
        assert_eq!(sent, vec![key(client, "8.8.8.8", on)], "{client}");
        // What the helper is asked for names the interface.
        assert_eq!(sent[0].entry(300).ingress, br(on));
    }
    // The helper is never asked for an entry without its interface, nor for a global one with.
    let g = FwKey {
        set: SetId::G4,
        src: None,
        dst: "8.8.8.8".parse().unwrap(),
        ingress: None,
    };
    assert_eq!(g.entry(1).ingress, None);
}

#[tokio::test]
async fn an_address_whose_interface_cant_be_told_gets_no_entry() {
    let (c, mut rx, _d) = two_networks();
    c.neighbours
        .replace_on(&[("192.168.1.10".parse().unwrap(), A, BR0)]);
    for (what, client, mac, hint) in [
        // Beyond another hop, by a transport that doesn't say where it arrived.
        ("unknown", "10.9.9.9", None, None),
        // Its MAC holds it on br0, but the query came in on br10.
        ("another link", "192.168.1.10", Some(A), Some(BR10)),
        // Link-local: on every link.
        ("link-local", "fe80::7", None, None),
    ] {
        let dst = if client.contains(':') {
            "2001:db8::8"
        } else {
            "8.8.8.8"
        };
        let (o, sent) = answer(&c, &mut rx, client, mac, hint, dst).await;
        assert!(sent.is_empty(), "{what}: {sent:?}");
        assert_eq!(o.refusal, Some(FwRefusal::AddressChanged), "{what}");
    }
    // One MAC holding the address on two links is no better.
    c.neighbours.replace_on(&[
        ("192.168.1.10".parse().unwrap(), A, BR0),
        ("192.168.1.10".parse().unwrap(), A, BR10),
    ]);
    let (o, sent) = answer(&c, &mut rx, "192.168.1.10", Some(A), None, "8.8.8.8").await;
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(o.refusal, Some(FwRefusal::AddressChanged));
}

/// With one interface protected, an address whose link is unknown is placed there, the only
/// place its traffic meets Picket's rules. One whose link is known, by the query's interface or
/// its MAC, but not named by the interface table yet may be on any other interface: it gets no
/// entry on the protected one.
#[tokio::test]
async fn a_known_link_the_table_cant_name_isnt_the_protected_interface() {
    const NEW: u32 = 7;
    let (c, mut rx, _d) = networks(("enforce", "off"), &[("192.168.1.0/24", BR0)]);
    let (o, sent) = answer(&c, &mut rx, "10.9.9.9", None, None, "8.8.8.8").await;
    assert_eq!(o.refusal, None);
    assert_eq!(sent, vec![key("10.9.9.9", "8.8.8.8", "br0")]);
    c.neighbours.replace_on(&[("10.9.9.10".parse().unwrap(), A, NEW)]);
    for (what, client, mac, hint) in [
        ("by the query's interface", "10.9.9.9", None, Some(NEW)),
        ("by its MAC", "10.9.9.10", Some(A), None),
    ] {
        let (o, sent) = answer(&c, &mut rx, client, mac, hint, "8.8.4.4").await;
        assert!(sent.is_empty(), "{what}: {sent:?}");
        assert_eq!(o.refusal, Some(FwRefusal::AddressChanged), "{what}");
    }
}

/// The scenario of #729: two devices on separate networks hold the same additional address.
/// Each is that address's owner on its own link: both are served, each on its own interface, and
/// neither device's answers put an entry where the other one's traffic could use it.
#[tokio::test]
async fn the_same_address_on_two_networks_serves_each_owner_on_its_own_link() {
    let (c, mut rx, _d) = two_networks();
    let shared = "192.0.2.50";
    let ip: IpAddr = shared.parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: A, ip });
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    for (mac, hint, on) in [(A, BR0, "br0"), (B, BR10, "br10"), (A, BR0, "br0")] {
        let (o, sent) = answer(&c, &mut rx, shared, Some(mac), Some(hint), "203.0.113.5").await;
        assert_eq!(o.refusal, None, "{on}");
        assert!(
            sent.iter().all(|k| *k == key(shared, "203.0.113.5", on)),
            "{on}: {sent:?}"
        );
        assert!(c.live_exp(&key(shared, "203.0.113.5", on)).is_some(), "{on}");
    }
    // Another move event for either device leaves the other one's entry where it is.
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    c.neighbour_event(NeighbourEvent::Gained { mac: A, ip });
    c.neighbour_catch_up(&c.neighbours.snapshot());
    assert_eq!(drain(&c, &mut rx), vec![]);
    for on in ["br0", "br10"] {
        assert!(c.live_exp(&key(shared, "203.0.113.5", on)).is_some(), "{on}");
    }
    // A device claiming the address on the other one's link is refused there, and gets nothing.
    let (o, sent) = answer(&c, &mut rx, shared, Some(B), Some(BR0), "203.0.113.6").await;
    assert_eq!((o.refusal, sent), (Some(FwRefusal::AddressChanged), vec![]));
}

/// One link's device changing leaves the other link's owner alone: the address reused by a new
/// device on br10 takes B's entry there away, and A keeps its own on br0. B, gone from br10, is
/// refused there; the new device gets entries only from its own answers.
#[tokio::test]
async fn reuse_on_one_link_takes_only_that_links_entries() {
    const C: Mac = [0x02, 0, 0, 0, 0, 0x0c];
    let (c, mut rx, _d) = two_networks();
    let shared = "192.0.2.50";
    let ip: IpAddr = shared.parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    for (mac, hint) in [(A, BR0), (B, BR10)] {
        let (o, _) = answer(&c, &mut rx, shared, Some(mac), Some(hint), "203.0.113.5").await;
        assert_eq!(o.refusal, None);
    }
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, C, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: C, ip });
    assert_eq!(
        drain(&c, &mut rx),
        vec![(OpKind::Delete, key(shared, "203.0.113.5", "br10"))]
    );
    assert!(c.live_exp(&key(shared, "203.0.113.5", "br0")).is_some());
    assert!(c.live_exp(&key(shared, "203.0.113.5", "br10")).is_none());
    let (o, sent) = answer(&c, &mut rx, shared, Some(B), Some(BR10), "203.0.113.5").await;
    assert_eq!((o.refusal, sent), (Some(FwRefusal::AddressChanged), vec![]));
    let (o, sent) = answer(&c, &mut rx, shared, Some(C), Some(BR10), "203.0.113.5").await;
    assert_eq!(
        (o.refusal, sent),
        (None, vec![key(shared, "203.0.113.5", "br10")])
    );
    // A leaving br0 altogether hands its entry to nobody: the address is C's (the only device
    // the table has it as), so A's entry goes and A is refused.
    c.neighbours.replace_on(&[(ip, C, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: C, ip });
    assert_eq!(
        drain(&c, &mut rx),
        vec![(OpKind::Delete, key(shared, "203.0.113.5", "br0"))]
    );
    let (o, sent) = answer(&c, &mut rx, shared, Some(A), Some(BR0), "203.0.113.5").await;
    assert_eq!((o.refusal, sent), (Some(FwRefusal::AddressChanged), vec![]));
}

/// Each device's IP allow on a shared address goes to its own link, and revoking one device's
/// leaves the other's. A move event for one keeps the other's stored allow listing the address.
#[tokio::test]
async fn ip_allows_on_a_shared_address_are_granted_and_revoked_per_link() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.0.2.50".parse().unwrap();
    let dst: IpAddr = "8.8.4.4".parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    let ka = grant(&c, &mut rx, A, ip, dst).await.unwrap();
    assert!(!c.ip_blocked_for(&[ip], dst, Some(A)));
    assert!(c.ip_blocked_for(&[ip], dst, Some(B)));
    let kb = grant(&c, &mut rx, B, ip, dst).await.unwrap();
    assert_eq!(ka, vec![key("192.0.2.50", "8.8.4.4", "br0")]);
    assert_eq!(kb, vec![key("192.0.2.50", "8.8.4.4", "br10")]);
    let (da, db) = (
        crate::neighbours::format_mac(&A),
        crate::neighbours::format_mac(&B),
    );
    assert!(c.holds_allow(&da, &ka[0].unscoped()));
    assert!(c.holds_allow(&db, &kb[0].unscoped()));
    // Neither is taken as moved, nor by another device's event.
    assert_eq!(c.revoke_moved(&da, &[ka[0].unscoped()]), vec![]);
    assert_eq!(c.revoke_moved(&db, &[kb[0].unscoped()]), vec![]);
    c.neighbour_event(NeighbourEvent::Gained { mac: A, ip });
    assert_eq!(drain(&c, &mut rx), vec![]);
    c.revoke_allow(&da, &[ka[0].unscoped()]);
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, ka[0])]);
    assert!(!c.holds_allow(&da, &ka[0].unscoped()));
    assert!(c.holds_allow(&db, &kb[0].unscoped()));
    assert!(c.live_exp(&kb[0]).is_some());
    // Once B leaves br10, A on br0 is the address's only device: B's allow is moved off.
    c.neighbours.replace_on(&[(ip, A, BR0)]);
    assert_eq!(c.revoke_moved(&db, &[kb[0].unscoped()]), vec![kb[0]]);
    drain(&c, &mut rx);
    assert!(!c.holds_allow(&db, &kb[0].unscoped()));
}

/// The old holder moved to a different link and kept its address. No event reached
/// the firewall before the stored allow was checked against the new snapshot.
#[tokio::test]
async fn an_allow_cannot_stay_on_a_reused_link_when_the_old_holder_roams() {
    let (c, mut rx, _d) = two_networks();
    let ip = "192.0.2.50".parse().unwrap();
    let dst = "203.0.113.5".parse().unwrap();
    let device = crate::neighbours::format_mac(&A);
    c.neighbours.replace_on(&[(ip, A, BR0)]);
    let old = grant(&c, &mut rx, A, ip, dst).await.unwrap()[0];
    c.neighbours.replace_on(&[(ip, B, BR0), (ip, A, BR10)]);
    assert_eq!(c.revoke_moved(&device, &[old.unscoped()]), vec![old]);
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, old)]);
    assert!(!c.holds_allow(&device, &old));
}

/// Whether an answer must be confirmed, and which destinations the rules let through without an
/// entry, are read for the interface its entries go to: the one the query arrived on, not the
/// first network holding the client's address. br0 and br10 hold the same subnet here.
#[tokio::test]
async fn confirmation_follows_the_interface_the_entries_go_to() {
    let failed = OpResult::Failed("refused".into());
    // br0 only monitors; a client arriving on br10, which enforces, is refused when its entry
    // fails, while one on br0 is answered (the rules don't decide what it reaches).
    let nets = [("192.168.1.0/24", BR10), ("192.168.1.0/24", BR0)];
    let (c, mut rx, _d) = networks(("monitor", "enforce"), &nets);
    let ip: IpAddr = "192.168.1.10".parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    let (o, sent) = answer_with(
        &c,
        &mut rx,
        "192.168.1.10",
        Some(B),
        Some(BR10),
        "8.8.8.8",
        &failed,
    )
    .await;
    assert_eq!(sent, vec![key("192.168.1.10", "8.8.8.8", "br10")]);
    assert!(o.refusal.is_some(), "{o:?}");
    let (o, sent) = answer_with(
        &c,
        &mut rx,
        "192.168.1.10",
        Some(A),
        Some(BR0),
        "8.8.8.8",
        &failed,
    )
    .await;
    assert_eq!(sent, vec![key("192.168.1.10", "8.8.8.8", "br0")]);
    assert_eq!(o.refusal, None);
    // Both enforce, and UniFi lets br0's clients reach 198.51.100.0/24 without an entry, but not
    // br10's: a br10 client's failed entry there refuses its answer.
    let (c, mut rx, _d) = networks(("enforce", "enforce"), &nets);
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    c.state.rcu(|cur| {
        let mut st = HelperState::clone(cur);
        st.local_dst = LocalNets::of(&[LocalDst {
            interface: "br0".into(),
            family: "ipv4".into(),
            set: "UBIOS_ALL_NETv4_br0".into(),
            nets: vec!["198.51.100.0/24".into()],
            unavailable: None,
        }]);
        st
    });
    let (o, _) = answer_with(
        &c,
        &mut rx,
        "192.168.1.10",
        Some(B),
        Some(BR10),
        "198.51.100.7",
        &failed,
    )
    .await;
    assert!(o.refusal.is_some(), "{o:?}");
    let (o, _) = answer_with(
        &c,
        &mut rx,
        "192.168.1.10",
        Some(A),
        Some(BR0),
        "198.51.100.7",
        &failed,
    )
    .await;
    assert_eq!(o.refusal, None);
}

/// An address that moves to a device on another network takes nothing with it: the old
/// device's entry on its own interface goes, and the new one gets entries only from its own
/// answers, on its own interface.
#[tokio::test]
async fn an_address_reused_on_another_network_takes_no_entry_along() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.0.2.50".parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: A, ip });
    let (o, sent) = answer(&c, &mut rx, "192.0.2.50", Some(A), Some(BR0), "203.0.113.5").await;
    assert_eq!(
        (o.refusal, sent.clone()),
        (None, vec![key("192.0.2.50", "203.0.113.5", "br0")])
    );
    assert!(c.live_exp(&sent[0]).is_some());
    // B on br10 takes the address.
    c.neighbours.replace_on(&[(ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    let mut ops = Vec::new();
    assert!(
        until(T, || {
            while let Ok(op) = rx.try_recv() {
                ops.push((op.kind, op.key));
                c.complete(op, &OpResult::Ok);
            }
            !ops.is_empty()
        })
        .await
    );
    assert_eq!(
        ops,
        vec![(OpKind::Delete, key("192.0.2.50", "203.0.113.5", "br0"))]
    );
    assert!(c.live_exp(&key("192.0.2.50", "203.0.113.5", "br0")).is_none());
    assert!(c.live_exp(&key("192.0.2.50", "203.0.113.5", "br10")).is_none());
    // B's own answer: on br10.
    let (o, sent) = answer(&c, &mut rx, "192.0.2.50", Some(B), Some(BR10), "203.0.113.5").await;
    assert_eq!(
        (o.refusal, sent),
        (None, vec![key("192.0.2.50", "203.0.113.5", "br10")])
    );
}

/// A temporary IP allow goes to each of the device's addresses on the interface it is verified
/// on, and is revoked there by the stored allow's keys, which name no interface.
#[tokio::test]
async fn an_ip_allow_follows_the_device_to_its_interface_and_is_revoked_there() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.168.10.10".parse().unwrap();
    c.neighbours.replace_on(&[(ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    let device = crate::neighbours::format_mac(&B);
    let dst: IpAddr = "8.8.4.4".parse().unwrap();
    let keys = grant(&c, &mut rx, B, ip, dst).await.unwrap();
    assert_eq!(keys, vec![key("192.168.10.10", "8.8.4.4", "br10")]);
    let stored = keys[0].unscoped();
    assert!(c.holds_allow(&device, &stored));
    c.revoke_allow(&device, &[stored]);
    let op = tokio::time::timeout(T, rx.recv())
        .await
        .expect("timed out waiting for revoke delete")
        .expect("fast_rx closed");
    assert_eq!((op.kind, op.key), (OpKind::Delete, keys[0]));
    c.complete(op, &OpResult::Ok);
    assert!(!c.holds_allow(&device, &stored));
    // An address whose interface can't be told gets no allow.
    let unknown: IpAddr = "10.9.9.9".parse().unwrap();
    let r = c.grant_allow("10.9.9.9", &[unknown], dst, 600).await;
    assert_eq!(r, Err("the device's network can't be verified".to_string()));
}

/// An address that leaves one of its device's two links takes its entry there away, on the
/// event the neighbour table sends for it; the entry on the link it stays on is kept.
#[tokio::test]
async fn an_address_leaving_one_link_loses_that_links_entries() {
    let (c, mut rx, _d) = two_networks();
    let shared = "192.0.2.50";
    let ip: IpAddr = shared.parse().unwrap();
    c.neighbours.replace_on(&[(ip, A, BR0), (ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    for (mac, hint) in [(A, BR0), (B, BR10)] {
        let (o, _) = answer(&c, &mut rx, shared, Some(mac), Some(hint), "203.0.113.5").await;
        assert_eq!(o.refusal, None);
    }
    let mut events = c.neighbours.subscribe();
    c.neighbours
        .apply_on(&[(crate::neighbours::Change::Remove { ip }, BR0)]);
    let e = events.try_recv().unwrap();
    assert_eq!(e, NeighbourEvent::LinkChanged { mac: A, ip });
    c.neighbour_event(e);
    assert_eq!(
        drain(&c, &mut rx),
        vec![(OpKind::Delete, key(shared, "203.0.113.5", "br0"))]
    );
    assert!(c.live_exp(&key(shared, "203.0.113.5", "br10")).is_some());
}

/// `lan` (br10's 192.168.10.1) in Enforce and `iot` (br0's 192.168.1.1) in `iot`.
fn network_cfg(iot: &str) -> EdgeConfig {
    serde_json::from_value(serde_json::json!({
        "unifi": {"networks": [
            {"network": "lan", "destination": "enforce"},
            {"network": "iot", "destination": iot},
        ]},
    }))
    .unwrap()
}

fn site() -> Assignments {
    let net = |id: &str, subnet: &str| picket_api::unifi::NetworkAssignment {
        id: id.into(),
        subnets: vec![subnet.into()],
        ..Default::default()
    };
    let all = Assignments::default();
    all.store(Some(crate::assignment::Held {
        lease: Default::default(),
        assignment: Arc::new(picket_api::unifi::Assignment {
            networks: vec![net("lan", "192.168.10.1/24"), net("iot", "192.168.1.1/24")],
            ..Default::default()
        }),
        paired: Default::default(),
        boot_expires: None,
    }));
    all
}

/// br0 and br10 with their gateway addresses.
fn links() -> Table {
    Table {
        names: [(BR0, Arc::from("br0")), (BR10, Arc::from("br10"))]
            .into_iter()
            .collect(),
        addrs: [("192.168.1.1", BR0), ("192.168.10.1", BR10)]
            .iter()
            .map(|(a, l)| (a.parse().unwrap(), *l))
            .collect(),
        ..Table::default()
    }
}

/// The interfaces each `apply` the helper got protects, one sent again left out.
fn applied(f: &Fake) -> Vec<Vec<String>> {
    let mut all: Vec<Vec<String>> = f
        .st()
        .applies
        .iter()
        .map(|a| {
            let mut names: Vec<String> = a
                .interfaces
                .iter()
                .filter(|i| i.mode != FwMode::Off)
                .map(|i| i.name.clone())
                .collect();
            names.sort();
            names
        })
        .collect();
    all.dedup();
    all
}

/// After a start the helper is asked for nothing until the config's networks could be looked
/// up, so it keeps the rules of the edge's last run (#746). Once they were, a failed interface
/// read changes nothing either, but an assignment core withdrew takes the jumps out, also while the
/// interfaces can't be read.
#[tokio::test]
async fn networks_that_cant_be_looked_up_leave_the_helpers_rules_alone() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    let a = site();
    let cfg = network_cfg("off");
    c.prepare(&cfg).await.unwrap();
    // No interface read yet, then no assignment.
    c.config_active(&cfg, &a);
    c.interfaces.set(links());
    c.refresh_ingress(&Assignments::default());
    // The control session takes one request at a time: this answer comes after any `apply`.
    c.snapshot().await;
    assert!(f.st().applies.is_empty(), "{:?}", f.st().applies);
    assert!(c.ingress().verified("lan").is_err());

    c.refresh_ingress(&a);
    assert!(until(T, || applied(&f) == vec![vec!["br10".to_string()]]).await);
    assert_eq!(c.ingress().verified("lan").unwrap().interface, "br10");

    c.interfaces.mark_unavailable();
    c.refresh_ingress(&a);
    assert!(c.ingress().verified("lan").unwrap_err().contains("interfaces"));
    c.snapshot().await;
    assert_eq!(applied(&f).len(), 1, "the rules stay: {:?}", applied(&f));
    c.refresh_ingress(&Assignments::default());
    assert!(until(T, || applied(&f).last().is_some_and(Vec::is_empty)).await);
}

/// The helper starts a newly protected interface with an empty set, so the stored allows are
/// asked for again once it took the `apply` that protects one (#746), and only then.
#[tokio::test]
async fn a_newly_protected_interface_asks_for_the_stored_allows_again() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    c.interfaces.set(links());
    let a = site();
    let due = || c.replay_due.load(Relaxed);
    let cfg = network_cfg("off");
    c.prepare(&cfg).await.unwrap();
    c.config_active(&cfg, &a);
    assert!(until(T, || applied(&f).len() == 1 && due()).await);
    assert!(until(T, || c.seeded.load(Relaxed)).await);
    // The replay asked for at startup too, once the clock counted as synchronised.
    reconciled_at_least(&c, 2).await;
    c.replay_due.store(false, Relaxed);

    let cfg = network_cfg("enforce");
    c.config_active(&cfg, &a);
    assert!(until(T, || applied(&f).last().is_some_and(|i| i.len() == 2) && due()).await);
    c.replay_due.store(false, Relaxed);

    // One fewer, then the same again: nothing new is protected.
    let cfg = network_cfg("off");
    c.config_active(&cfg, &a);
    assert!(until(T, || applied(&f).len() == 3).await);
    let sent = f.st().applies.len();
    c.config_active(&cfg, &a);
    assert!(until(T, || f.st().applies.len() > sent).await);
    c.snapshot().await;
    assert!(!due());
}

async fn reconciled_at_least(c: &FwClient, n: u64) {
    assert!(until(T, || c.reconcile_asked.load(Relaxed) >= n).await);
}

/// Device B's temporary IP allow for 8.8.4.4 at `ip`, for an hour.
fn ip_allow(ip: IpAddr) -> crate::allows::StoredAllow {
    let at = Timestamp::now();
    crate::allows::StoredAllow {
        allow_id: "own".into(),
        kind: picket_api::logs::AllowKind::Ip,
        device: crate::neighbours::format_mac(&B),
        device_name: None,
        source_addr: ip.to_string(),
        target: "8.8.4.4".into(),
        subdomains: None,
        block_id: None,
        profile: None,
        block_time: None,
        block_ttl: None,
        addresses: vec![ip.to_string()],
        created_at: at,
        expires_at: at + jiff::SignedDuration::from_secs(3600),
        extra: Default::default(),
    }
}

/// An allow that ends after a restart, before any replay, takes its surviving entry away: the
/// edge knows it as the allow's from the helper's dump. A DNS grant to the same device stays.
#[tokio::test]
async fn an_allow_that_ends_before_the_first_replay_takes_its_entry_away() {
    let f = fake(Duration::ZERO);
    let c = client(&f.path);
    let ip: IpAddr = "192.168.10.10".parse().unwrap();
    let allow = ip_allow(ip);
    c.allows.upsert(allow.clone()).unwrap();
    let opened = key("192.168.10.10", "8.8.4.4", "br10");
    let answered = key("192.168.10.10", "9.9.9.9", "br10");
    f.st().dump.insert(
        picket_api::helper::sets::PICKET4.into(),
        vec![opened.entry(300), answered.entry(300)],
    );
    c.prepare(&network_cfg("off")).await.unwrap();
    c.revoke_allow(&allow.device, &crate::bypass::allow_keys(&allow));
    assert!(until(T, || f.st().deleted.iter().any(|e| e.dst == opened.dst)).await);
    assert!(c.live_exp(&opened).is_none());
    assert!(c.live_exp(&answered).is_some());
}

/// A replayed allow that already lasts long enough isn't sent, so the reconcile after the replay
/// finds it missing when its interface's set is new, even within the same second.
#[tokio::test]
async fn the_reconcile_after_a_replay_compares_an_allow_it_did_not_send() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.168.10.10".parse().unwrap();
    c.neighbours.replace_on(&[(ip, B, BR10)]);
    c.neighbour_event(NeighbourEvent::Gained { mac: B, ip });
    c.allows.upsert(ip_allow(ip)).unwrap();
    let k = key("192.168.10.10", "8.8.4.4", "br10");
    assert!(c.replay_allows());
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Ensure, k)]);

    let start = c.now_s();
    // An expiry no shorter than the replay's, whatever second each is worked out in.
    let exp = c.live_exp(&k).unwrap() + 5;
    c.shadow().upsert(k, 0, Some(exp), owner_of_mac(&B), start);
    assert!(c.replay_allows());
    assert_eq!(drain(&c, &mut rx), vec![]);
    let empty: Vec<_> = SetId::ALL.into_iter().map(|s| (s, vec![])).collect();
    let d = reconcile_diff(&c.shadow(), &empty, c.now_s(), start, &Default::default());
    assert_eq!(d.short, vec![k]);
}

/// Turning destination protection off retires that interface's pair entries from the shadow map
/// (only once the helper acknowledges `apply`), leaves continuously protected interfaces and global
/// sets intact, reconciles promptly to clear prior `fw_drift`, and re-enabling replays stored
/// allows without raising spurious drift.
#[tokio::test]
async fn disabling_and_reenabling_protection_retires_stale_entries_and_clears_fw_drift() {
    let redirect_cfg = |lan: &str, iot: &str| -> EdgeConfig {
        serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [
                {"network": "lan", "redirect": true, "destination": lan},
                {"network": "iot", "destination": iot},
            ]},
            "firewall": {"ack_wait_ms": 3000},
        }))
        .unwrap()
    };

    let f = fake(Duration::ZERO);
    let (c, _ctl) = client_t(&f.path, |t| {
        // Long enough that periodic reconciliation can never mask a missing immediate reconcile.
        t.reconcile_every = Duration::from_secs(600);
    });
    let mut table = links();
    table.nets = vec![
        ("192.168.1.0/24".parse().unwrap(), BR0),
        ("192.168.10.0/24".parse().unwrap(), BR10),
    ];
    c.interfaces.set(table);
    let ip_br10: IpAddr = "192.168.10.10".parse().unwrap();
    let ip_br0: IpAddr = "192.168.1.10".parse().unwrap();
    c.neighbours.replace_on(&[(ip_br10, B, BR10), (ip_br0, A, BR0)]);
    c.allows.upsert(ip_allow(ip_br10)).unwrap();
    let a = site();

    let cfg = redirect_cfg("monitor", "monitor");
    c.prepare(&cfg).await.unwrap();
    c.config_active(&cfg, &a);
    assert!(
        until(T, || applied(&f)
            == vec![vec!["br0".to_string(), "br10".to_string()]]
            && c.seeded.load(Relaxed)
            && c.reconcile_served.load(Relaxed) >= 2)
        .await
    );
    c.replay_due.store(false, Relaxed);

    // Populate pair entries on both interfaces plus a global entry, mirroring them in the helper dump.
    let k_br10 = key("192.168.10.10", "198.51.100.10", "br10");
    let k_br0 = key("192.168.1.10", "198.51.100.20", "br0");
    let k_g4 = FwKey {
        set: SetId::G4,
        src: None,
        dst: "203.0.113.10".parse().unwrap(),
        ingress: None,
    };
    let now = c.now_s();
    {
        let mut sh = c.shadow();
        sh.upsert_dns(k_br10, now + 300, owner_of_mac(&B), Some(owner_of_mac(&B)), now);
        sh.upsert_dns(k_br0, now + 300, owner_of_mac(&A), Some(owner_of_mac(&A)), now);
        sh.upsert_dns(k_g4, now + 300, owner_of("global"), None, now);
    }
    {
        let mut st = f.st();
        st.dump.insert(
            picket_api::helper::sets::PICKET4.into(),
            vec![k_br10.entry(300), k_br0.entry(300)],
        );
        st.dump
            .insert(picket_api::helper::sets::PICKET_G4.into(), vec![k_g4.entry(300)]);
    }

    // A rejected `apply` must not retire shadow entries before the helper actually updates rules.
    let prev_applies = f.st().applies.len();
    f.st().refuse_policy = true;
    let br10_off = redirect_cfg("off", "monitor");
    c.config_active(&br10_off, &a);
    assert!(until(T, || f.st().applies.len() > prev_applies).await);
    c.snapshot().await;
    assert!(c.live_exp(&k_br10).is_some(), "failed apply kept br10 entry");
    assert!(c.live_exp(&k_br0).is_some());
    assert!(c.live_exp(&k_g4).is_some());

    // Once the helper accepts `apply` disabling br10 (and clears br10's entries from its sets),
    // br10 retires from shadow while br0 and G4 stay, no replay is asked for, and an immediate
    // reconcile clears any prior `fw_drift`.
    c.conditions.set(
        condition_kind::FW_DRIFT,
        None,
        Some(serde_json::json!({"missing": 1})),
    );
    let served = c.reconcile_served.load(Relaxed);
    {
        let mut st = f.st();
        st.refuse_policy = false;
        st.dump
            .insert(picket_api::helper::sets::PICKET4.into(), vec![k_br0.entry(300)]);
    }
    c.apply_now.notify_one();
    assert!(
        until(T, || c.reconcile_served.load(Relaxed) > served).await,
        "reconcile ran promptly after shrinking protection"
    );
    assert!(c.live_exp(&k_br10).is_none(), "br10 entry retired");
    assert!(c.live_exp(&k_br0).is_some(), "br0 entry kept");
    assert!(c.live_exp(&k_g4).is_some(), "global entry kept");
    assert!(
        !c.replay_due.load(Relaxed),
        "shrinking does not ask for allow replay"
    );
    assert!(
        !c.conditions.is_set(condition_kind::FW_DRIFT, None),
        "prior fw_drift cleared promptly"
    );

    // Turning br0 off too leaves redirect keeping the helper needed, retires br0, and raises no drift.
    let served = c.reconcile_served.load(Relaxed);
    f.st()
        .dump
        .insert(picket_api::helper::sets::PICKET4.into(), vec![]);
    c.config_active(&redirect_cfg("off", "off"), &a);
    assert!(until(T, || c.reconcile_served.load(Relaxed) > served).await);
    assert!(c.needed());
    assert!(c.live_exp(&k_br0).is_none(), "br0 entry retired");
    assert!(c.live_exp(&k_g4).is_some(), "global entry still kept");
    assert!(!c.conditions.is_set(condition_kind::FW_DRIFT, None));

    // Re-enabling br10 replays stored allows without resurrecting stale DNS entries or raising drift.
    let ensured_before = f.st().ensured.len();
    c.config_active(&redirect_cfg("monitor", "off"), &a);
    assert!(
        until(T, || applied(&f).last() == Some(&vec!["br10".to_string()])
            && c.replay_due.load(Relaxed))
        .await
    );
    let allow_k = key("192.168.10.10", "8.8.4.4", "br10");
    let served = c.reconcile_served.load(Relaxed);
    f.st().dump.insert(
        picket_api::helper::sets::PICKET4.into(),
        vec![allow_k.entry(3600)],
    );
    assert!(c.replay());
    assert!(
        until(T, || {
            f.st()
                .ensured
                .iter()
                .skip(ensured_before)
                .any(|e| e.dst == allow_k.dst && e.ingress == br("br10"))
                && c.reconcile_served.load(Relaxed) > served
        })
        .await
    );
    assert!(c.live_exp(&k_br10).is_none(), "retired DNS entry stays absent");
    assert!(c.live_exp(&allow_k).is_some(), "stored allow replayed");
    assert!(!c.conditions.is_set(condition_kind::FW_DRIFT, None));

    // Releasing the helper altogether retires remaining pair entries too.
    let no_helper: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    c.prepare(&no_helper).await.unwrap();
    assert!(!c.needed());
    assert!(c.live_exp(&allow_k).is_none());
}

/// An in-flight answer `ensure` whose interface stops being protected before its ack arrives
/// does not re-populate the shadow map; its late ack is revoked and cleaned up with a delete.
#[tokio::test]
async fn a_delayed_answer_ack_after_disabling_protection_does_not_repopulate_shadow() {
    let (c, mut rx, _d) = two_networks();
    let ip_br0: IpAddr = "192.168.1.10".parse().unwrap();
    let ip_br10: IpAddr = "192.168.10.10".parse().unwrap();
    c.neighbours.replace_on(&[(ip_br0, A, BR0), (ip_br10, B, BR10)]);

    let (o, _) = answer(&c, &mut rx, "192.168.1.10", Some(A), Some(BR0), "198.51.100.1").await;
    assert_eq!(o.refusal, None);
    let k_br0 = key("192.168.1.10", "198.51.100.1", "br0");
    let k_br10 = key("192.168.10.10", "198.51.100.2", "br10");

    let c2 = Arc::clone(&c);
    let task = tokio::spawn(async move {
        let device = DeviceKey::Mac(B);
        let addrs = [FwAddr {
            ip: "198.51.100.2".parse().unwrap(),
            client_ttl: 300,
        }];
        c2.ensure(&FwRequest {
            client: ip_br10,
            ingress: Some(BR10),
            device: &device,
            profile: "p",
            firewall: &strict(),
            addrs: &addrs,
            ttl_cap: None,
        })
        .await
    });
    let op = rx.recv().await.unwrap();
    assert_eq!((op.kind, op.key), (OpKind::Ensure, k_br10));

    // Protection on br10 ends while the ensure is still in flight.
    let retired = c.retire_unprotected_interfaces(&BTreeSet::from(["br0".to_string()]));
    assert!(retired);
    assert!(c.live_exp(&k_br0).is_some());

    // The delayed ack arrives: the answer is refused, shadow stays empty for br10, and a cleanup
    // delete is queued.
    c.complete(op, &OpResult::Ok);
    let out = task.await.unwrap();
    assert_eq!(out.refusal, Some(FwRefusal::AddressChanged));
    assert!(c.live_exp(&k_br10).is_none());
    assert!(c.live_exp(&k_br0).is_some());
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, k_br10)]);
}

#[tokio::test]
async fn replay_allows_waits_for_link_evidence_after_restart() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.168.10.10".parse().unwrap();
    c.allows.upsert(ip_allow(ip)).unwrap();
    let k = key("192.168.10.10", "8.8.4.4", "br10");

    // 1. With no neighbour entry at all (cold restart), replay_allows does not guess by subnet.
    assert!(c.replay_allows());
    assert_eq!(drain(&c, &mut rx), vec![]);
    assert!(c.live_exp(&k).is_none());

    // 2. When another device currently holds the address on BR10, B's allow is not replayed.
    c.neighbours.replace_on(&[(ip, A, BR10)]);
    assert!(c.replay_allows());
    assert_eq!(drain(&c, &mut rx), vec![]);

    // 3. A non-MAC device allow is never replayed onto a per-interface set; once B is seen on
    // BR10, only B's MAC allow replays onto br10.
    let mut addr_allow = ip_allow(ip);
    addr_allow.allow_id = "a-addr".into();
    addr_allow.device = ip.to_string();
    c.allows.upsert(addr_allow).unwrap();
    c.neighbours.replace_on(&[(ip, B, BR10)]);
    assert!(c.replay_allows());
    let sent = drain(&c, &mut rx);
    assert_eq!(sent, vec![(OpKind::Ensure, k)]);
    assert!(c.holds_allow(&crate::neighbours::format_mac(&B), &k));
    assert!(!c.holds_allow(&ip.to_string(), &k));
}

#[tokio::test]
async fn dns_answer_grants_shared_address_last_seen_on_another_link() {
    let (c, mut rx, _d) = networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.1.0/24", BR10)],
    );
    let shared: IpAddr = "192.168.1.50".parse().unwrap();
    // B is listed last on BR10 so by_ip[shared] == B, while A holds shared on BR0.
    c.neighbours.replace_on(&[(shared, A, BR0), (shared, B, BR10)]);

    let (o, sent) = answer(&c, &mut rx, "192.168.1.50", Some(A), Some(BR0), "198.51.100.7").await;
    assert_eq!(o.refusal, None, "{o:?}");
    let k_br0 = key("192.168.1.50", "198.51.100.7", "br0");
    assert_eq!(sent, vec![k_br0]);
    assert!(c.live_exp(&k_br0).is_some());
}

#[tokio::test]
async fn table_dump_backfills_grants_for_shared_address_event_mac() {
    let (c, mut rx, _d) = networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.1.0/24", BR10)],
    );
    let shared: IpAddr = "192.168.1.50".parse().unwrap();
    let dst: IpAddr = "8.8.4.4".parse().unwrap();
    let now = c.now_s();
    // Device A already has a live DNS grant (e.g. from another address), while initially only B
    // holds `shared` on BR10.
    c.shadow().grant(A, SetId::P4, dst, now + 300);
    c.neighbours.replace_on(&[(shared, B, BR10)]);
    let mut sub = c.neighbours.subscribe();

    // Full table dump adds A on BR0 while B keeps by_ip[shared]: emits LinkChanged { mac: A, ip }.
    c.neighbours.replace_on(&[(shared, A, BR0), (shared, B, BR10)]);
    let ev = sub.try_recv().unwrap();
    assert_eq!(ev, NeighbourEvent::LinkChanged { mac: A, ip: shared });
    c.neighbour_event(ev);

    let k_br0 = key("192.168.1.50", "8.8.4.4", "br0");
    let k_br10 = key("192.168.1.50", "8.8.4.4", "br10");
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Ensure, k_br0)]);
    assert!(c.live_exp(&k_br0).is_some());
    assert!(c.live_exp(&k_br10).is_none());

    // Negative check: a grant for C (who does not hold shared on any link) is never backfilled.
    let c_mac: Mac = [0x02, 0, 0, 0, 0, 0x0c];
    c.shadow()
        .grant(c_mac, SetId::P4, "8.8.8.8".parse().unwrap(), now + 300);
    c.neighbour_event(NeighbourEvent::LinkChanged {
        mac: c_mac,
        ip: shared,
    });
    assert_eq!(drain(&c, &mut rx), vec![]);
}

#[tokio::test]
async fn losing_both_shared_neighbour_entries_during_ack_succeeds() {
    let (c, mut rx, _d) = networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.1.0/24", BR10)],
    );
    let shared: IpAddr = "192.168.1.50".parse().unwrap();
    c.neighbours.replace_on(&[(shared, A, BR0), (shared, B, BR10)]);

    // 1. Both A (on BR0) and B (on BR10) expire while A's DNS ensure is in flight: per-link
    // departure for (BR0, shared) still identifies A, so the ack succeeds.
    let task = tokio::spawn({
        let c2 = Arc::clone(&c);
        async move {
            let device = DeviceKey::Mac(A);
            let addrs = [FwAddr {
                ip: "198.51.100.11".parse().unwrap(),
                client_ttl: 300,
            }];
            c2.ensure(&FwRequest {
                client: shared,
                ingress: Some(BR0),
                device: &device,
                profile: "p",
                firewall: &strict(),
                addrs: &addrs,
                ttl_cap: None,
            })
            .await
        }
    });
    let op = rx.recv().await.unwrap();
    let k1 = key("192.168.1.50", "198.51.100.11", "br0");
    assert_eq!((op.kind, op.key), (OpKind::Ensure, k1));

    c.neighbours.apply_on(&[
        (crate::neighbours::Change::Remove { ip: shared }, BR0),
        (crate::neighbours::Change::Remove { ip: shared }, BR10),
    ]);
    c.complete(op, &OpResult::Ok);
    let out = task.await.unwrap();
    assert_eq!(
        out.refusal, None,
        "per-link departure must allow A's ack: {out:?}"
    );
    assert!(c.live_exp(&k1).is_some());

    // 2. Negative check: if C replaces A on BR0 while in flight, the ack is refused and deleted.
    let c_mac: Mac = [0x02, 0, 0, 0, 0, 0x0c];
    c.neighbours.replace_on(&[(shared, A, BR0), (shared, B, BR10)]);
    let task2 = tokio::spawn({
        let c2 = Arc::clone(&c);
        async move {
            let device = DeviceKey::Mac(A);
            let addrs = [FwAddr {
                ip: "198.51.100.12".parse().unwrap(),
                client_ttl: 300,
            }];
            c2.ensure(&FwRequest {
                client: shared,
                ingress: Some(BR0),
                device: &device,
                profile: "p",
                firewall: &strict(),
                addrs: &addrs,
                ttl_cap: None,
            })
            .await
        }
    });
    let op2 = rx.recv().await.unwrap();
    let k2 = key("192.168.1.50", "198.51.100.12", "br0");
    assert_eq!((op2.kind, op2.key), (OpKind::Ensure, k2));
    c.neighbours.apply_on(&[(
        crate::neighbours::Change::Upsert {
            ip: shared,
            mac: c_mac,
        },
        BR0,
    )]);
    c.complete(op2, &OpResult::Ok);
    let out2 = task2.await.unwrap();
    assert_eq!(out2.refusal, Some(FwRefusal::AddressChanged));
    assert!(c.live_exp(&k2).is_none());
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, k2)]);
}

#[tokio::test]
async fn move_during_dns_or_allow_grant_retires_previous_network() {
    let (c, mut rx, _d) = networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.1.0/24", BR10)],
    );
    let shared: IpAddr = "192.168.1.50".parse().unwrap();

    // 1. Same-IP move BR0 -> BR10 during DNS ensure retires BR0 and refuses AddressChanged.
    c.neighbours.replace_on(&[(shared, A, BR0)]);
    let task = tokio::spawn({
        let c2 = Arc::clone(&c);
        async move {
            let device = DeviceKey::Mac(A);
            let addrs = [FwAddr {
                ip: "198.51.100.21".parse().unwrap(),
                client_ttl: 300,
            }];
            c2.ensure(&FwRequest {
                client: shared,
                ingress: Some(BR0),
                device: &device,
                profile: "p",
                firewall: &strict(),
                addrs: &addrs,
                ttl_cap: None,
            })
            .await
        }
    });
    let op = rx.recv().await.unwrap();
    let k_dns = key("192.168.1.50", "198.51.100.21", "br0");
    assert_eq!((op.kind, op.key), (OpKind::Ensure, k_dns));
    c.neighbours.replace_on(&[(shared, A, BR10)]);
    c.complete(op, &OpResult::Ok);
    let out = task.await.unwrap();
    assert_eq!(out.refusal, Some(FwRefusal::AddressChanged));
    assert!(c.live_exp(&k_dns).is_none());
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, k_dns)]);

    // 2. Same-IP move BR0 -> BR10 during IP allow grant retires BR0 and refuses AddressChanged.
    c.neighbours.replace_on(&[(shared, A, BR0)]);
    let dev = crate::neighbours::format_mac(&A);
    let dst: IpAddr = "198.51.100.22".parse().unwrap();
    let task2 = tokio::spawn({
        let c2 = Arc::clone(&c);
        let dev2 = dev.clone();
        async move { c2.grant_allow_checked_with_undo(&dev2, &[shared], dst, 600).await }
    });
    let op2 = rx.recv().await.unwrap();
    let k_allow = key("192.168.1.50", "198.51.100.22", "br0");
    assert_eq!((op2.kind, op2.key), (OpKind::Ensure, k_allow));
    c.neighbours.replace_on(&[(shared, A, BR10)]);
    c.complete(op2, &OpResult::Ok);
    let undo = task2
        .await
        .unwrap()
        .expect("grant returns empty undo after retiring moved key");
    assert!(undo.is_empty(), "moved key must not remain in AllowGrantUndo");
    assert!(c.live_exp(&k_allow).is_none());
    assert_eq!(drain(&c, &mut rx), vec![(OpKind::Delete, k_allow)]);
}

#[tokio::test]
async fn allow_on_one_interface_does_not_hide_block_on_another() {
    let (c, mut rx, _d) = networks(
        ("enforce", "enforce"),
        &[("192.168.1.0/24", BR0), ("192.168.1.0/24", BR10)],
    );
    let shared: IpAddr = "192.168.1.50".parse().unwrap();
    let dst: IpAddr = "198.51.100.30".parse().unwrap();

    // Grant on BR0 while A is on BR0.
    c.neighbours.replace_on(&[(shared, A, BR0)]);
    let (o, _) = answer(&c, &mut rx, "192.168.1.50", Some(A), Some(BR0), "198.51.100.30").await;
    assert_eq!(o.refusal, None);

    // Now A holds `shared` on BOTH enforcing interfaces BR0 and BR10 (Scope::Ambiguous for
    // ip_blocked_for): the grant on BR0 must NOT hide the block on BR10.
    c.neighbours.replace_on(&[(shared, A, BR0), (shared, A, BR10)]);
    assert!(
        c.ip_blocked_for(&[shared], dst, Some(A)),
        "allow on br0 must not hide block on br10"
    );

    // Once BR10 also holds a grant, neither enforcing interface blocks dst.
    let k_br10 = key("192.168.1.50", "198.51.100.30", "br10");
    let now = c.now_s();
    c.shadow()
        .upsert_dns(k_br10, now + 300, owner_of_mac(&A), Some(owner_of_mac(&A)), now);
    assert!(
        !c.ip_blocked_for(&[shared], dst, Some(A)),
        "granted on both enforcing interfaces"
    );
}

/// A grant that waited for its ack no longer counts once its address is seen with another device or
/// on another network: a batch is taken back then.
#[tokio::test]
async fn a_grant_ends_when_its_address_moves() {
    let (c, mut rx, _d) = two_networks();
    let ip: IpAddr = "192.0.2.50".parse().unwrap();
    let dst: IpAddr = "8.8.4.4".parse().unwrap();
    let device = crate::neighbours::format_mac(&A);
    c.neighbours.replace_on(&[(ip, A, BR0)]);
    let undo = {
        let grant = c.grant_allow_checked_with_undo(&device, std::slice::from_ref(&ip), dst, 600);
        let ack = async {
            let op = rx.recv().await.unwrap();
            c.complete(op, &OpResult::Ok);
        };
        tokio::join!(grant, ack).0.unwrap()
    };
    let on = |mac| {
        (
            c.undo_still_held(&undo),
            c.keys_held_on_link(mac, &undo.keys, &c.neighbours.snapshot()),
        )
    };
    assert_eq!(on(A), (true, true));
    assert_eq!(on(B), (true, false), "not another device's");
    // The same device, on its other network.
    c.neighbours.replace_on(&[(ip, A, BR10)]);
    assert_eq!(on(A), (false, false));
    // Another device has the address there now.
    c.neighbours.replace_on(&[(ip, B, BR0)]);
    assert_eq!(on(A), (false, false));
    c.neighbours.replace_on(&[(ip, A, BR0)]);
    assert_eq!(on(A), (true, true));
}

/// After an update of the gateway, the edge checks its helper and its redirect, if its config needs
/// them.
#[tokio::test]
async fn the_firewall_is_checked_after_a_gateway_update_when_it_is_needed() {
    let cfg = EdgeConfig::default();
    let (_dir, edge, _bypass, _rt) =
        crate::bypass::tests::build_offline_test_edge_with_fw_tuning(&cfg, FwTuning::default());
    let (c, _rx, _d) = two_networks();
    let (helper, redirect) = (HelperCheck(Arc::clone(&c)), RedirectSelfCheck(Arc::clone(&c)));
    let redirects = |on: bool| {
        c.view.store(Arc::new(View {
            redirect: on,
            ..View::default()
        }));
    };
    for (needed, redirected) in [(false, false), (false, true), (true, false), (true, true)] {
        c.set_needed(needed);
        redirects(redirected);
        assert_eq!(helper.applies(&edge), needed);
        assert_eq!(redirect.applies(&edge), needed && redirected);
    }
    let state = |connected: bool, rules_ok: bool, missing: &[&str]| {
        let mut st = HelperState {
            connected,
            rules_ok,
            ..HelperState::default()
        };
        st.conditions.redirect_missing = missing.iter().map(|s| (*s).to_owned()).collect();
        c.state.store(Arc::new(st));
    };
    for (connected, rules_ok, missing, want) in [
        (true, true, &[][..], (true, true)),
        (true, false, &[], (false, true)),
        (true, true, &["ipv4"], (true, false)),
        (false, true, &[], (false, false)),
    ] {
        state(connected, rules_ok, missing);
        assert_eq!(
            (helper.passes(&edge).await, redirect.passes(&edge).await),
            want,
            "connected: {connected}, rules: {rules_ok}, missing: {missing:?}"
        );
    }
}
