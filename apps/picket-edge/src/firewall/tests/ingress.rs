//! Per-device entries go to the interface their source is verified on (#729): the kernel matches
//! each interface's entries only on traffic that interface receives, so the same source address
//! on another network never uses them. An address whose interface can't be told gets none.

use super::*;

use crate::dns::interfaces::Table;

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
        "firewall": {
            "interfaces": [{"name": "br0", "mode": "enforce"}, {"name": "br10", "mode": "enforce"}],
            "ack_wait_ms": 3000,
        },
    }))
    .unwrap();
    c.view.store(Arc::new(View::of(&cfg)));
    c.interfaces.set(Table {
        names: [(BR0, Arc::from("br0")), (BR10, Arc::from("br10"))]
            .into_iter()
            .collect(),
        nets: vec![
            ("192.168.1.0/24".parse().unwrap(), BR0),
            ("192.168.10.0/24".parse().unwrap(), BR10),
        ],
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
        })
        .await
    });
    let mut sent = Vec::new();
    let out = loop {
        tokio::select! {
            r = &mut task => break r.unwrap(),
            Some(op) = rx.recv() => {
                sent.push(op.key);
                c.complete(op, &OpResult::Ok);
            }
        }
    };
    while let Ok(op) = rx.try_recv() {
        sent.push(op.key);
        c.complete(op, &OpResult::Ok);
    }
    (out, sent)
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

/// The scenario of #729: two devices on separate networks hold the same additional address.
/// Neither device's answers put an entry where the other one's traffic could use it.
#[tokio::test]
async fn the_same_address_on_two_networks_never_shares_an_entry() {
    let (c, mut rx, _d) = two_networks();
    let shared = "192.0.2.50";
    c.neighbours.replace_on(&[
        (shared.parse().unwrap(), A, BR0),
        (shared.parse().unwrap(), B, BR10),
    ]);
    let mut all = Vec::new();
    for (mac, hint) in [(A, BR0), (B, BR10)] {
        let (_, sent) = answer(&c, &mut rx, shared, Some(mac), Some(hint), "203.0.113.5").await;
        all.extend(sent);
    }
    // Whichever device the address's owner is now gets its entry on its own interface only; the
    // other is refused as for an address that changed hands. Nothing is ever sent for both, or
    // without an interface.
    assert!(!all.is_empty());
    assert!(all.iter().all(|k| k.ingress.is_some()), "{all:?}");
    let owner = c.neighbours.mac_of(&shared.parse().unwrap()).unwrap();
    let on = if owner == A { "br0" } else { "br10" };
    assert!(
        all.iter().all(|k| *k == key(shared, "203.0.113.5", on)),
        "{all:?}"
    );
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
    let c2 = Arc::clone(&c);
    let d2 = device.clone();
    let mut grant = tokio::spawn(async move { c2.grant_allow(&d2, &[ip], dst, 600).await });
    let keys = loop {
        tokio::select! {
            r = &mut grant => break r.unwrap().unwrap(),
            Some(op) = rx.recv() => c.complete(op, &OpResult::Ok),
        }
    };
    assert_eq!(keys, vec![key("192.168.10.10", "8.8.4.4", "br10")]);
    let stored = keys[0].unscoped();
    assert!(c.holds_allow(&device, &stored));
    c.revoke_allow(&device, &[stored]);
    let op = rx.recv().await.unwrap();
    assert_eq!((op.kind, op.key), (OpKind::Delete, keys[0]));
    c.complete(op, &OpResult::Ok);
    assert!(!c.holds_allow(&device, &stored));
    // An address whose interface can't be told gets no allow.
    let unknown: IpAddr = "10.9.9.9".parse().unwrap();
    let r = c.grant_allow("10.9.9.9", &[unknown], dst, 600).await;
    assert_eq!(r, Err("the device's network can't be verified".to_string()));
}
