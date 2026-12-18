//! The firewall client against the real picket-edge-helper engine in process (edge.md §9;
//! edge-firewall.md §3–§5; build-and-test.md §5 "Independence", "Edge pipeline"): seeding from a
//! dump, `apply` once the config is active, answers' addresses in the sets before the reply, the
//! reconcile, a recreated set refilled, a config without the helper replacing one with it, an
//! unreachable helper, and restarts with a healthy and an incompatible helper (#69).

use crate::helperkit;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use crate::dnsh::*;
use crate::support::{Dirs, MockCore, dirs, wait_until, write_edge_json};
use picket_api::helper::{EnsureRequest, EnsureResponse, SetEntry, kind};
use picket_edge::firewall::shadow::{FwKey, SetId};
use picket_edge::service::{self, Options, Running, Tuning};

const T: Duration = Duration::from_secs(30);
const WAN: &str = "UBIOS_LAN_WAN_USER";

fn tuning(d: &Dirs, socket: PathBuf) -> Tuning {
    let mut t = Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.data.join("no-update-result.json")),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut t);
    // Name the simulated LAN link `br0`, which the helper's UniFi filter fixture routes into
    // `UBIOS_LAN_WAN_USER`.
    t.interfaces = Some(picket_edge::dns::interfaces::Interfaces::simulated(
        picket_edge::testkit::link_table("br0"),
    ));
    t.session.heartbeat = Duration::from_millis(300);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t.firewall.socket = socket;
    t.firewall.reconnect = (Duration::from_millis(50), Duration::from_millis(300));
    t.firewall.unreachable_after = Duration::from_millis(300);
    t.firewall.reconcile_every = Duration::from_secs(2);
    t
}

fn ok_upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
        _ => Act::Answer(Ans::records(vec![])),
    }
}

fn config(up: &FakeUpstream, destination: Option<&str>) -> Value {
    let mut cfg = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g", "ttl": {"min": 0, "max": 300},
            "firewall": {"add_entries": true, "granularity": "per_device", "grace_s": 120}}},
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "firewall": {"ack_wait_ms": 1000},
        "logging": {"spool_after_s": 1},
    });
    if let Some(mode) = destination {
        cfg["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "destination": mode}]});
    }
    cfg
}

async fn start(d: &Dirs, t: Tuning) -> Running {
    try_start(d, t).await.unwrap()
}

async fn try_start(d: &Dirs, t: Tuning) -> anyhow::Result<Running> {
    service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
}

async fn live(r: &Running, id: &str) {
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || crate::support::live(&edge, id)
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "config live"
    );
}

/// Waits until the active config is the newest stored one. Convergence stores a config only
/// after it goes live (`Convergence::persist` after `Activation::Active`), so a test that restarts
/// from the stored config waits for this as well as [`live`]: a stop in between is a restart
/// with nothing stored.
async fn stored(r: &Running) {
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || {
            let active = edge.active().config_hash.clone();
            active.is_some() && edge.state.get().configs.first().map(|c| c.hash.clone()) == active
        })
        .await,
        "config stored"
    );
}

fn addr(r: &Running) -> std::net::SocketAddr {
    *r.edge.dns.listeners.local_addrs("lan-dns").first().unwrap()
}

/// A per-device key on `br0` (where this host's simulated LAN clients arrive).
fn key(src: &str, dst: &str) -> FwKey {
    let src: IpAddr = src.parse().unwrap();
    FwKey {
        set: SetId::P4,
        ingress: picket_api::helper::IfName::new("br0"),
        src: Some(src),
        dst: dst.parse().unwrap(),
    }
}

/// Until the edge's `apply` gave the helper `br0`'s per-device sets: an entry for an interface
/// without its set is refused.
async fn br0_sets_ready(h: &helperkit::Helper) {
    assert!(
        wait_until(T, || h.b.st().sets.contains_key("picket4-br0")).await,
        "br0's per-device set"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeding_apply_and_answers_in_the_set_before_the_reply() {
    let h = helperkit::start();
    // Pre-seed in monitor mode so `picket4-br0` exists for the pre-seeded entry without
    // installing `PICKET-FWD` before the edge starts and applies its own `enforce` policy.
    let _: picket_api::helper::ApplyResponse = h
        .call(
            kind::APPLY,
            &serde_json::from_value::<picket_api::helper::ApplyRequest>(
                json!({"interfaces": [{"name": "br0", "mode": "monitor"}]}),
            )
            .unwrap(),
        )
        .await;
    assert!(
        !h.rules(WAN).iter().any(|x| x.contains("-i br0 -j PICKET-FWD")),
        "pre-seeding must not install PICKET-FWD before the edge starts: {:#?}",
        h.rules(WAN)
    );
    assert!(
        h.rules(WAN).iter().any(|x| x.contains("-i br0 -j PICKET-MON")),
        "pre-seeding should start in monitor mode: {:#?}",
        h.rules(WAN)
    );
    let r0: EnsureResponse = h
        .call(
            kind::ENSURE,
            &EnsureRequest {
                entries: vec![SetEntry {
                    set: "picket4".into(),
                    src: Some("10.0.0.9".parse().unwrap()),
                    dst: "1.2.3.4".parse().unwrap(),
                    timeout_s: 100,
                    ingress: picket_api::helper::IfName::new("br0"),
                }],
            },
        )
        .await;
    assert!(r0.ok, "{r0:?}");
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut cfg = config(&up, Some("enforce"));
    cfg["core"] = json!({"names": ["picket.home.arpa"], "addresses": ["198.51.100.9", "2001:db8::9"]});
    let id = core.set_config(&cfg);
    let r = start(&d, tuning(&d, h.path.clone())).await;
    live(&r, &id).await;
    // `apply` once the config is active: the jump sits above the Block All.
    assert!(
        wait_until(T, || {
            let rules = h.rules(WAN);
            rules.iter().any(|x| x.contains("-i br0 -j PICKET-FWD"))
                && !rules.iter().any(|x| x.contains("-i br0 -j PICKET-MON"))
        })
        .await,
        "{:#?}",
        h.rules(WAN)
    );
    assert!(
        r.edge.fw.live_exp(&key("10.0.0.9", "1.2.3.4")).is_some(),
        "seeded from the dump"
    );
    assert!(r.edge.fw.state.load().connected);
    // An allowed answer's address is in picket4 for the client before the reply leaves.
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(
        h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34"),
        "{:?}",
        h.members("picket4-br0")
    );
    let t = h
        .members("picket4-br0")
        .into_iter()
        .find(|(a, _, _)| *a == "127.0.0.1".parse::<IpAddr>().unwrap())
        .and_then(|(_, _, t)| t)
        .unwrap();
    assert!((400..=420).contains(&t), "client_ttl 300 + grace 120: {t}");
    // The record says it added the entry; a repeat finds it in the shadow map.
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "q"
            && l["qname"] == "www.example.com"
            && l["fw"]["added"] == 1)))
        .await
    );
    let _ = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert!(r.edge.fw.live_exp(&key("127.0.0.1", "93.184.216.34")).is_some());
    // Core's own name too: its address may be off the LAN.
    let m = udp_q(addr(&r), &Q::new("picket.home.arpa", 1)).await;
    assert_eq!(m.ips(), ["198.51.100.9".parse::<IpAddr>().unwrap()]);
    assert!(
        h.has("picket4-br0", Some("127.0.0.1"), "198.51.100.9"),
        "{:?}",
        h.members("picket4-br0")
    );
    // A heartbeat carries the helper's numbers.
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.iter().any(|hb| hb.fw.is_some()))).await,
        "fw in heartbeats"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reconcile_deletes_unknown_entries_and_a_recreated_set_is_refilled() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(&up, Some("enforce")));
    let r = start(&d, tuning(&d, h.path.clone())).await;
    live(&r, &id).await;
    br0_sets_ready(&h).await;
    let _ = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert!(h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34"));
    // An entry the edge never asked for: the reconcile deletes it and holds `fw_drift`.
    let _: EnsureResponse = h
        .call(
            kind::ENSURE,
            &EnsureRequest {
                entries: vec![SetEntry {
                    set: "picket4".into(),
                    src: Some("10.0.0.77".parse().unwrap()),
                    dst: "5.6.7.8".parse().unwrap(),
                    timeout_s: 3000,
                    ingress: picket_api::helper::IfName::new("br0"),
                }],
            },
        )
        .await;
    assert!(
        wait_until(T, || !h.has("picket4-br0", Some("10.0.0.77"), "5.6.7.8")).await,
        "the unknown entry is deleted"
    );
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "condition"
            && l["kind"] == "fw_drift"
            && l["change"] == "appeared")))
        .await
    );
    assert!(
        h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34"),
        "the edge's own entry stays"
    );
    // The set is destroyed behind the helper's back (a reboot-like loss): the helper recreates
    // it empty and reports it; the edge re-sends its live entries.
    h.b.destroy_behind_back("picket4-br0");
    assert!(
        wait_until(T, || h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34")).await,
        "refilled after rules_repaired"
    );
    assert!(
        wait_until(T, || core.with(|s| s
            .logs
            .iter()
            .any(|l| l["t"] == "event" && l["kind"] == "rules_repaired")))
        .await
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_without_the_helper_replaces_one_with_it_only_after_an_empty_apply() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(&up, Some("enforce")));
    let r = start(&d, tuning(&d, h.path.clone())).await;
    live(&r, &id).await;
    assert!(wait_until(T, || h.rules(WAN).iter().any(|x| x.contains("PICKET-FWD"))).await);
    let id2 = core.set_config(&config(&up, None));
    core.changed(&id2);
    live(&r, &id2).await;
    assert!(
        !h.rules(WAN).iter().any(|x| x.contains("PICKET")),
        "the jumps went before the config did: {:#?}",
        h.rules(WAN)
    );
    assert!(!r.edge.fw.needed());
    // Without the helper nothing is added.
    let _ = udp_q(addr(&r), &Q::new("other.example", 1)).await;
    assert!(!h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34"));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_helper_holds_its_condition_and_dns_keeps_answering() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(&up, Some("enforce")));
    let mut t = tuning(&d, d.run.join("nobody-listens.sock"));
    t.firewall.seed_wait = Duration::from_millis(200);
    let r = start(&d, t).await;
    live(&r, &id).await;
    let enforces = picket_api::edge_config::FwMode::Enforce;
    assert!(wait_until(T, || r.edge.fw.view().modes.get("br0") == Some(&enforces)).await);
    assert!(
        wait_until(T, || r.edge.conditions.is_set("helper_unreachable", None)).await,
        "helper_unreachable"
    );
    // The answer still goes out (after ack_wait), and the late ack is counted.
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(r.edge.metrics.snapshot().fw_ack_late >= 1);
    r.shutdown().await;
}

/// A helper answering `hello` with another protocol version (and everything else plainly).
fn mismatched_helper(path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{Frame, PROTO_VERSION};
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let l = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut io =
                    tokio_util::codec::Framed::new(sock, tokio_util::codec::LengthDelimitedCodec::new());
                while let Some(Ok(b)) = io.next().await {
                    let f: Frame = serde_json::from_slice(&b).unwrap();
                    let data = match f.kind.as_str() {
                        kind::HELLO => json!({"proto_version": PROTO_VERSION + 1, "rules_ok": true,
                                              "helper_version": "9.9.9"}),
                        kind::DUMP => json!({"entries": []}),
                        _ => json!({"ok": true, "rules_ok": true}),
                    };
                    let out = Frame {
                        kind: f.kind.clone(),
                        id: f.id,
                        data,
                    };
                    if io
                        .send(Bytes::from(serde_json::to_vec(&out).unwrap()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    })
}

fn state_json(d: &Dirs) -> Value {
    serde_json::from_slice(&std::fs::read(d.data.join("state.json")).unwrap()).unwrap()
}

/// #69: restarts with a stored config that needs the helper. A healthy helper is seeded at once
/// (the firewall tasks start before startup waits for the seed, so the 5 s `seed_wait` never
/// runs out). A helper speaking another protocol stops the start before any listener, session or
/// `ready_version`, its `helper_protocol_mismatch` event going to the spool; core gets it once a
/// compatible start drains the spool.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarts_seed_a_healthy_helper_at_once_and_refuse_an_incompatible_one() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(&up, Some("enforce")));
    let t = || {
        let t = tuning(&d, h.path.clone());
        assert_eq!(t.firewall.seed_wait, Duration::from_secs(5), "the default wait");
        t
    };
    let r = start(&d, t()).await;
    live(&r, &id).await;
    // The restarts below start from the stored config, which convergence writes just after the
    // config goes live.
    stored(&r).await;
    r.shutdown().await;

    // A healthy restart: seeded before `start` returns, well within the wait.
    let t0 = std::time::Instant::now();
    let r = start(&d, t()).await;
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(3), "start took {took:?}");
    assert!(r.edge.fw.state.load().connected, "seeded during start");
    live(&r, &id).await;
    r.shutdown().await;

    // An incompatible helper, with core refusing logs so the record must go through the spool.
    let bad = d.run.join("mismatched.sock");
    let _bad = mismatched_helper(&bad);
    core.with(|s| s.log_default = 503);
    let hellos = core.with(|s| s.hellos.len());
    let t0 = std::time::Instant::now();
    let e = try_start(&d, tuning(&d, bad.clone()))
        .await
        .err()
        .expect("start refused");
    let msg = format!("{e:#}");
    assert!(
        msg.contains("incompatible") && msg.contains("9.9.9 speaks protocol"),
        "{msg}"
    );
    assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
    assert!(state_json(&d)["ready_version"].is_null(), "{}", state_json(&d));
    assert_eq!(core.with(|s| s.hellos.len()), hellos, "no session was started");
    let spooled = walk(&d.data.join("spool"))
        .iter()
        .any(|p| std::fs::read(p).is_ok_and(|b| contains(&gunzip(&b), b"helper_protocol_mismatch")));
    assert!(spooled, "the event is in the spool");

    // A compatible start again: the spool drains and core stores the event.
    core.with(|s| s.log_default = 200);
    let r = start(&d, t()).await;
    live(&r, &id).await;
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "event"
            && l["kind"] == picket_api::logs::event_kind::HELPER_PROTOCOL_MISMATCH
            && l["helper_version"] == "9.9.9"
            && l["connection"].is_string())))
        .await,
        "the spooled event reaches core"
    );
    // Written just after the listeners are published (dns/listeners): wait for it as for the rest.
    assert!(
        wait_until(T, || state_json(&d)["ready_version"].as_str()
            == Some(picket_api::VERSION))
        .await,
        "{}",
        state_json(&d)
    );
    r.shutdown().await;
}

fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// A spool segment's records (gzip members), or the bytes as they are.
fn gunzip(b: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    match flate2::read::MultiGzDecoder::new(b).read_to_end(&mut out) {
        Ok(_) => out,
        Err(_) => b.to_vec(),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// [`config`] with `firewall.confirm_before_answer` on the profile (#133), and an upstream that
/// gives each name asked for its own address.
fn confirming(up: &FakeUpstream, destination: Option<&str>) -> Value {
    let mut cfg = config(up, destination);
    cfg["profiles"]["default"]["firewall"]["confirm_before_answer"] = json!(true);
    cfg
}

fn address_per_name() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| match (m.qtype, m.qname.as_str()) {
        (1, "full.example") | (1, "full.example.") => {
            Act::Answer(Ans::records(vec![a(&m.qname, "198.51.100.7", 300)]))
        }
        (1, _) => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
        _ => Act::Answer(Ans::records(vec![])),
    }
}

/// #133 against the real helper engine: a profile with `confirm_before_answer`, a client on an
/// enforcing interface. The answer leaves once its address is in the set; with the set full the
/// query fails whatever `on_full` says (here `reply_anyway`), with the cause in the reply, the
/// record, the counter and the heartbeat; with room again the retry answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirming_profile_fails_the_query_when_the_entry_cant_be_added() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(address_per_name()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // The test's client is 127.0.0.1: the interface it is on enforces.
    let id = core.set_config(&confirming(&up, Some("enforce")));
    let r = start(&d, tuning(&d, h.path.clone())).await;
    live(&r, &id).await;
    br0_sets_ready(&h).await;
    assert!(wait_until(T, || r.edge.fw.state.load().connected).await);
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!((m.rcode, m.ede()), (0, vec![]));
    assert!(h.has("picket4-br0", Some("127.0.0.1"), "93.184.216.34"));
    // No room for another entry.
    let room = |n: u32| h.b.st().sets.get_mut("picket4-br0").unwrap().maxelem = n;
    room(h.members("picket4-br0").len() as u32);
    let m = udp_q(addr(&r), &Q::new("full.example", 1)).await;
    assert_eq!(m.rcode, 2, "SERVFAIL, not an answer the client couldn't use");
    assert_eq!(m.ede(), vec![(0, "cause=fw_set_full".to_string())]);
    assert!(!h.has("picket4-br0", Some("127.0.0.1"), "198.51.100.7"));
    let snap = r.edge.metrics.snapshot();
    assert_eq!((snap.fw_servfail["set_full"], snap.fw_ack_late), (1, 0));
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "q"
            && l["qname"] == "full.example"
            && l["decision"] == "servfail"
            && l["fw"]["servfail"] == "set_full"
            && l["answers"] == json!(["198.51.100.7"]))))
        .await,
        "the record says why"
    );
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.iter().any(|hb| hb
            .metrics
            .fw_servfail
            .get("set_full")
            == Some(&1))))
        .await,
        "fw_servfail by cause in heartbeats"
    );
    // An entry already confirmed still answers without the helper.
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!(m.rcode, 0);
    // Room again: the retry is confirmed and answered.
    room(65_536);
    let m = udp_q(addr(&r), &Q::new("full.example", 1)).await;
    assert_eq!((m.rcode, m.ede()), (0, vec![]));
    assert!(h.has("picket4-br0", Some("127.0.0.1"), "198.51.100.7"));
    r.shutdown().await;
}

/// #133 with the helper away: a confirming profile's queries fail (EDE 14 *Not Ready*,
/// `fw_helper_unreachable`) where the client's interface enforces, and are answered as before
/// (after `ack_wait_ms`, counted late) where it only monitors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_helper_away_a_confirming_profile_fails_queries_only_where_the_firewall_enforces() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&confirming(&up, Some("enforce")));
    let mut t = tuning(&d, d.run.join("nobody-listens.sock"));
    t.firewall.seed_wait = Duration::from_millis(200);
    let r = start(&d, t).await;
    live(&r, &id).await;
    let enforces = picket_api::edge_config::FwMode::Enforce;
    assert!(wait_until(T, || r.edge.fw.view().modes.get("br0") == Some(&enforces)).await);
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!(m.rcode, 2);
    assert_eq!(m.ede(), vec![(14, "cause=fw_helper_unreachable".to_string())]);
    let snap = r.edge.metrics.snapshot();
    assert_eq!((snap.fw_servfail["helper_unreachable"], snap.fw_ack_late), (1, 0));
    // The same profile on an interface that only monitors: nothing there depends on the entry.
    let id2 = core.set_config(&confirming(&up, Some("monitor")));
    core.changed(&id2);
    live(&r, &id2).await;
    // The firewall takes a config's modes as the last step of its activation.
    let monitors = picket_api::edge_config::FwMode::Monitor;
    assert!(wait_until(T, || r.edge.fw.view().modes.get("br0") == Some(&monitors)).await);
    let m = udp_q(addr(&r), &Q::new("www.example.com", 1)).await;
    assert_eq!((m.rcode, m.ede()), (0, vec![]));
    let snap = r.edge.metrics.snapshot();
    assert_eq!(snap.fw_servfail["helper_unreachable"], 1);
    assert!(snap.fw_ack_late >= 1);
    r.shutdown().await;
}
