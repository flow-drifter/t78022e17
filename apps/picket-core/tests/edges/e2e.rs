//! The real edge foundation (`picket-edge`) against this core over real TLS: the check of the
//! edge↔core contract (api.md §1–§5). TOFU on core's side (the unknown key listed as pending,
//! then approved), the session (hello, welcome, heartbeats), convergence on the config object
//! (fetch, `changed` after an edit, `versions` showing it active), requests applied and
//! acknowledged, and log shipping with answers carried ahead of their records.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use common::edge::{Dirs, dirs, eventually};
use common::real_edge::tuning;
use jiff::Timestamp;
use picket_api::logs::Decision;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_edge::service::{self, Options};
use rusqlite::OptionalExtension;
use serde_json::json;

fn sample_q(qname: &str) -> picket_api::logs::QueryRecord {
    let r: picket_api::logs::LogRecord = serde_json::from_value(json!({
        "t": "q", "ts": "2026-11-13T10:22:01.123456Z", "boot": "x", "seq": 0,
        "listener": "lan-dns", "proto": "doh", "source_addr": "192.168.1.140", "qname": qname, "qtype": "A",
        "rcode": "NOERROR", "decision": "allow"
    }))
    .unwrap();
    match r {
        picket_api::logs::LogRecord::Query(q) => *q,
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_edge_converges_reports_and_ships_logs() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // The edge is tuned to heartbeat every 300 ms: core stores each (one per 20 s otherwise).
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let d = dirs();
    std::fs::create_dir_all(d.config.parent().unwrap()).unwrap();
    std::fs::write(
        &d.config,
        serde_json::to_vec_pretty(&json!({
            "core_url": format!("https://127.0.0.1:{}", c.info.edge.port()),
            "core_key": c.info.fingerprint,
            "updates_enabled": false,
        }))
        .unwrap(),
    )
    .unwrap();
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    let fp = edge.identity.fingerprint.clone();

    // TOFU on core's side: the unknown key is listed as pending; the admin approves it.
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await,
        "the edge's key shows up as waiting for approval"
    );
    // Core answers the unapproved key with a 403, so the edge says it waits for approval.
    assert!(
        eventually(|| async { edge.session.load().state == picket_edge::edge::CoreState::NotApproved }).await,
        "the edge shows that it waits for approval"
    );
    let out = picket_core::edges::approve_pending(
        &c.state.config,
        &fp,
        picket_core::config::model::EdgeDef {
            name: "ucg".into(),
            ..Default::default()
        },
        Actor::cli(),
    )
    .await
    .unwrap();
    let id = out.id.clone();

    // The session comes up: welcome names the edge; core holds its hello.
    assert!(
        eventually(|| async {
            edge.session.load().state == picket_edge::edge::CoreState::Connected
                && c.state.edges.hub.session(&id).is_some()
        })
        .await,
        "session up"
    );
    assert_eq!(edge.session.load().edge_id.as_deref(), Some(id.as_str()));
    assert_eq!(edge.session.load().edge_name.as_deref(), Some("ucg"));
    assert_eq!(
        c.state.edges.hub.live(&id).hello.unwrap().edge_version,
        picket_api::VERSION
    );

    // Convergence: the edge activates the object core publishes, and its heartbeats show it.
    let published = || c.state.edges.publisher.current(&id).map(|p| p.id.clone());
    assert!(
        eventually(|| async { published().is_some() && edge.active().object_id == published() }).await,
        "the edge runs core's config object"
    );
    assert!(
        eventually(|| async {
            picket_core::edges::status::view(&c.state, &id)
                .await
                .unwrap()
                .named
                .iter()
                .any(|n| n.kind == "config" && n.active_at.is_some())
        })
        .await,
        "a heartbeat's versions show the config active: {:?} / {:?}",
        picket_core::edges::status::view(&c.state, &id)
            .await
            .unwrap()
            .named,
        c.state
            .db
            .read(|db| {
                let mut st =
                    db.prepare("SELECT kind, detail_json FROM edge_events ORDER BY at DESC LIMIT 10")?;
                let v = st
                    .query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(v)
            })
            .await
            .unwrap()
    );

    // A config edit → `changed` → the edge fetches and activates the new object. First the
    // startup builds settle (their heads publish objects of their own, late on a loaded machine),
    // and the edge runs what core names then.
    common::settled(&c).await;
    assert!(
        eventually(|| async { published().is_some() && edge.active().object_id == published() }).await,
        "the edge runs core's config object once the startup builds are in"
    );
    let before = published().unwrap();
    c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(json!({"id": "office", "name": "Office"})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            let p = published();
            p.is_some() && p.as_deref() != Some(before.as_str()) && edge.active().object_id == p
        })
        .await,
        "the edge converges on the edited config"
    );
    assert!(
        edge.active()
            .config
            .as_ref()
            .unwrap()
            .profiles
            .contains_key("office")
    );

    // A flush request: applied by the edge, acknowledged in its heartbeats.
    let rid = picket_core::edges::requests::flush(&c.state, &id, None)
        .await
        .unwrap();
    assert!(
        eventually(|| async {
            picket_core::edges::status::view(&c.state, &id)
                .await
                .unwrap()
                .requests
                .iter()
                .any(|q| q.kind == "flush_dns" && q.request_id == rid && !q.pending)
        })
        .await,
        "the flush is applied and acknowledged"
    );

    // Logs: a query with its upstream answer, and an event; stored once, answer by id.
    let ans = picket_edge::logs::Answer::new(bytes::Bytes::from_static(b"\x12\x34\x81\x80scrubbed-answer"))
        .unwrap();
    let mut q = sample_q("example.com");
    q.decision = Decision::Allow;
    for _ in 0..3 {
        edge.logs.emit_query(
            q.clone(),
            picket_edge::logs::AnswerSlot::Attached(Arc::clone(&ans)),
        );
    }
    edge.logs
        .event("panic", picket_edge::logs::fields(&[("task", json!("test"))]));
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let count = |sql: &'static str| {
        let store = store.clone();
        let edge_id = id.clone();
        move || {
            let mut n = 0i64;
            for (_, path) in store.list().unwrap() {
                let conn = rusqlite::Connection::open(path).unwrap();
                n += conn
                    .query_row(sql, [&edge_id], |r| r.get::<_, i64>(0))
                    .unwrap_or(0);
            }
            n
        }
    };
    let events = count("SELECT count(*) FROM events WHERE edge_id = ?1");
    assert!(
        eventually(|| async { events() == 3 }).await,
        "three query records stored"
    );
    let with_answer = count(
        "SELECT count(*) FROM events WHERE edge_id = ?1 AND answer_missing = 0 AND answer_id IS NOT NULL",
    );
    assert_eq!(with_answer(), 3, "the answer travelled ahead of its records");
    let answers = count("SELECT count(*) FROM answers WHERE ?1 IS NOT NULL");
    assert_eq!(answers(), 1, "stored once by id");
    assert!(
        eventually(|| async {
            c.state
                .alerts
                .get_by_key(&format!("edge_panic:{id}"))
                .await
                .unwrap()
                .is_some()
        })
        .await,
        "the panic event raised edge_panic"
    );
    // The boot that logged them is the hello's (release known).
    let boot = edge.boot.clone();
    let id2 = id.clone();
    let version: Option<String> = c
        .state
        .db
        .read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT edge_version FROM edge_boots WHERE edge_id = ?1 AND boot = ?2",
                [&id2, &boot],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(version.as_deref(), Some(picket_api::VERSION));
    // Heartbeats reached metrics.db.
    let mdb = c.state.metrics_db.clone();
    let id3 = id.clone();
    let samples: i64 = mdb
        .read(move |conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) FROM samples WHERE edge_id = ?1",
                [id3],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(samples > 0);

    // Replacing the key refuses the old one from then on (api.md §1 Key change).
    let mut body = serde_json::to_value(
        c.state
            .config
            .model_of(EntityKind::Edge)
            .await
            .unwrap()
            .edges
            .get(&id)
            .cloned()
            .unwrap(),
    )
    .unwrap();
    body["key"] = json!(picket_api::ids::fingerprint_spki(b"another key"));
    c.state
        .config
        .apply(EntityKind::Edge, Op::Update(id.clone(), body), Actor::cli(), None)
        .await
        .unwrap();
    assert!(
        eventually(|| async { c.state.edges.hub.session(&id).is_none() }).await,
        "the old key's session is closed"
    );
    r.shutdown().await;
}

/// A DNS query for `name` (type A) with an OPT record, as UDP bytes.
fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    // OPT: root name, type 41, UDP 1232, no extended rcode, DO=0, no options.
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    q
}

/// Skips a (possibly compressed) name at `i`.
fn skip_name(m: &[u8], mut i: usize) -> usize {
    while i < m.len() {
        let l = m[i] as usize;
        if l == 0 {
            return i + 1;
        }
        if l & 0xc0 == 0xc0 {
            return i + 2;
        }
        i += 1 + l;
    }
    i
}

/// The EDE info codes in a response's OPT record.
fn ede_codes(m: &[u8]) -> Vec<u16> {
    let n = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]) as usize;
    let (qd, an, ns, ar) = (n(4), n(6), n(8), n(10));
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i) + 4;
    }
    for _ in 0..an + ns {
        i = skip_name(m, i);
        i += 10 + n(i + 8);
    }
    let mut out = Vec::new();
    for _ in 0..ar {
        i = skip_name(m, i);
        let (t, len) = (n(i), n(i + 8));
        let rdata = i + 10;
        if t == 41 {
            let mut j = rdata;
            while j + 4 <= rdata + len {
                let (code, olen) = (n(j), n(j + 2));
                if code == 15 && olen >= 2 {
                    out.push(n(j + 4) as u16);
                }
                j += 4 + olen;
            }
        }
        i = rdata + len;
    }
    out
}

/// True when the edge's listener at `addr` blocks `name`: an answer with EDE 15 (Blocked).
async fn blocked(addr: std::net::SocketAddr, name: &str) -> bool {
    common::edge::udp(addr, &dns_query(0x4242, name))
        .await
        .is_some_and(|r| ede_codes(&r).contains(&15))
}

/// Starts the real edge in `d` against `c` and approves it. Returns it with its id.
async fn approved(c: &common::Core, d: &Dirs) -> (service::Running, String) {
    common::real_edge::start_real(c, &d.config, &d.data, &d.run, tuning(d)).await
}

/// Bundles end to end (build-and-test.md §5 "Bundles"; bundles.md §7, edge.md §13): core builds
/// `block-common` from a manual feed and names its head in the edge's config object; the real
/// edge downloads the head and its blobs, verifies and activates them, reports them active, and
/// its DNS listener blocks the name; a second version reaches it as a delta and blocks the new
/// name too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_edge_activates_a_bundle_and_blocks_a_name() {
    use common::bundles::{build, save};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h1 = build(&c, "block-common").await.unwrap();
    let d = dirs();
    let (r, id) = approved(&c, &d).await;
    let edge = Arc::clone(&r.edge);
    let runs_head = |edge: &Arc<picket_edge::edge::Edge>, h: &str| {
        let short = picket_api::ids::short_id(h).to_owned();
        edge.active().versions.as_ref().is_some_and(|v| {
            v.bundles.get("block-common") == Some(&picket_api::logs::BundleVersion::Plain(short))
        })
    };
    assert!(
        eventually_long(|| async {
            runs_head(&edge, &h1) && !edge.dns.listeners.local_addrs("dns").is_empty()
        })
        .await,
        "the edge runs block-common {h1} with its listener up: versions {:?}",
        edge.active().versions
    );
    let _controller = common::real_edge::assign_simulated(&c, &edge, &id, "default").await;
    let addr = edge.dns.listeners.local_addrs("dns")[0];
    assert!(
        blocked(addr, "blocked.example").await,
        "blocked through the edge's listener"
    );
    assert!(
        blocked(addr, "sub.blocked.example").await,
        "||d^ covers subdomains"
    );
    // Core sees the head active in the edge's heartbeats.
    assert!(
        eventually_long(|| async {
            picket_core::edges::status::view(&c.state, &id)
                .await
                .unwrap()
                .named
                .iter()
                .any(|n| n.kind == "bundle" && n.target == "block-common" && n.active_at.is_some())
        })
        .await
    );
    // A second version: a delta on the same base.
    save(&c, "manual-block", "||blocked.example^\n||second.example^\n").await;
    let h2 = build(&c, "block-common").await.unwrap();
    assert_ne!(h1, h2);
    assert!(
        eventually_long(|| async { runs_head(&edge, &h2) }).await,
        "the edge runs block-common {h2}: versions {:?}",
        edge.active().versions
    );
    assert!(blocked(addr, "second.example").await, "the delta's key blocks");
    assert!(blocked(addr, "blocked.example").await);
    // The console's proxy test asks the connected edge too.
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let px = json!({"id": "px", "name": "px", "protocol": "http", "address": proxy.local_addr().unwrap().to_string(),
        "reachable_from": {"core": false, "edges": [id]}});
    let ui = |path: &str| common::feeds::ui(&c, http::Method::POST, path);
    assert!(
        ui("/proxies")
            .json(&px)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let v: serde_json::Value = ui("/proxies/px/test").send().await.unwrap().json().await.unwrap();
    let sender = v["senders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sender"] == id.as_str());
    assert_eq!(sender.unwrap()["state"], "reachable", "{v}");
    r.shutdown().await;
}

/// A network moved to a profile its edge doesn't have yet, because that profile's list doesn't fit
/// the edge's budget: DNS follows the assignment before the move until the profile arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_network_keeps_its_dns_while_the_edges_config_is_held() {
    use common::bundles::{build, get, put_entity, resize_bundle, save};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    build(&c, "block-common").await.unwrap();
    let d = dirs();
    let (r, id) = approved(&c, &d).await;
    let edge = Arc::clone(&r.edge);
    assert!(eventually_long(|| async { !edge.dns.listeners.local_addrs("dns").is_empty() }).await);
    let _controller = common::real_edge::assign_simulated(&c, &edge, &id, "default").await;
    let addr = edge.dns.listeners.local_addrs("dns")[0];
    assert!(eventually_long(|| async { blocked(addr, "blocked.example").await }).await);

    // The new profile needs a list over the edge's budget, so core holds the edge's config.
    common::bundles::manual_feed(&c, "large", json!({})).await;
    save(&c, "large", "||late.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "large",
        json!({"id": "large", "name": "large", "feeds": [{"feed": "large"}]}),
    )
    .await;
    let head = build(&c, "large").await.unwrap();
    resize_bundle(&c, &head, 1 << 40).await;
    put_entity(
        &c,
        "profiles",
        "late",
        json!({"id": "late", "name": "late", "block": ["large"]}),
    )
    .await;
    let (_, bindings) = get(&c, "/unifi/bindings").await;
    let (_, status) = get(&c, "/unifi/status").await;
    let binding = json!({"id": bindings[0]["id"], "edge": id, "profile": "late",
        "object": bindings[0]["object"], "generation": status["edges"][0]["controller"]["generation"]});
    let change = json!({"upsert": [binding]});
    let (_, preview) =
        common::unifi::send_ui(&c, reqwest::Method::POST, "/unifi/preview", Some(change.clone())).await;
    let token = preview["edges"][0]["token"].as_str().unwrap();
    let (st, v) = common::unifi::send_ui(
        &c,
        reqwest::Method::POST,
        &format!("/unifi/bindings?token={token}"),
        Some(change),
    )
    .await;
    assert!(st.is_success(), "{v}");
    c.state.edges.publisher.render(&c.state, None).await.unwrap();

    // The edge has applied what core sends since the move, and still follows the old assignment.
    let rid = picket_core::edges::requests::flush(&c.state, &id, None)
        .await
        .unwrap();
    assert!(
        eventually_long(|| async {
            let view = picket_core::edges::status::view(&c.state, &id).await.unwrap();
            view.requests
                .iter()
                .any(|q| q.kind == "flush_dns" && q.request_id == rid && !q.pending)
        })
        .await
    );
    assert!(
        blocked(addr, "blocked.example").await,
        "by the old profile's list"
    );
    assert!(!blocked(addr, "late.example").await);

    // Once the list fits, the config and the move arrive.
    resize_bundle(&c, &head, 1).await;
    c.state.edges.publisher.trigger(None);
    assert!(
        eventually_long(|| async { blocked(addr, "late.example").await }).await,
        "by the new profile's list"
    );
    r.shutdown().await;
}

/// The console gets another address, and then the first one again: DNS answers all the while, and no
/// network has to be confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_goes_on_while_the_consoles_address_changes() {
    use common::bundles::{build, save};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    build(&c, "block-common").await.unwrap();
    let d = dirs();
    let (r, id) = approved(&c, &d).await;
    let edge = Arc::clone(&r.edge);
    assert!(eventually_long(|| async { !edge.dns.listeners.local_addrs("dns").is_empty() }).await);
    let console = common::real_edge::assign_simulated(&c, &edge, &id, "default").await;
    let addr = edge.dns.listeners.local_addrs("dns")[0];
    assert!(eventually_long(|| async { blocked(addr, "blocked.example").await }).await);
    let path = format!("/unifi/controllers/{id}");
    let (_, before) = common::bundles::get(&c, &path).await;

    let asked = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    let clients = async {
        let every = Duration::from_millis(20);
        let mut pace = common::wait::Retry::new(Duration::from_secs(600), every, every);
        while !done.load(SeqCst) {
            assert!(blocked(addr, "blocked.example").await, "DNS stopped");
            asked.fetch_add(1, SeqCst);
            assert!(pace.again().await);
        }
    };
    let first = console.url();
    let second = first.replace("127.0.0.1", "localhost");
    assert_ne!(first, second);
    let change = async {
        for url in [&second, &first] {
            let body = json!({"url": url, "api_key_secret": before["api_key_secret"],
                "pin_sha256": before["pin_sha256"]});
            let (st, v) = common::unifi::send_ui(&c, reqwest::Method::PUT, &path, Some(body)).await;
            assert!(st.is_success(), "{v}");
            assert_eq!(v["generation"], before["generation"]);
            // Core has judged a read of the edge at the new address.
            let proven = || async {
                let a = edge.controller.requests().authority.clone();
                a.is_some_and(|a| {
                    a.url == *url && Some(a.generation.as_str()) == before["generation"].as_str()
                })
            };
            assert!(eventually_long(proven).await, "{url} isn't proven");
            let now = asked.load(SeqCst);
            assert!(eventually_long(|| async { asked.load(SeqCst) > now }).await);
        }
        done.store(true, SeqCst);
    };
    tokio::join!(clients, change);
    let (_, bindings) = common::bundles::get(&c, "/unifi/bindings").await;
    assert_eq!(bindings[0]["state"], "active", "{bindings}");
    r.shutdown().await;
}

/// UniFi Network is updated from 10 to 11, which gives the site and its networks new ids, and goes back to 10.
/// DNS answers all the while; the profile, the destination access and the assignment, which the temporary allows
/// hang on, stay as they are (#2847).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_goes_on_while_unifi_gives_everything_new_ids() {
    use common::bundles::{build, get, save};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    save(&c, "manual-block", "||blocked.example^\n||allowed.example^\n").await;
    build(&c, "block-common").await.unwrap();
    let (_, mut profile) = get(&c, "/profiles/default").await;
    profile["temporary_allows"]["self_service"] = json!(true);
    let path = "/profiles/default";
    let (st, v) = common::unifi::send_ui(&c, reqwest::Method::PUT, path, Some(profile)).await;
    assert!(st.is_success(), "{v}");
    let d = dirs();
    // Reads as soon as it is asked to.
    let mut t = tuning(&d);
    t.controller.min_gap = Duration::from_millis(50);
    t.controller.retry = Duration::from_millis(50);
    let (r, id) = common::real_edge::start_real(&c, &d.config, &d.data, &d.run, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(eventually_long(|| async { !edge.dns.listeners.local_addrs("dns").is_empty() }).await);
    let console = common::real_edge::assign_simulated(&c, &edge, &id, "default").await;
    let (_, before) = get(&c, &format!("/unifi/controllers/{id}")).await;
    // The simulated LAN is a routed network, which can't have a destination access.
    let network = "00000000a1b2c3d4e5f60719";
    console.with(|s| {
        s.sites[0]
            .networks
            .push(json!({"_id": network, "name": "Office", "purpose": "corporate",
            "enabled": true, "vlan": "20", "vlan_enabled": true, "ip_subnet": "192.168.20.1/24"}));
    });
    edge.controller.hint();
    let listed = || async {
        let (_, v) = get(&c, "/unifi/network-policies").await;
        v.as_array().unwrap().iter().any(|n| n["network"] == network)
    };
    assert!(eventually_long(listed).await);
    let policy = json!({"network": network, "destination": "enforce"});
    let put = json!({"edge": id, "generation": before["generation"], "base": {"network": network}, "policy": policy});
    let (st, v) =
        common::unifi::send_ui(&c, reqwest::Method::PUT, "/unifi/network-policies", Some(put)).await;
    assert!(st.is_success(), "{v}");
    let addr = edge.dns.listeners.local_addrs("dns")[0];
    assert!(eventually_long(|| async { blocked(addr, "blocked.example").await }).await);
    // An open allow of the asking device.
    let now = Timestamp::now(); // flaky-ok: the edge under test ends an allow by the real clock
    let allow = picket_edge::allows::StoredAllow {
        allow_id: "a-1".into(),
        kind: picket_api::logs::AllowKind::Dns,
        device: "02:00:00:00:00:01".into(),
        device_name: None,
        source_addr: "127.0.0.1".into(),
        target: "allowed.example".into(),
        subdomains: None,
        block_id: None,
        profile: Some("default".into()),
        block_time: None,
        block_ttl: None,
        addresses: vec![],
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_hours(1),
        extra: Default::default(),
    };
    assert!(blocked(addr, "allowed.example").await);
    edge.allows.upsert(allow).unwrap();
    let assignment = || edge.assignment.held().map(|h| h.assignment.clone());
    let two = || async { assignment().is_some_and(|a| a.networks.len() == 2) };
    assert!(eventually_long(two).await);
    let held = assignment();

    let status = || async {
        let (_, v) = get(&c, "/unifi/status").await;
        v["edges"][0].clone()
    };
    // The edge reads the controller again, and core has what it found.
    let read_shows = |want: &'static str| {
        let (status, edge) = (&status, &edge);
        async move {
            let before = status().await["last_read"]["read_id"].clone();
            let shown = || async {
                edge.controller.hint();
                let s = status().await;
                let read = &s["last_read"];
                read["read_id"] != before && read["error"]["code"].as_str().unwrap_or("complete") == want
            };
            assert!(
                eventually_long(shown).await,
                "no read is {want}: {}",
                status().await
            );
        }
    };
    let asked = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    let clients = async {
        let every = Duration::from_millis(20);
        let mut pace = common::wait::Retry::new(Duration::from_secs(600), every, every);
        while !done.load(SeqCst) {
            assert!(blocked(addr, "blocked.example").await, "DNS stopped");
            let answer = common::edge::udp(addr, &dns_query(0x4243, "allowed.example")).await;
            let lifted = answer
                .as_ref()
                .is_some_and(|a| a[3] & 0xf != 5 && !ede_codes(a).contains(&15));
            assert!(
                lifted,
                "the allow ended: {:?} {:?}",
                edge.allows.list(),
                answer.map(|a| (a[3] & 0xf, ede_codes(&a)))
            );
            asked.fetch_add(1, SeqCst);
            assert!(pace.again().await);
        }
    };
    let gateway = |up: bool| console.with(|s| s.sites[0].devices[0]["state"] = u8::from(up).into());
    let unchanged = || async {
        let now = asked.load(SeqCst);
        assert!(eventually_long(|| async { asked.load(SeqCst) > now }).await);
        assert_eq!(assignment(), held);
        let (_, controller) = get(&c, &format!("/unifi/controllers/{id}")).await;
        assert_eq!(controller["generation"], before["generation"]);
        let (_, bindings) = get(&c, "/unifi/bindings").await;
        assert_eq!(
            (bindings[0]["state"].as_str(), &bindings[1]),
            (Some("active"), &json!(null))
        );
        let (_, policies) = get(&c, "/unifi/network-policies").await;
        let policies = policies.as_array().unwrap();
        assert_eq!(policies.len(), 2, "{policies:?}");
        let office = policies.iter().find(|p| p["network"] == network).unwrap();
        assert_eq!(office["policy"]["destination"], "enforce");
        assert_eq!(office["suspended"], json!(null), "{office}");
        let (_, alerts) = get(&c, "/alerts?kind=unifi_profiles_lost").await;
        assert_eq!(alerts["items"], json!([]));
    };
    let update = async {
        // The application restarts, then its first answers come before it has seen the gateway.
        console.with(|s| s.fail.insert("/api/self/sites".into(), 503));
        read_shows("http_503").await;
        unchanged().await;
        console.with(|s| {
            s.sites[0].to_network_11();
            s.fail.clear();
        });
        gateway(false);
        read_shows("console_unproven").await;
        unchanged().await;
        // No old ids either: core can't tell the console, and the edge holds the reason until a read does.
        let held = || async {
            edge.conditions
                .is_set("unifi_controller", Some("console_unproven"))
        };
        assert!(eventually_long(held).await);
        let (site, networks) = console.with(|s| {
            let networks = s.sites[0].networks.clone();
            for n in &mut s.sites[0].networks {
                n.as_object_mut().unwrap().remove("legacy_id");
            }
            (s.sites[0].legacy_id.replace(String::new()), networks)
        });
        // The first of the two may have begun before.
        read_shows("console_unproven").await;
        read_shows("console_unproven").await;
        unchanged().await;
        assert!(held().await);
        // A read lacks the site's old id, but has those of the networks.
        console.with(|s| s.sites[0].networks = networks);
        gateway(true);
        read_shows("inconsistent").await;
        unchanged().await;
        console.with(|s| s.sites[0].legacy_id = site);
        read_shows("complete").await;
        assert_eq!(status().await["site"]["id"], "00000000a1b2c3d4e5f60700");
        unchanged().await;
        // UniFi shows its gateway as offline for a while, as during the gateway's own update: known ids hold on.
        gateway(false);
        read_shows("complete").await;
        unchanged().await;
        gateway(true);
        // A later version that no longer names the old ids.
        console.with(|s| {
            s.sites[0].legacy_id = Some(String::new());
            for n in &mut s.sites[0].networks {
                n.as_object_mut().unwrap().remove("legacy_id");
            }
        });
        read_shows("complete").await;
        unchanged().await;
        console.with(|s| {
            s.sites[0].legacy_id = Some("00000000a1b2c3d4e5f60700".into());
            s.sites[0].to_network_10();
        });
        read_shows("complete").await;
        unchanged().await;
        done.store(true, SeqCst);
    };
    tokio::join!(clients, update);
    r.shutdown().await;
}

/// While core's disk has too little free space, a real edge spools its logs; once there is room, core
/// gets each of them once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_edge_keeps_its_logs_while_cores_disk_is_nearly_full() {
    let opts = picket_core::run::StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        disk_space: common::test_disk,
        ..Default::default()
    };
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await;
    let d = dirs();
    let (r, id) = approved(&c, &d).await;
    common::set_free(c.dir.path(), 0);
    let emit = |i: u32| {
        let q = sample_q(&format!("n{i}.example"));
        r.edge.logs.emit_query(q, picket_edge::logs::AnswerSlot::None);
    };
    let spooled = || r.edge.log_control.status.load().spool_bytes;
    (0..20).for_each(emit);
    assert!(eventually_long(|| async { spooled() > 0 }).await, "it spools");
    (20..40).for_each(emit);
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    assert!(store.list().unwrap().is_empty(), "core took none");

    common::set_free(c.dir.path(), picket_core::logs::room::RESERVE);
    let stored = || {
        let mut names = Vec::new();
        for (hour, _) in store.list().unwrap() {
            // None while core is making it.
            let Some(part) = store.open(&hour, false).unwrap() else {
                continue;
            };
            let mut st = part
                .conn
                .prepare("SELECT qname FROM events WHERE edge_id = ?1 AND qname LIKE 'n%.example'")
                .unwrap();
            let rows = st.query_map([&id], |r| r.get::<_, String>(0)).unwrap();
            names.extend(rows.map(Result::unwrap));
        }
        names.sort_unstable();
        names
    };
    let mut want: Vec<String> = (0..40).map(|i| format!("n{i}.example")).collect();
    want.sort_unstable();
    assert!(
        eventually_long(|| async { stored() == want }).await,
        "{:?}",
        stored()
    );
    assert!(
        eventually_long(|| async { spooled() == 0 }).await,
        "it is empty again"
    );
    r.shutdown().await;
}

/// [`eventually`] with room for builds and activations on a slow shared machine.
async fn eventually_long<F, Fut>(f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    common::wait::poll_within(Duration::from_secs(120), f).await
}

/// With the real edge: an allow the extension creates is committed to the edge's allow store as
/// the bypass API commits it (`AllowsStore::commit`, `via: extension`, edge.md §12), shipped as an
/// `allow` record through the edge's spool, and kept in core's temporary-allow history; it raises
/// no alert (issue 79).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_the_extension_creates_on_the_real_edge_reaches_the_history() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let d = dirs();
    let (r, id) = approved(&c, &d).await;
    let edge = Arc::clone(&r.edge);
    let now = Timestamp::now();
    let allow = picket_edge::allows::StoredAllow {
        allow_id: "a-ext-1".into(),
        kind: picket_api::logs::AllowKind::Dns,
        device: "aa:bb:cc:dd:ee:02".into(),
        device_name: Some("emma-tablet".into()),
        source_addr: "192.168.1.140".into(),
        target: "videos.example.org".into(),
        subdomains: Some(false),
        block_id: Some("b-42".into()),
        profile: Some("kids".into()),
        block_time: Some(now),
        block_ttl: Some(300),
        addresses: vec![],
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(30),
        extra: Default::default(),
    };
    let allows = Arc::clone(&edge.allows);
    tokio::task::spawn_blocking(move || {
        allows.commit(
            &[(allow, picket_api::logs::AllowAction::Created)],
            &[],
            picket_api::logs::AllowAction::Revoked,
            "extension",
        )
    })
    .await
    .unwrap()
    .unwrap();
    let row = || {
        let (db, id) = (c.state.db.clone(), id.clone());
        async move {
            db.read(move |conn| {
                Ok::<_, anyhow::Error>(
                    conn.query_row(
                        "SELECT target, device, created_at IS NOT NULL FROM temp_allows WHERE edge_id = ?1 AND allow_id = 'a-ext-1'",
                        [id],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)),
                    )
                    .optional()?,
                )
            })
            .await
            .unwrap()
        }
    };
    assert!(
        eventually_long(|| async { row().await.is_some() }).await,
        "the shipped allow record reached the history"
    );
    assert_eq!(
        row().await,
        Some(("videos.example.org".into(), "emma-tablet".into(), true))
    );
    let security = c
        .state
        .db
        .read(|conn| {
            Ok::<_, anyhow::Error>(conn.query_row(
                "SELECT count(*) FROM alerts WHERE type = 'security'",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(security, 0, "an allow raises no alert");
    r.shutdown().await;
}
