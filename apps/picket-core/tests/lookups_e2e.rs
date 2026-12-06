//! The real picket-edge against this core: core publishes a provider's verdict set (a base, then
//! a delta), names it in the edge's config object, and the edge activates it and answers from it
//! (core.md §7; edge.md §10, §13; providers.md §4 "Verdict cache"; bundles.md §4–§5).

use crate::common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::edge::eventually;
use jiff::Timestamp;
use picket_bundle::verdict::VerdictKind;
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_core::lookups::store::{Incoming, ProviderView};
use picket_edge::service::{self, Options, Tuning};
use picket_lookup::{Source, StoredVerdict, SyncRequest, SyncResult};
use serde_json::json;

struct Dirs {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    run: PathBuf,
    result: PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    Dirs {
        config: root.join("dev/edge.json"),
        data: root.join("dev/edge"),
        run: root.join("dev/run"),
        result: root.join("bin/update-result.json"),
        _tmp: tmp,
    }
}

fn tuning(d: &Dirs) -> Tuning {
    let mut t = Tuning {
        platform: Some(picket_edge::paths::HostPlatform::Debian),
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.result.clone()),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        import_every: Duration::from_millis(200),
        ..Default::default()
    };
    t.session.heartbeat = Duration::from_millis(300);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t
}

/// Records a verdict straight into core's store, as a log batch would.
async fn record(c: &common::Core, name: &str, v: VerdictKind) {
    let model = c.state.config.model().await.unwrap();
    let p = model.lookup_providers["q9"].clone();
    let name = name.to_string();
    c.state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let now = Timestamp::now();
            picket_core::lookups::store::record(
                &tx,
                &ProviderView {
                    id: "q9",
                    generation: &p.cache_generation,
                    cache: &p.settings.cache,
                },
                &Incoming {
                    name: &name,
                    verdict: v,
                    score: Some(9.5),
                    reason: Some("risk >= 7"),
                    detail: None,
                    obtained_at: now,
                    generation: &p.cache_generation,
                    source: picket_core::lookups::store::Source::Core,
                },
                &picket_core::lookups::store::RecordClock {
                    now,
                    block_cutoff: Some(now - jiff::SignedDuration::from_hours(72)),
                    synced: true,
                },
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// A lookup on the edge: the RAM tier, then the verdict set, then (with `call`) the provider. A
/// cache-only one (`call: false`) returns only a live Block, else a miss (edge.md §10).
async fn lookup(edge: &picket_edge::edge::Edge, name: &str, call: bool) -> SyncResult {
    let client = edge.dns.lookups.get("q9").expect("the edge's client for q9");
    client
        .lookup_sync(SyncRequest {
            name,
            deadline: tokio::time::Instant::now() + Duration::from_secs(2),
            call,
            tag: None,
        })
        .await
        .result
}

async fn ask(edge: &picket_edge::edge::Edge, name: &str) -> SyncResult {
    lookup(edge, name, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_edge_activates_a_published_verdict_set_and_answers_from_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // Verdict sets wait for a synchronised clock (README §2 Clocks).
    c.state.clock.pin(true);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "q9", "name": "Q9", "module": "http_json",
                "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(
                json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        eventually(|| async { c.state.lookups.model().profiles.contains_key("kids") }).await,
        "the lookups runtime sees the profile"
    );
    record(&c, "bad.example.org", VerdictKind::Block).await;
    record(&c, "good.example.org", VerdictKind::Clean).await;
    // Core publishes on its own (a base for the new `before_answer` provider, then deltas); this makes the
    // first base hold both verdicts at once.
    picket_core::lookups::verdict_sets::rebuild_base(&c.state, "q9")
        .await
        .unwrap();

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
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await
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

    // The edge activates the head its config names (core's current one), and reports it in `have`.
    let current = || {
        let st = c.state.clone();
        async move {
            st.db
                .read(|db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
                        [],
                        |r| r.get::<_, String>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    let active_current = || {
        let st = c.state.clone();
        let id = id.clone();
        async move {
            let head = st
                .db
                .read(|db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT head_id FROM verdict_set_state WHERE provider_id = 'q9'",
                        [],
                        |r| r.get::<_, String>(0),
                    )?)
                })
                .await
                .unwrap();
            st.edges
                .hub
                .live(&id)
                .have
                .verdict_sets
                .get("q9")
                .and_then(|l| l.first().cloned())
                == Some(head)
        }
    };
    let mut ok = false;
    for _ in 0..3 {
        if eventually(active_current).await {
            ok = true;
            break;
        }
    }
    assert!(
        ok,
        "the edge activates the verdict set: {:?} / {}",
        c.state.edges.hub.live(&id).have,
        current().await
    );
    match ask(&edge, "bad.example.org").await {
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { reason, .. },
            source: Source::Set,
            obtained_at: Some(_),
            ..
        } => assert_eq!(&*reason, "risk >= 7"),
        other => panic!("bad.example.org from the set: {other:?}"),
    }
    // A Clean comes from the set too, with no call to the provider.
    assert!(matches!(
        lookup(&edge, "good.example.org", true).await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Clean,
            source: Source::Set,
            ..
        }
    ));
    assert!(matches!(
        ask(&edge, "unknown.example.org").await,
        SyncResult::Miss
    ));

    // A delta: a new Block reaches the edge on the same base.
    let before = current().await;
    record(&c, "bad2.example.org", VerdictKind::Block).await;
    let _ = picket_core::lookups::verdict_sets::publish_delta(&c.state, "q9")
        .await
        .unwrap();
    assert!(
        eventually(|| async { current().await != before }).await,
        "a new head"
    );
    let mut ok = false;
    for _ in 0..3 {
        if eventually(active_current).await {
            ok = true;
            break;
        }
    }
    assert!(ok, "the edge activates the delta");
    assert!(matches!(
        ask(&edge, "bad2.example.org").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            source: Source::Set,
            ..
        }
    ));
    assert!(matches!(
        ask(&edge, "bad.example.org").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            source: Source::Set,
            ..
        }
    ));
    // The activation is a delta on the same base (the edge reports activation events per step).
    let events: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM edge_events WHERE kind = 'activation_failed'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(events, 0, "no activation failed");
    r.shutdown().await;
}

/// A UDP upstream on loopback: every A query gets 192.0.2.1, every other query one TXT record
/// (TTL 60 each).
async fn fake_upstream() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                return;
            };
            let q = &buf[..n];
            let mut i = 12;
            while i < n && q[i] != 0 {
                i += 1 + q[i] as usize;
            }
            let qend = i + 5;
            if n < 12 || qend > n {
                continue;
            }
            let a = u16::from_be_bytes([q[i + 1], q[i + 2]]) == 1;
            let mut r = Vec::with_capacity(qend + 16);
            r.extend_from_slice(&q[..2]);
            // QR, RD, RA, NOERROR; one question, one answer.
            r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            r.extend_from_slice(&q[12..qend]);
            r.extend_from_slice(&[0xc0, 0x0c]);
            if a {
                r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            } else {
                r.extend_from_slice(&q[i + 1..i + 3]);
                r.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 2, 1, b'x']);
            }
            #[expect(clippy::let_underscore_must_use, reason = "test mock server/client I/O where peer may disconnect")]
            let _ = s.send_to(&r, from).await;
        }
    });
    (addr, task)
}

/// A query for `name` of `qtype` with an OPT record, sent to the edge's listener; true when it
/// answered.
async fn ask_dns(addr: std::net::SocketAddr, id: u16, name: &str, qtype: u16) -> bool {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&q, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf)).await,
        Ok(Ok((n, _))) if n >= 12 && buf[3] & 0x0f == 0
    )
}

/// #186 review (decision record 0042), end to end: with `query_log: none` and an async attachment whose
/// scope takes A, AAAA, HTTPS and CNAME, a TXT query of a name sends no `late` (core's lookups
/// don't take TXT) and holds nothing back: an A query of the same name within the check window
/// still reaches core, which queues the lookup and makes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_txt_query_first_never_holds_back_the_lookup_of_the_a() {
    use common::bundles::{get, put_entity};
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{Answer, Registry, Verdict};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    let module = ScriptedModule::new("http_json", |_cfg, _name, _n| {
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut reg = Registry::builtin();
    reg.insert(module.clone());
    c.state.lookups.set_registry(&c.state, reg).await;
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "q9", "name": "Q9", "module": "http_json",
                "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let (up, _upstream) = fake_upstream().await;
    put_entity(&c, "upstreams", "fake", json!({"id": "fake", "name": "fake", "protocol": "udp",
        "ip": "127.0.0.1", "port": up.port(), "operator": "lan"}))
    .await;
    put_entity(&c, "upstream-groups", "local", json!({"id": "local", "name": "local", "upstreams": ["fake"]})).await;
    let (st, mut p) = get(&c, "/profiles/default").await;
    assert_eq!(st, 200, "{p}");
    p["upstream_group"] = json!("local");
    p["query_log"] = json!("none");
    p["lookup_providers"] = json!([{"provider": "q9", "timing": "after_answer"}]);
    put_entity(&c, "profiles", "default", p).await;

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
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await
    );
    let id = picket_core::edges::approve_pending(
        &c.state.config,
        &fp,
        picket_core::config::model::EdgeDef {
            name: "ucg".into(),
            ..Default::default()
        },
        Actor::cli(),
    )
    .await
    .unwrap()
    .id;
    put_entity(
        &c,
        "listeners",
        "lan-dns",
        json!({"id": "lan-dns", "name": "lan-dns", "proto": "dns",
               "bind": format!("127.0.0.1:{}", common::free_port()), "edges": [id]}),
    )
    .await;
    assert!(
        eventually(|| async {
            let a = edge.active();
            let checks_a = a.config.as_ref().is_some_and(|cfg| {
                cfg.checks
                    .get("default")
                    .is_some_and(|k| k.allowed_late.iter().any(|t| t == "A"))
            });
            checks_a && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
        })
        .await,
        "the edge runs the default profile's checks with its listener up"
    );
    let addr = edge.dns.listeners.local_addrs("lan-dns")[0];
    assert!(ask_dns(addr, 0x4242, "late.example.org", 16).await, "the TXT query is answered");
    assert!(ask_dns(addr, 0x4243, "late.example.org", 1).await, "the A query is answered");
    assert!(
        eventually(|| async { module.calls() >= 1 }).await,
        "core looked the name up (queued from the A's check record)"
    );
    // The call is counted when the module answers; the verdict is stored after that, so wait
    // for the row rather than reading it at once.
    let verdicts = || async {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM lookup_verdicts WHERE provider_id = 'q9' AND name = 'late.example.org'",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
    };
    assert!(
        eventually(|| async { verdicts().await >= 1 }).await,
        "the lookup's verdict is stored"
    );
    assert_eq!(verdicts().await, 1, "one verdict is stored");
    assert_eq!(module.calls(), 1);
    r.shutdown().await;
}

/// #66: core's production publisher and the real edge. A group routed through an HTTP proxy
/// whose username and password are both secrets, and an HTTP lookup provider routed through a
/// SOCKS5 proxy with a typed username that reads like a reference: the edge resolves through
/// the first and calls the provider through the second with the credentials from core's
/// envelope. With core gone, it restarts from the config and envelope it stored and does both
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_edge_routes_through_proxies_with_cores_envelope_and_restarts_offline() {
    use common::proxy::{Kind, Proxy, basic};
    use hickory_proto::op::Message;
    use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
    use picket_core::modules::download::testkit::{Reply, TestServer};

    let member = TestServer::start(&["member.example"], |request| {
        let query = Message::from_vec(&request.body).unwrap();
        let question = query.queries.first().unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        if question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(question.name().clone(), 30, RData::A(A([192, 0, 2, 7].into()))));
        }
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let api = TestServer::start(&["api.example"], |_| Reply::ok(r#"{"risk": 9}"#)).await;
    let pem = |der: &[u8]| {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    };
    let relay = Proxy::start(Kind::Http).await;
    relay.require_basic("edge-user", "relay-pw");
    let api_relay = Proxy::start(Kind::Socks5).await;
    api_relay.require_basic("${secret:looks_like}", "api-pw");

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    for (n, v) in [("relay_user", "edge-user"), ("relay_pw", "relay-pw"), ("api_pw", "api-pw")] {
        let r = common::bundles::ui(&c, reqwest::Method::PUT, &format!("/secrets/{n}"))
            .json(&json!({"value": v}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }
    let apply = |kind: EntityKind, body: serde_json::Value| {
        let st = c.state.clone();
        async move {
            st.config.apply(kind, Op::Create(body), Actor::cli(), None).await.unwrap();
        }
    };
    apply(EntityKind::TrustStore, json!({"id": "member-ca", "name": "Member CA", "pem": pem(&member.root_der),
        "mozilla_roots": false}))
    .await;
    apply(EntityKind::Proxy, json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string(), "reachable_from": {"core": true, "edges": "all"},
        "authentication": {"username_secret": "${secret:relay_user}", "password_secret": "${secret:relay_pw}"}}))
    .await;
    apply(EntityKind::Proxy, json!({"id": "api-relay", "name": "API relay", "protocol": "socks5",
        "address": api_relay.addr.to_string(), "reachable_from": {"core": true, "edges": "all"},
        "authentication": {"username": "${secret:looks_like}", "password_secret": "${secret:api_pw}"}}))
    .await;
    apply(EntityKind::Upstream, json!({"id": "m1", "name": "m1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "member.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "member"}))
    .await;
    apply(EntityKind::UpstreamGroup, json!({"id": "routed", "name": "Routed", "upstreams": ["m1"],
        "proxy": "relay"}))
    .await;
    apply(EntityKind::LookupProvider, json!({"id": "q9", "name": "Q9", "module": "http_json", "proxy": "api-relay",
        "config": {"url": format!("https://api.example:{}/{{domain}}", api.addr.port()),
                   "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}}))
    .await;
    apply(EntityKind::Profile, json!({"id": "kids", "name": "Kids", "upstream_group": "routed",
        "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}))
    .await;
    assert!(eventually(|| async { c.state.lookups.model().profiles.contains_key("kids") }).await);
    picket_core::lookups::verdict_sets::rebuild_base(&c.state, "q9")
        .await
        .unwrap();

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
    let edge_tuning = || {
        let mut t = tuning(&d);
        // The provider's API is on a test CA.
        t.dns.http_roots = Some(pem(&api.root_der));
        t
    };
    let opts = || Options {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    let r = service::start(opts(), edge_tuning(), |_| {}).await.unwrap();
    let fp = r.edge.identity.fingerprint.clone();
    assert!(
        eventually(|| async {
            picket_core::edges::list_pending(&c.state.db)
                .await
                .unwrap()
                .iter()
                .any(|p| p.key == fp)
        })
        .await
    );
    let id = picket_core::edges::approve_pending(
        &c.state.config,
        &fp,
        picket_core::config::model::EdgeDef {
            name: "ucg".into(),
            ..Default::default()
        },
        Actor::cli(),
    )
    .await
    .unwrap()
    .id;

    async fn resolve(edge: &picket_edge::edge::Edge, name: &str) -> bool {
        let Some(group) = edge.dns.pool.group("routed") else {
            return false;
        };
        let req = picket_edge::dns::upstream::ResolveRequest {
            group,
            qname: picket_wire::WireName::from_text(name).unwrap(),
            qtype: 1,
            qclass: 1,
            do_up: false,
            cd: false,
            exclude: None,
            reject_stale: false,
        };
        edge.dns.pool.resolve(&req).await.is_ok()
    }
    async fn called(edge: &picket_edge::edge::Edge, name: &str) -> bool {
        matches!(
            lookup(edge, name, true).await,
            SyncResult::Verdict {
                verdict: StoredVerdict::Block { .. },
                ..
            }
        )
    }
    let edge = Arc::clone(&r.edge);
    assert!(
        eventually(|| async { !edge.secrets.have().is_empty() && edge.dns.lookups.get("q9").is_some() }).await,
        "the config and its envelope"
    );
    let mut ok = false;
    for _ in 0..3 {
        if eventually(|| resolve(&edge, "one.example")).await {
            ok = true;
            break;
        }
    }
    assert!(ok, "resolved through the group's proxy: {:?}", relay.auths());
    assert_eq!(relay.tunnels(), [member.addr.to_string()], "to the member's address");
    assert_eq!(relay.auths().first(), Some(&basic("edge-user", "relay-pw")), "the username from its secret");
    assert!(called(&edge, "bad1.example.org").await, "the provider through its proxy: {:?}", api_relay.auths());
    assert_eq!(api_relay.tunnels(), [format!("api.example:{}", api.addr.port())], "by name");
    assert_eq!(api_relay.auths(), [basic("${secret:looks_like}", "api-pw")], "the typed username as typed");
    // Everything the config names is on the edge's disk before core goes (its verdict set too).
    let mut active = false;
    for _ in 0..3 {
        if eventually(|| async { c.state.edges.hub.live(&id).have.verdict_sets.contains_key("q9") }).await {
            active = true;
            break;
        }
    }
    assert!(active, "the edge activates q9's verdict set: {:?}", c.state.edges.hub.live(&id).have);
    r.shutdown().await;

    // Core is gone: the stored config and envelope run both routes again.
    c.stop.cancel();
    let r = service::start(opts(), edge_tuning(), |_| {}).await.unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        eventually(|| async { edge.dns.pool.group("routed").is_some() && edge.dns.lookups.get("q9").is_some() }).await,
        "the stored config runs"
    );
    let (tunnels, calls) = (relay.tunnels().len(), api_relay.tunnels().len());
    assert!(eventually(|| resolve(&edge, "two.example")).await, "resolved through the proxy without core");
    assert!(relay.tunnels().len() > tunnels);
    assert_eq!(relay.auths().last(), Some(&basic("edge-user", "relay-pw")));
    assert!(called(&edge, "bad2.example.org").await, "the provider through its proxy without core");
    assert_eq!(api_relay.tunnels().len(), calls + 1);
    assert_eq!(api_relay.auths().last(), Some(&basic("${secret:looks_like}", "api-pw")));
    assert_eq!(api.seen().len(), 2, "both calls reached the API, through the proxy");
    r.shutdown().await;
}
