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
use picket_edge::service::{self, Tuning};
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
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.result.clone()),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        import_every: Duration::from_millis(200),
        ..Default::default()
    };
    picket_edge::testkit::simulate(&mut t);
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

/// Starts the real edge in `d` against `c` and approves it. Returns it with its id.
async fn start_edge(c: &common::Core, d: &Dirs, tuning: Tuning) -> (service::Running, String) {
    common::edge::start_real(c, &d.config, &d.data, &d.run, tuning).await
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
                "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    // Recorded before a profile attaches the provider, so the base core then publishes on its own
    // holds both.
    record(&c, "bad.example.org", VerdictKind::Block).await;
    record(&c, "good.example.org", VerdictKind::Clean).await;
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
    // A base still on its way could replace the delta published below with a head read before
    // `bad2.example.org` was recorded.
    common::wait::poll("core's base of the set, and no other base on its way", || async {
        let published = c
            .state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM verdict_set_state WHERE provider_id = 'q9'",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap();
        let bases = c.state.scheduler.heavy.queue_view(Some("verdict_base"));
        published == 1 && bases.running.is_none() && bases.waiting.is_empty()
    })
    .await;

    let d = dirs();
    let (r, id) = start_edge(&c, &d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);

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
    let answer = ask(&edge, "bad2.example.org").await;
    assert!(
        matches!(
            answer,
            SyncResult::Verdict {
                verdict: StoredVerdict::Block { .. },
                source: Source::Set,
                ..
            }
        ),
        "bad2.example.org from the delta: {answer:?}"
    );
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test mock server/client I/O where peer may disconnect"
            )]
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
    use picket_lookup::{Answer, Verdict};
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
    let mut reg = picket_core::modules::lookup::builtin();
    reg.insert(module.clone());
    c.state.lookups.set_registry(&c.state, reg).await;
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "q9", "name": "Q9", "module": "http_json",
                "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let (up, _upstream) = fake_upstream().await;
    put_entity(
        &c,
        "upstreams",
        "fake",
        json!({"id": "fake", "name": "fake", "protocol": "udp",
        "ip": "127.0.0.1", "port": up.port(), "operator": "lan"}),
    )
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "local",
        json!({"id": "local", "name": "local", "upstreams": ["fake"]}),
    )
    .await;
    let (st, mut p) = get(&c, "/profiles/default").await;
    assert_eq!(st, 200, "{p}");
    p["upstream_group"] = json!("local");
    p["query_log"] = json!("none");
    p["lookup_providers"] = json!([{"provider": "q9", "timing": "after_answer"}]);
    put_entity(&c, "profiles", "default", p).await;

    let d = dirs();
    let (r, id) = start_edge(&c, &d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        eventually(|| async {
            let a = edge.active();
            let checks_a = a.config.as_ref().is_some_and(|cfg| {
                cfg.checks
                    .get("default")
                    .is_some_and(|k| k.allowed_late.iter().any(|t| t == "A"))
            });
            checks_a && !edge.dns.listeners.local_addrs("dns").is_empty()
        })
        .await,
        "the edge runs the default profile's checks with its listener up"
    );
    let _controller = common::unifi::assign_simulated(&c, &edge, &id, "default").await;
    let addr = edge.dns.listeners.local_addrs("dns")[0];
    assert!(
        ask_dns(addr, 0x4242, "late.example.org", 16).await,
        "the TXT query is answered"
    );
    assert!(
        ask_dns(addr, 0x4243, "late.example.org", 1).await,
        "the A query is answered"
    );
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

/// What the real edge reports of its lookup client reaches the provider's status: a flush is
/// pending until the edge runs the new generation, and rejected credentials show as such and raise
/// their own alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_edge_confirms_a_flush_and_reports_rejected_credentials() {
    use common::bundles::{get, ui};
    use picket_lookup::testkit::ScriptedModule;
    use picket_lookup::{LookupError, Registry};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c.state.edges.hub.set_heartbeat_interval(Duration::ZERO);
    for (kind, body) in [
        (
            EntityKind::LookupProvider,
            json!({"id": "q9", "name": "Q9", "module": "http_json",
                "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}}),
        ),
        (
            EntityKind::Profile,
            json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        ),
    ] {
        c.state
            .config
            .apply(kind, Op::Create(body), Actor::cli(), None)
            .await
            .unwrap();
    }
    let mut registry = Registry::empty();
    registry.insert(ScriptedModule::new("http_json", |_, _, _| {
        Box::pin(async { Err(LookupError::InvalidCredentials(anyhow::anyhow!("rejected"))) })
    }));
    let d = dirs();
    let mut t = tuning(&d);
    t.lookup_registry = Some(Arc::new(registry));
    let (r, id) = start_edge(&c, &d, t).await;

    // The status, and the edge's part of it (null before its first report).
    let status = || async {
        let (st, status) = get(&c, "/lookup-providers/q9/status").await;
        assert_eq!(st, 200, "{status}");
        let instances = status["instances"].as_array().unwrap();
        let on_edge = instances.iter().find(|i| i["where"] == id.as_str()).cloned();
        (status, on_edge.unwrap_or_default())
    };
    common::wait::poll("the edge to run the provider's generation", || async {
        status().await.1["flush_state"] == "confirmed"
    })
    .await;

    let flushed = ui(&c, reqwest::Method::POST, "/lookup-providers/q9/flush")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(flushed.status(), 200);
    let flushed: serde_json::Value = flushed.json().await.unwrap();
    assert_eq!(flushed["confirmed"], false, "{flushed}");
    assert_eq!(flushed["pending_edges"], json!([id]), "{flushed}");
    common::wait::poll("the edge to confirm the flush", || async {
        let (status, on_edge) = status().await;
        status["flush_state"] == "confirmed" && on_edge["cache_generation"] == flushed["cache_generation"]
    })
    .await;
    let (before, on_edge) = status().await;
    assert_eq!(before["flush_history"][0]["confirmed"], true, "{before}");
    assert_eq!(on_edge["state"], "active", "{on_edge}");

    assert!(matches!(
        lookup(&r.edge, "a.example.org", true).await,
        SyncResult::Error { .. }
    ));
    common::wait::poll("the edge to report the rejected credentials", || async {
        status().await.1["state"] == "invalid_credentials"
    })
    .await;
    picket_core::lookups::sample_once(&c.state).await.unwrap();
    let (after, on_edge) = status().await;
    assert_eq!(after["state"], "invalid_credentials", "{after}");
    assert_eq!(on_edge["auth_errors"], 1, "{on_edge}");
    assert!(on_edge["retry_at"].is_string(), "{on_edge}");
    let alerts = after["open_alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1, "{after}");
    assert_eq!(alerts[0]["kind"], "lookup_provider_auth_failed", "{after}");
    r.shutdown().await;
}
