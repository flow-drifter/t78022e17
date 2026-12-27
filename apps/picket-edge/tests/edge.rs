//! End-to-end tests of the edge foundation against an in-process mock core (build-and-test.md
//! §5 rows: Edge conditions (edge side), Convergence, Edge requests, Development edge, Metrics,
//! log shipping and spool, mTLS/TOFU on the edge side, self-update result import).

use crate::support;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;

use crate::support::{Dirs, Lines, MockCore, dirs, wait_until, write_edge_json};
use picket_api::edge_config::RevokedAllows;
use picket_api::logs::Decision;
use picket_api::time::Timestamp;
use picket_edge::edge::{CoreState, Edge};
use picket_edge::hooks::{Activation, ActivationTarget, Activator, Component, RequestHandler, SelfCheck};
use picket_edge::service::{self, Options, Running, Tuning};

const T: Duration = Duration::from_secs(10);

fn tuning(d: &Dirs) -> Tuning {
    let mut t = crate::support::fast_tuning(d);
    picket_edge::testkit::simulate(&mut t);
    // Tests that run as UniFi read no UniFi files of this host.
    t.unifi.dnsfilter = vec![];
    t.unifi.dnsmasq = vec![];
    t
}

async fn start(d: &Dirs, t: Tuning, install: impl FnOnce(&picket_edge::hooks::Hooks)) -> Running {
    service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        install,
    )
    .await
    .unwrap()
}

/// Counts request applications; can be told to fail.
#[derive(Default)]
struct Counting {
    dns: AtomicU32,
    install_during_flush: Option<&'static str>,
    lookups: AtomicU32,
    revokes: AtomicU32,
    fail_dns: AtomicU32,
}

struct CountingHandler(Arc<Counting>);

#[async_trait]
impl RequestHandler for CountingHandler {
    async fn flush_dns(&self, edge: &Edge) -> anyhow::Result<()> {
        if let Some(id) = self.0.install_during_flush {
            edge.state.update_async(move |s| s.set_install(id.into())).await?;
        }
        if self.0.fail_dns.load(Ordering::SeqCst) > 0 {
            self.0.fail_dns.fetch_sub(1, Ordering::SeqCst);
            anyhow::bail!("cache busy");
        }
        self.0.dns.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn flush_lookups(&self, _e: &Edge, _p: &str) -> anyhow::Result<()> {
        self.0.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn flush_all_lookups(&self, _e: &Edge) -> anyhow::Result<()> {
        Ok(())
    }
    async fn revoke_allows(&self, e: &Edge, l: &RevokedAllows) -> anyhow::Result<()> {
        self.0.revokes.fetch_add(1, Ordering::SeqCst);
        picket_edge::convergence::DefaultRequests
            .revoke_allows(e, l)
            .await
    }
}

fn config_doc(cache_mib: u32, flush_dns: Option<&str>, extra: serde_json::Value) -> serde_json::Value {
    let mut v = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "lan": "default",
        "profiles": {"default": {}},
        "cache": {"size_mib": cache_mib},
        "logging": {"spool_after_s": 1, "batch_max": 1000},
        "flush": {"dns": flush_dns, "lookups": {}},
    });
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            m.insert(k.clone(), x.clone());
        }
    }
    v
}

fn events(core: &MockCore, kind: &str) -> Vec<serde_json::Value> {
    core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "event" && l["kind"] == kind)
            .cloned()
            .collect()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_diag_request_is_answered_on_the_session() {
    use picket_api::diag::{Query, ReplyError, Request, Source};
    use picket_api::session::SessionMessage;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || r.edge.session.load().state == CoreState::Connected).await);
    // No SSD here: the page comes from the buffer of lines that went to stderr.
    picket_edge::diag_read::BUFFER.push(b"picket-edge-helper: WARN probe-4e1 refused");
    let ask = |id: u64, cursor: Option<&str>| {
        SessionMessage::DiagRequest(Request {
            id,
            query: Query {
                source: Source::Helper,
                text: Some("PROBE-4E1".into()),
                cursor: cursor.map(str::to_owned),
                ..Query::default()
            },
        })
    };
    core.send(ask(41, None));
    assert!(wait_until(T, || core.with(|s| !s.diag_replies.is_empty())).await);
    let reply = core.with(|s| s.diag_replies[0].clone());
    assert_eq!((reply.id, reply.error), (41, None));
    let page = reply.page.unwrap();
    assert_eq!(page.items.len(), 1, "{page:?}");
    assert_eq!(page.items[0].text, "probe-4e1 refused");

    core.send(ask(42, Some("not-a-cursor")));
    assert!(wait_until(T, || core.with(|s| s.diag_replies.len() == 2)).await);
    let reply = core.with(|s| s.diag_replies[1].clone());
    assert_eq!(
        (reply.id, reply.error, reply.page),
        (42, Some(ReplyError::BadCursor), None)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_hello_welcome_heartbeats_and_changed() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config_doc(8, None, json!({})));
    // Heartbeats can reach Core before the first config. Exercise that ordering every time.
    let held = core.step_config_fetches();
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);

    assert!(
        wait_until(T, || core.with(|s| !s.hellos.is_empty())).await,
        "hello"
    );
    let h = core.with(|s| s.hellos[0].clone());
    assert_eq!(h.edge_version, picket_api::VERSION);
    assert_eq!(h.boot, edge.boot);
    assert_eq!(h.starts, 1, "first start since a session");
    assert!(!h.updates_enabled);
    assert_eq!(h.have.release.as_deref(), Some(picket_api::VERSION));
    assert!(!h.arch.is_empty() && !h.kernel.is_empty());
    assert!(h.firmware.is_none(), "null off UniFi");
    assert!(h.mem_total.is_some());
    assert!(
        core.with(|s| s.client_fps.contains(&edge.identity.fingerprint)),
        "mTLS with the edge key"
    );

    // Welcome: connected, starts reset, the config object fetched without If-None-Match.
    assert!(wait_until(T, || edge.session.load().state == CoreState::Connected).await);
    assert!(wait_until(T, || edge.state.get().starts == 0).await);
    assert!(wait_until(T, || core.with(|s| s.heartbeats.len() >= 2)).await);
    core.resume_config_fetches();
    drop(held);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert_eq!(core.with(|s| s.fetches[0].clone()), None);
    assert_eq!(edge.session.load().core_version.as_deref(), Some("0.1.0"));

    // Check the first heartbeat reporting that the config's listener is bound.
    let ready = || {
        core.with(|s| {
            s.heartbeats
                .iter()
                .find(|h| h.ready_version.as_deref() == Some(picket_api::VERSION))
                .cloned()
        })
    };
    assert!(wait_until(T, || ready().is_some()).await, "ready heartbeat");
    let hb = ready().unwrap();
    assert_eq!(hb.boot, edge.boot);
    // The config is reported by its own id, not the manifest's (decision record 0131).
    let config_id = core.config_id();
    assert_ne!(config_id, id);
    assert_eq!(
        hb.versions.as_ref().unwrap().config,
        picket_api::ids::short_id(&config_id)
    );
    assert_eq!(hb.have.config, vec![config_id.clone()]);
    assert_eq!(hb.have.fetched.as_deref(), Some(id.as_str()));
    assert!(hb.rss.is_some() && hb.cpu_ms.edge.is_some());
    assert!(hb.disk.data_dir.is_some() && hb.disk.ssd_dir.is_none());
    assert!(hb.cpu_ms.helper.is_none() && hb.fw.is_none(), "no helper");
    for k in ["buffer_full", "evicted", "too_old", "rejected"] {
        assert!(hb.logs.dropped.contains_key(k), "{k}");
    }
    // Running totals: never reset by a heartbeat.
    edge.metrics.count_decision(Decision::Block);
    edge.metrics.count_decision(Decision::Allow);
    // A report already in flight can predate either decision. Check the very next
    // heartbeat after the first one that includes both.
    let next_total = || {
        core.with(|s| {
            s.heartbeats
                .windows(2)
                .find(|pair| pair[0].metrics.queries == 2)
                .map(|pair| pair[1].metrics.queries)
        })
    };
    assert!(wait_until(T, || next_total().is_some()).await, "two reports");
    assert_eq!(
        next_total(),
        Some(2),
        "the totals stay; a lost heartbeat loses nothing"
    );

    // `changed` → a fetch with If-None-Match (304).
    let n = core.with(|s| s.fetches.len());
    core.changed(&id);
    assert!(wait_until(T, || core.with(|s| s.fetches.len() > n)).await);
    assert_eq!(core.with(|s| s.fetches.last().unwrap().clone()), Some(id.clone()));

    // A config change outside the runtime fields: activated, stored, reported.
    let id2 = core.set_config(&config_doc(16, None, json!({})));
    core.changed(&id2);
    assert!(wait_until(T, || crate::support::live(&edge, id2.as_str())).await);
    // The swap comes first; the config file, state.json and the event follow it.
    let config2 = core.config_id();
    let short2 = picket_api::ids::short_id(&config2).to_owned();
    assert!(
        wait_until(T, || events(&core, "activated")
            .iter()
            .any(|e| e["config"] == short2.as_str()))
        .await
    );
    let st = edge.state.get();
    assert_eq!(st.configs.len(), 1);
    assert_eq!(st.configs[0].hash, config2);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dns_flush_preserves_an_install_acknowledged_during_the_flush() {
    const INSTALL: &str = "1111111111111111";
    const FLUSH: &str = "2222222222222222";
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, Some(FLUSH), json!({})));
    let counts = Arc::new(Counting {
        install_during_flush: Some(INSTALL),
        ..Counting::default()
    });
    let r = start(&d, tuning(&d), move |h| {
        h.set_requests(Box::new(CountingHandler(counts)))
    })
    .await;
    assert!(
        wait_until(T, || r.edge.state.get().applied.flush_dns.as_deref()
            == Some(FLUSH))
        .await
    );
    assert_eq!(r.edge.state.get().applied.install_now.as_deref(), Some(INSTALL));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_apply_once_collapse_and_survive_restarts() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let counts = Arc::new(Counting::default());

    // An allow core will revoke.
    std::fs::create_dir_all(&d.data).unwrap();
    let now = Timestamp::now();
    let allows = json!({"version": 1, "allows": [{
        "allow_id": "a-19", "kind": "ip", "device": "aa:bb:cc:dd:ee:02", "source_addr": "192.168.1.140",
        "target": "100.100.100.100", "created_at": picket_api::time::format_micros(&now),
        "expires_at": picket_api::time::format_micros(&(now + jiff::SignedDuration::from_hours(1)))}]});
    std::fs::write(d.data.join("allows.json"), allows.to_string()).unwrap();

    let id1 = core.set_config(&config_doc(
        8,
        Some("1111111111111111"),
        json!({"revoked_allows": {"id": "9c41e7a02b5d83f6", "allows": ["a-19", "a-unknown"]},
               "flush": {"dns": "1111111111111111", "lookups": {"am-rt": "07b3d9e15a4c62f8"}},
               "lookup_providers": {"am-rt": {"module": "http_json", "config": {}, "cache_generation": "3f9a0c17d2e84b65"}}}),
    ));
    let c = Arc::clone(&counts);
    let r = start(&d, tuning(&d), move |h| {
        h.set_requests(Box::new(CountingHandler(c)))
    })
    .await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.state.get().applied.revoked_allows.as_deref()
            == Some("9c41e7a02b5d83f6"))
        .await
    );
    let st = edge.state.get();
    assert_eq!(st.applied.flush_dns.as_deref(), Some("1111111111111111"));
    assert_eq!(
        st.applied.flush_lookups.get("am-rt").map(String::as_str),
        Some("07b3d9e15a4c62f8")
    );
    assert_eq!(counts.dns.load(Ordering::SeqCst), 1);
    assert!(edge.allows.list().is_empty(), "a-19 revoked; a-unknown ignored");
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "allow"
            && l["action"] == "revoked"
            && l["via"] == "core"
            && l["allow_id"] == "a-19")))
        .await
    );
    // Same object again (a periodic fetch, a 304): nothing repeats.
    core.changed(&id1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(counts.dns.load(Ordering::SeqCst), 1);
    assert_eq!(counts.revokes.load(Ordering::SeqCst), 1);
    r.shutdown().await;

    // Offline: several flushes requested meanwhile collapse into one on reconnect.
    core.set_config(&config_doc(8, Some("2222222222222222"), json!({})));
    let _id3 = core.set_config(&config_doc(8, Some("3333333333333333"), json!({})));
    let c = Arc::clone(&counts);
    let r = start(&d, tuning(&d), move |h| {
        h.set_requests(Box::new(CountingHandler(c)))
    })
    .await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.state.get().applied.flush_dns.as_deref()
            == Some("3333333333333333"))
        .await
    );
    assert_eq!(
        counts.dns.load(Ordering::SeqCst),
        2,
        "one flush for the collapsed requests"
    );
    assert!(
        edge.state.get().applied.flush_lookups.is_empty(),
        "providers no longer named are pruned"
    );
    r.shutdown().await;

    // A restart repeats nothing.
    let c = Arc::clone(&counts);
    let r = start(&d, tuning(&d), move |h| {
        h.set_requests(Box::new(CountingHandler(c)))
    })
    .await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || edge.session.load().state == CoreState::Connected).await);
    assert!(wait_until(T, || core.with(|s| s.fetches.len() >= 4)).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(counts.dns.load(Ordering::SeqCst), 2);

    // A core restored from a backup with an older id: compared by equality, applied once more.
    let id5 = core.set_config(&config_doc(8, Some("1111111111111111"), json!({})));
    core.changed(&id5);
    assert!(
        wait_until(T, || edge.state.get().applied.flush_dns.as_deref()
            == Some("1111111111111111"))
        .await
    );
    assert_eq!(counts.dns.load(Ordering::SeqCst), 3);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_requests_retry_after_304_and_restart_fetches_whole() {
    async fn next_fetch(
        fetches: &mut tokio::sync::mpsc::UnboundedReceiver<support::ConfigFetch>,
        expected: &str,
    ) -> support::ConfigFetch {
        tokio::time::timeout(T, fetches.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {expected}"))
            .unwrap_or_else(|| panic!("mock core closed before {expected}"))
    }

    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let counts = Arc::new(Counting::default());
    counts.fail_dns.store(1, Ordering::SeqCst);
    let id = core.set_config(&config_doc(8, Some("4444444444444444"), json!({})));
    let mut fetches = core.step_config_fetches();
    let c = Arc::clone(&counts);
    // Make every round fetch. The mock's reply is the only way past each GET.
    let mut t = tuning(&d);
    t.convergence.every = Duration::ZERO;
    let r = start(&d, t, move |h| h.set_requests(Box::new(CountingHandler(c)))).await;

    let (first, reply) = next_fetch(&mut fetches, "the initial config GET").await;
    assert_eq!(first, None);
    reply.send(()).unwrap();

    // Convergence is serial: reaching the conditional GET means the first round ended.
    let (conditional, reply) = next_fetch(&mut fetches, "the conditional config GET").await;
    assert_eq!(conditional.as_deref(), Some(id.as_str()), "a 304 round");
    assert_eq!(
        counts.fail_dns.load(Ordering::SeqCst),
        0,
        "the failure was consumed"
    );
    assert!(
        r.edge.state.get().applied.flush_dns.is_none(),
        "the first attempt failed"
    );
    reply.send(()).unwrap();

    // Hold the next GET so the successful retry can only have come from the 304 round.
    let (third, after_retry) = next_fetch(&mut fetches, "the config GET after the 304").await;
    assert_eq!(third.as_deref(), Some(id.as_str()));
    assert_eq!(counts.dns.load(Ordering::SeqCst), 1);
    assert_eq!(
        r.edge.state.get().applied.flush_dns.as_deref(),
        Some("4444444444444444")
    );
    r.shutdown().await;

    // After a restart the edge holds no object, so it asks without If-None-Match.
    let mut restarted = core.step_config_fetches();
    let r = start(&d, tuning(&d), |_| {}).await;
    let (first, reply) = next_fetch(&mut restarted, "the first config GET after restart").await;
    assert_eq!(first, None);
    reply.send(()).unwrap();
    // Keep the first edge's held GET parked until the restarted edge's first GET arrives:
    // `Running::shutdown` awaits the shipper, not convergence's abort.
    drop(after_retry);
    drop(restarted);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starts_from_state_json_while_core_is_down() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config_doc(12, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || crate::support::live(&r.edge, id.as_str())).await);
    let hash = r.edge.active().config_hash.clone().unwrap();
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == hash))
        .await
    );
    // The config can arrive over REST before the session's `welcome`, which resets `starts`
    // (edge.md §11): wait for it, so the count below starts from this session.
    assert!(
        wait_until(T, || r.edge.session.load().state == CoreState::Connected
            && r.edge.state.get().starts == 0)
        .await
    );
    r.shutdown().await;
    let core_config = core.config_id();
    drop(core);

    // Core gone: the edge runs the stored config from disk and counts starts.
    let r = start(&d, tuning(&d), |_| {}).await;
    let a = r.edge.active();
    assert_eq!(a.config_hash.as_deref(), Some(hash.as_str()));
    assert_eq!(a.config.as_ref().unwrap().cache.size_mib, 12);
    assert_eq!(
        a.versions.as_ref().unwrap().config,
        picket_api::ids::short_id(&core_config)
    );
    assert!(r.edge.state.get().starts >= 1);
    r.shutdown().await;
    let r = start(&d, tuning(&d), |_| {}).await;
    assert_eq!(
        r.edge.state.get().starts,
        2,
        "starts since the last session keep counting"
    );
    r.shutdown().await;
}

/// The edge's own activator, recording each stored config a start from disk tries.
#[derive(Clone)]
struct DiskStarts {
    tried: Arc<std::sync::Mutex<Vec<String>>>,
    /// Holds the first two tries until both callers are there.
    meet: Option<Arc<tokio::sync::Barrier>>,
    /// A stored config that can't run.
    broken: Option<String>,
}

#[async_trait]
impl Activator for DiskStarts {
    async fn activate(&self, edge: &Edge, t: &ActivationTarget) -> Activation {
        let n = {
            let mut tried = self.tried.lock().unwrap();
            tried.push(t.config_hash.clone());
            tried.len()
        };
        if let Some(b) = self.meet.as_ref().filter(|_| n <= 2) {
            b.wait().await;
        }
        if self.broken.as_ref() == Some(&t.config_hash) {
            return Activation::Failed {
                at: Box::new(Component::config()),
                stage: "build".into(),
                reason: "broken for the test".into(),
                lost: None,
            };
        }
        picket_edge::bundles::EdgeActivator.activate(edge, t).await
    }
}

fn cant_run(lines: &Lines) -> Vec<String> {
    lines.containing("can't run")
}

/// #468: startup and the bundle follower both start from disk while no config runs. The one that
/// comes second finds a config running and warns of nothing. A stored config that really can't run
/// is still warned of, tried again, and nothing older runs in its place.
///
/// On one thread, so the log lines of the edge's tasks reach this test's subscriber.
#[tokio::test]
async fn a_second_start_from_disk_ends_quietly_once_a_config_runs() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let mut hashes = Vec::new();
    for mib in [12, 13] {
        let id = core.set_config(&config_doc(mib, None, json!({})));
        core.changed(&id);
        let hash = core.config_id();
        assert!(
            wait_until(T, || r
                .edge
                .state
                .get()
                .configs
                .first()
                .is_some_and(|c| c.hash == hash))
            .await,
            "the config is stored"
        );
        hashes.push(hash);
    }
    r.shutdown().await;
    drop(core);
    let newest = &hashes[1];

    let lines = Lines::default();
    let l = lines.clone();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || l.clone())
            .finish(),
    );
    let disk = DiskStarts {
        tried: Arc::default(),
        meet: Some(Arc::new(tokio::sync::Barrier::new(2))),
        broken: None,
    };
    let mut t = tuning(&d);
    t.bundles.start_retry = Duration::from_millis(1);
    let a = disk.clone();
    let r = start(&d, t, move |h| h.set_activator(Box::new(a))).await;
    assert_eq!(r.edge.active().config_hash.as_ref(), Some(newest));
    // Time for the second caller to try again, if it were to.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(*disk.tried.lock().unwrap(), [newest.clone(), newest.clone()]);
    assert_eq!(cant_run(&lines), [""; 0]);
    assert_eq!(
        picket_edge::convergence::start_from_disk(&r.edge).await.as_ref(),
        Some(newest),
        "the config that runs"
    );
    assert_eq!(cant_run(&lines), [""; 0]);
    r.shutdown().await;

    let disk = DiskStarts {
        tried: Arc::default(),
        meet: None,
        broken: Some(newest.clone()),
    };
    let a = disk.clone();
    let mut t = tuning(&d);
    t.bundles.start_retry = Duration::from_millis(20);
    let r = start(&d, t, move |h| h.set_activator(Box::new(a))).await;
    assert!(wait_until(T, || disk.tried.lock().unwrap().len() > 2).await);
    assert!(disk.tried.lock().unwrap().iter().all(|c| c == newest));
    assert_eq!(r.edge.active().config, None);
    assert!(r.edge.conditions.is_set("start_fallback", None));
    let warned = cant_run(&lines);
    assert!(
        warned.iter().any(|l| l.contains("broken for the test")),
        "{warned:#?}"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundles_wait_and_bad_objects_leave_the_active_config_running() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    // An object naming a bundle can't go live in this build: activation_failed, retried.
    let b = core.set_config(&config_doc(
        8,
        None,
        json!({"bundles": {"block-common": "a".repeat(64)}}),
    ));
    core.changed(&b);
    assert!(wait_until(T, || !events(&core, "activation_failed").is_empty()).await);
    assert_eq!(edge.active().object_id.as_deref(), Some(id.as_str()));
    assert_eq!(
        edge.convergence.load().in_progress.as_deref(),
        Some(b.as_str()),
        "in progress while it is retried, though only the bundles it names changed (#119)"
    );
    // An object whose config doesn't parse: the active one keeps running; its event once.
    let bad = core.set_config(&json!({"listeners": "nope", "flush": {"dns": "5555555555555555"}}));
    core.changed(&bad);
    assert!(
        wait_until(T, || edge.state.get().applied.flush_dns.as_deref()
            == Some("5555555555555555"))
        .await
    );
    // The edge applies the flush before it tries the config, and its event still has to reach
    // core.
    let parse_failures = || {
        events(&core, "activation_failed")
            .iter()
            .filter(|e| e["stage"] == "parse")
            .count()
    };
    assert!(
        wait_until(T, || parse_failures() > 0).await,
        "{:?}",
        events(&core, "activation_failed")
    );
    assert_eq!(edge.active().object_id.as_deref(), Some(id.as_str()));
    // No second one follows.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(parse_failures(), 1, "{:?}", events(&core, "activation_failed"));
    r.shutdown().await;
}

/// #154: requests and secrets go on their own channels. Neither waits on a config that can't go
/// live (a bundle head that doesn't load here) or can't even be fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_and_secrets_never_wait_on_the_config() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    assert!(
        wait_until(T, || core.edge_secrets_key().is_some()).await,
        "the key is reported"
    );
    let key = core.edge_secrets_key().unwrap();

    // A config that is retried (its bundle doesn't load), with a flush and a secret.
    let env = core.seal_secrets(&key, &[("tok", "r1", "value-one")]);
    let stuck = core.set_config(&config_doc(
        8,
        Some("6666666666666666"),
        json!({"bundles": {"block-common": "a".repeat(64)}, "secrets": {"id": env}}),
    ));
    core.changed(&stuck);
    assert!(
        wait_until(T, || edge.state.get().applied.flush_dns.as_deref()
            == Some("6666666666666666")
            && edge.secrets.have() == vec![env.clone()])
        .await,
        "applied while the config is retried; convergence {:?}",
        edge.convergence.load()
    );
    assert_eq!(
        edge.active().object_id.as_deref(),
        Some(id.as_str()),
        "the old config runs"
    );
    assert_eq!(edge.secrets.held().values["tok"], "value-one");
    assert!(
        wait_until(T, || core.with(|s| s
            .heartbeats
            .last()
            .is_some_and(|h| h.have.secrets == vec![env.clone()])))
        .await,
        "reported in use"
    );

    // A manifest naming a config core can't serve: its requests still apply.
    let missing = core.set_config(&config_doc(9, Some("7777777777777777"), json!({})));
    let cid = core.config_id();
    core.with(|s| s.by_id.remove(&cid));
    core.changed(&missing);
    assert!(
        wait_until(T, || edge.state.get().applied.flush_dns.as_deref()
            == Some("7777777777777777"))
        .await
    );
    assert_eq!(edge.active().object_id.as_deref(), Some(id.as_str()));
    // No secret named any more: none in use.
    assert!(wait_until(T, || edge.secrets.have().is_empty()).await);
    r.shutdown().await;
}

/// #122, #169: a rotated secret reaches the edge without a config change and is reported only
/// once the edge uses it; the stored envelope reopens offline; a lost key is said, replaced and
/// reported, and core's new envelope for it opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_rotate_apart_from_the_config_and_survive_restarts_and_a_lost_key() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let in_use = |core: &MockCore, id: &str| {
        core.with(|s| {
            s.heartbeats
                .last()
                .is_some_and(|h| h.have.secrets == vec![id.to_owned()])
        })
    };

    let env1 = core.seal_secrets(&key, &[("tok", "r1", "first-value")]);
    let m1 = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env1}})));
    core.changed(&m1);
    assert!(
        wait_until(T, || in_use(&core, &env1)).await,
        "{:?}",
        edge.secrets.reason()
    );
    let config = core.config_id();
    let configs_before = edge.state.get().configs.clone();

    // Rotation: a new envelope, the same config.
    let env2 = core.seal_secrets(&key, &[("tok", "r2", "second-value")]);
    let m2 = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env2}})));
    assert_eq!(core.config_id(), config, "the config didn't change");
    core.changed(&m2);
    assert!(wait_until(T, || in_use(&core, &env2)).await);
    assert_eq!(edge.secrets.held().revisions["tok"], "r2");
    assert_eq!(edge.secrets.held().values["tok"], "second-value");
    assert_eq!(
        edge.state.get().configs,
        configs_before,
        "no config written for it"
    );
    // No value in what the edge writes: the stored envelope is sealed, 0600. It is in use first.
    assert!(wait_until(T, || stored_envelopes(&edge) == [env2.as_str()]).await);
    let stored = d.data.join(format!("secrets/{env2}.json"));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&stored).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for f in walk(&d.data) {
        let b = std::fs::read(&f).unwrap_or_default();
        let text = String::from_utf8_lossy(&b);
        assert!(
            !text.contains("second-value") && !text.contains("first-value"),
            "{}",
            f.display()
        );
    }
    r.shutdown().await;
    drop(core);

    // Core down: the stored envelope opens again at start.
    let r = start(&d, tuning(&d), |_| {}).await;
    assert_eq!(r.edge.secrets.have(), vec![env2.clone()]);
    assert_eq!(r.edge.secrets.held().values["tok"], "second-value");
    r.shutdown().await;

    // The key is lost: a new one is made and reported, with `secrets_unavailable` (key_lost)
    // until core seals an envelope to it.
    std::fs::remove_file(d.data.join("identity/secrets.key")).unwrap();
    let core = MockCore::start().await;
    write_edge_json(&d.config, Some(&core), json!({}));
    // Core still names the envelope sealed to the lost key (the edge holds it on disk).
    let m = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env2}})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert_eq!(edge.secrets.reason().as_deref(), Some("key_lost"));
    assert!(edge.secrets.have().is_empty(), "nothing opens without the key");
    assert!(wait_until(T, || core.edge_secrets_key().is_some_and(|k| k != key)).await);
    assert!(
        wait_until(T, || core.with(|s| s.hellos.last().is_some_and(|h| h
            .conditions
            .iter()
            .any(|c| c.kind == "secrets_unavailable"))))
        .await
    );
    let new_key = core.edge_secrets_key().unwrap();
    let env3 = core.seal_secrets(&new_key, &[("tok", "r2", "second-value")]);
    let m3 = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env3}})));
    assert_ne!(m3, m);
    core.changed(&m3);
    assert!(wait_until(T, || in_use(&core, &env3)).await);
    assert!(
        wait_until(T, || edge.secrets.reason().is_none()).await,
        "cleared once one opens"
    );

    // A rotation on the edge: the next heartbeat reports a new key, and the envelope sealed to
    // the one before still opens.
    let sock = d.run.join("edge.sock");
    let v = picket_edge::admin::call(&sock, "secrets-key.rotate", json!({}))
        .await
        .unwrap();
    let rotated = v["key"].as_str().unwrap().to_owned();
    assert_eq!(
        rotated,
        picket_api::envelope::key_id(&core_key_after(&core, &new_key).await)
    );
    let env4 = core.seal_secrets(&new_key, &[("tok", "r3", "third-value")]);
    let m4 = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env4}})));
    core.changed(&m4);
    assert!(
        wait_until(T, || in_use(&core, &env4)).await,
        "{:?}",
        edge.secrets.reason()
    );
    r.shutdown().await;
}

fn stored_envelopes(edge: &Edge) -> Vec<String> {
    let state = edge.state.get();
    state.secrets.iter().map(|s| s.id.clone()).collect()
}

/// Secrets rotated while neither the envelope nor `state.json` can be stored: the ones before stay for a
/// restart until both are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_that_cannot_be_stored_leave_the_ones_before_for_a_restart() {
    use std::os::unix::fs::PermissionsExt as _;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let name = |env: &str, flush: Option<&str>| {
        core.changed(&core.set_config(&config_doc(8, flush, json!({"secrets": {"id": env}}))));
    };
    let env1 = core.seal_secrets(&key, &[("tok", "r1", "first-value")]);
    name(&env1, None);
    assert!(wait_until(T, || stored_envelopes(&edge) == [env1.as_str()]).await);
    let stored = |id: &str| d.data.join(format!("secrets/{id}.json")).exists();
    let on_disk = || {
        let state = picket_edge::state::StateStore::load(&edge.layout.state_json()).unwrap();
        let ids: Vec<String> = state.get().secrets.iter().map(|s| s.id.clone()).collect();
        ids
    };
    let mode = |dir: &str, m: u32| {
        std::fs::set_permissions(d.data.join(dir), std::fs::Permissions::from_mode(m)).unwrap();
    };

    mode("secrets", 0o500);
    let env2 = core.seal_secrets(&key, &[("tok", "r2", "second-value")]);
    name(&env2, Some("1111111111111111"));
    // Requests are applied after the manifest's secrets.
    let flushed = |id: &str| edge.state.get().applied.flush_dns.as_deref() == Some(id);
    assert!(wait_until(T, || flushed("1111111111111111")).await);
    assert_eq!(edge.secrets.held().values["tok"], "second-value", "in use");
    // As each try to start the stored config does, while none runs.
    picket_edge::convergence::secrets_from_disk(&edge).await;
    assert_eq!(edge.secrets.held().values["tok"], "second-value", "still");
    assert!(on_disk() == [env1.as_str()] && stored(&env1));

    mode("secrets", 0o700);
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || on_disk() == [env2.as_str()] && !stored(&env1)).await);
    assert!(stored(&env2));
    r.shutdown().await;
}

/// An older envelope kept for one value gives back that one alone after a restart, also when the newer
/// envelope that replaced its other value can't be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_envelope_gives_back_only_what_it_was_kept_for() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let doc = |secrets: Option<&str>, stuck: bool| {
        let proxy = |name: &str| {
            json!({"protocol": "http", "address": "127.0.0.1:9", "username": "edge",
                   "password": format!("${{secret:{name}}}")})
        };
        let mut extra = json!({
            "profiles": {"default": {"upstream_group": "g"}},
            "upstreams": {"up": {"protocol": "udp", "ip": "127.0.0.1", "port": 9}},
            "upstream_groups": {"g": {"upstreams": ["up"], "strategy": "failover"}},
            "proxies": {"a": proxy("replaced"), "b": proxy("kept")},
        });
        if let Some(s) = secrets {
            extra["secrets"] = json!({"id": s});
        }
        if stuck {
            extra["bundles"] = json!({"block-common": "a".repeat(64)});
        }
        config_doc(if stuck { 16 } else { 8 }, None, extra)
    };
    core.set_config(&doc(None, false));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let env1 = core.seal_secrets(&key, &[("replaced", "r1", "old"), ("kept", "r1", "one")]);
    core.changed(&core.set_config(&doc(Some(&env1), false)));
    assert!(wait_until(T, || stored_envelopes(&edge) == [env1.as_str()]).await);
    // Core names another config, which can't go live yet, with a new value of one of them.
    let env2 = core.seal_secrets(&key, &[("replaced", "r2", "new")]);
    core.changed(&core.set_config(&doc(Some(&env2), true)));
    assert!(wait_until(T, || stored_envelopes(&edge) == [env2.as_str(), env1.as_str()]).await);
    let values = |edge: &Edge| BTreeMap::clone(&edge.secrets.held().values);
    let all = [("replaced", "new"), ("kept", "one")].map(|(n, v)| (n.to_owned(), v.to_owned()));
    assert_eq!(values(&edge), BTreeMap::from(all));
    r.shutdown().await;

    write_edge_json(&d.config, None, json!({}));
    std::fs::remove_file(d.data.join(format!("secrets/{env2}.json"))).unwrap();
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || !r.edge.secrets.held().values.is_empty()).await);
    let left = BTreeMap::from([("kept".to_owned(), "one".to_owned())]);
    assert_eq!(values(&r.edge), left);
    r.shutdown().await;
}

/// #122: a manifest that names no envelope ends `secrets_unavailable` and the record of the
/// stored envelope, whatever the edge holds then: here nothing, because the key it was sealed to
/// is lost. The condition resolves, and the next start opens nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_manifest_without_secrets_ends_their_condition_and_record() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let env = core.seal_secrets(&key, &[("tok", "r1", "first-value")]);
    let m = core.set_config(&config_doc(8, None, json!({"secrets": {"id": env}})));
    core.changed(&m);
    // Installation publishes the in-memory envelope before the state write completes.
    assert!(
        wait_until(T, || edge.secrets.have() == [env.as_str()]
            && stored_envelopes(&edge) == [env.as_str()])
        .await
    );
    r.shutdown().await;
    drop(core);

    // The key is lost; core now names no envelope (the config needs no secret).
    std::fs::remove_file(d.data.join("identity/secrets.key")).unwrap();
    let core = MockCore::start().await;
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.secrets.reason().is_none()
            && edge.state.get().secrets.is_empty())
        .await,
        "{:?} {:?}",
        edge.secrets.reason(),
        edge.state.get().secrets
    );
    assert!(edge.secrets.have().is_empty());
    // The stored envelope goes once `state.json` no longer names it (a crash between the two
    // leaves only a file the next prune deletes).
    let stored = d.data.join(format!("secrets/{env}.json"));
    assert!(
        wait_until(T, || !stored.exists()).await,
        "the stored envelope is gone"
    );
    r.shutdown().await;
    drop(core);

    // Core down: nothing to reopen, nothing unavailable.
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(r.edge.secrets.have().is_empty());
    assert_eq!(r.edge.secrets.reason(), None);
    r.shutdown().await;
}

/// The key the edge reports once it isn't `old`.
async fn core_key_after(
    core: &MockCore,
    old: &picket_api::envelope::PublicKey,
) -> picket_api::envelope::PublicKey {
    assert!(wait_until(T, || core.edge_secrets_key().is_some_and(|k| k != *old)).await);
    core.edge_secrets_key().unwrap()
}

/// Every file under `dir`.
fn walk(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_mismatch_is_refused() {
    let core = MockCore::start().await;
    let d = dirs();
    let other = support::core_identity();
    write_edge_json(
        &d.config,
        None,
        json!({"core_url": core.url(), "core_key": other.fingerprint}),
    );
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || r.edge.session.load().state == CoreState::KeyMismatch).await);
    assert!(core.with(|s| s.hellos.is_empty() && s.fetches.is_empty()));
    let err = r.edge.session.load().last_error.clone().unwrap();
    assert!(err.contains(&core.id.fingerprint), "{err}");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_and_fetches_treat_503_as_transient_and_403_as_not_approved() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    core.with(|s| {
        s.session_status = Some(503);
        s.config_unavailable = true;
        s.log_default = 503;
    });
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);

    // A 503 with Retry-After during startup is transient: stay Connecting, never NotApproved.
    assert!(
        wait_until(T, || {
            let s = edge.session.load();
            let c = edge.convergence.load();
            s.last_error.as_deref().is_some_and(|e| e.contains("503"))
                && c.last_error.as_deref().is_some_and(|e| e.contains("503"))
        })
        .await
    );
    assert_eq!(edge.session.load().state, CoreState::Connecting);

    // Recovery: session comes up and config converges.
    core.with(|s| {
        s.session_status = None;
        s.config_unavailable = false;
        s.log_default = 200;
    });
    assert!(
        wait_until(T, || {
            edge.session.load().state == CoreState::Connected
                && edge.active().config.is_some()
                && edge.convergence.load().last_error.is_none()
        })
        .await
    );

    // Mid-run 503 on reconnect, config fetch and log upload stays Connecting and recovers.
    let attempts_before = core.with(|s| s.log_attempts);
    core.with(|s| {
        s.session_status = Some(503);
        s.config_unavailable = true;
        s.log_default = 503;
    });
    core.kick();
    edge.fetch_now.notify_one();
    edge.logs
        .event("test", picket_edge::logs::fields(&[("n", 1.into())]));
    assert!(
        wait_until(T, || {
            let s = edge.session.load();
            let c = edge.convergence.load();
            s.last_error.as_deref().is_some_and(|e| e.contains("503"))
                && c.last_error.as_deref().is_some_and(|e| e.contains("503"))
                && core.with(|m| m.log_attempts > attempts_before)
        })
        .await
    );
    assert_eq!(edge.session.load().state, CoreState::Connecting);

    core.with(|s| {
        s.session_status = None;
        s.config_unavailable = false;
        s.log_default = 200;
    });
    assert!(
        wait_until(T, || {
            edge.session.load().state == CoreState::Connected
                && edge.convergence.load().last_error.is_none()
                && core.with(|s| s.logs.iter().any(|l| l["kind"] == "test" && l["n"] == 1))
        })
        .await
    );

    // A genuine 403 on the session still maps to NotApproved.
    core.with(|s| s.session_status = Some(403));
    core.kick();
    assert!(wait_until(T, || edge.session.load().state == CoreState::NotApproved).await);
    let err = edge.session.load().last_error.clone().unwrap();
    assert!(err.contains(&edge.identity.fingerprint), "{err}");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logs_carry_answers_spool_while_core_fails_and_drain_in_order() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || edge.active().config.is_some()).await);

    let ans = picket_edge::logs::Answer::new(bytes::Bytes::from_static(b"\x12\x34scrubbed-answer")).unwrap();
    let mut q = sample_q();
    q.decision = Decision::Allow;
    for _ in 0..3 {
        edge.logs.emit_query(
            q.clone(),
            picket_edge::logs::AnswerSlot::Attached(Arc::clone(&ans)),
        );
    }
    assert!(
        wait_until(T, || core.with(|s| s
            .logs
            .iter()
            .filter(|l| l["t"] == "q")
            .count()
            >= 3))
        .await
    );
    core.with(|s| {
        let first_q = s.logs.iter().position(|l| l["t"] == "q").unwrap();
        let first_a = s
            .logs
            .iter()
            .position(|l| l["t"] == "answer" && l["id"] == ans.id.as_str())
            .unwrap();
        assert!(first_a < first_q, "the answer travels ahead of its first record");
        assert_eq!(s.logs[first_q]["answer_id"], ans.id.as_str());
        assert_eq!(s.logs[first_q]["boot"], edge.boot.as_str());
    });

    // Core fails: after spool_after_s (1 s) the records go to the spool.
    core.with(|s| s.log_default = 503);
    for i in 0..5 {
        edge.logs
            .event("test", picket_edge::logs::fields(&[("n", i.into())]));
    }
    assert!(wait_until(T, || edge.log_control.status.load().spool_segments > 0).await);
    assert!(d.data.join("spool/security").read_dir().unwrap().next().is_some());
    // Back: the spool drains oldest first, then shipping returns to memory.
    core.with(|s| s.log_default = 200);
    assert!(
        wait_until(T, || edge.log_control.status.load().spool_segments == 0
            && edge.log_control.status.load().mode == "memory")
        .await
    );
    let ns: Vec<i64> = core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["kind"] == "test")
            .map(|l| l["n"].as_i64().unwrap())
            .collect()
    });
    assert_eq!(ns, vec![0, 1, 2, 3, 4]);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_batch_rejects_split_and_events_made_offline_arrive_after_restart() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || edge.active().config.is_some()).await);
    assert!(wait_until(T, || core.with(|s| s.log_batches >= 1)).await); // the activation event
    // 413 for the whole batch, then 400 for one half: split, resent, all arrive.
    core.with(|s| s.log_script.extend([413, 400]));
    for i in 0..4 {
        edge.logs
            .event("split", picket_edge::logs::fields(&[("n", i.into())]));
    }
    assert!(
        wait_until(T, || core.with(|s| s
            .logs
            .iter()
            .filter(|l| l["kind"] == "split")
            .count()
            == 4))
        .await
    );
    r.shutdown().await;

    // Events made while core is down spool at shutdown and arrive after the restart.
    core.with(|s| s.log_default = 503);
    let r = start(&d, tuning(&d), |_| {}).await;
    r.edge.logs.event("offline", picket_edge::logs::fields(&[]));
    r.edge
        .conditions
        .set(picket_api::session::condition_kind::MEMORY_LOW, None, None);
    tokio::time::sleep(Duration::from_millis(200)).await;
    r.shutdown().await;
    assert!(core.with(|s| !s.logs.iter().any(|l| l["kind"] == "offline")));
    core.with(|s| s.log_default = 200);
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["kind"] == "offline"))).await);
    assert!(core.with(|s| {
        s.logs
            .iter()
            .any(|l| l["t"] == "condition" && l["kind"] == "memory_low" && l["change"] == "appeared")
    }));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conditions_ride_in_hello_and_heartbeats() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    edge.conditions.set(
        picket_api::session::condition_kind::UPSTREAM_DOWN,
        Some("cloudflare"),
        None,
    );
    assert!(
        wait_until(T, || core.with(|s| s
            .heartbeats
            .last()
            .is_some_and(|h| h.conditions.iter().any(|c| c.kind == "upstream_down"))))
        .await
    );
    edge.conditions.clear(
        picket_api::session::condition_kind::UPSTREAM_DOWN,
        Some("cloudflare"),
    );
    assert!(
        wait_until(T, || core
            .with(|s| s.heartbeats.last().is_some_and(|h| h.conditions.is_empty())))
        .await
    );
    assert!(
        wait_until(T, || core.with(|s| s
            .logs
            .iter()
            .filter(|l| l["t"] == "condition" && l["kind"] == "upstream_down")
            .count()
            == 2))
        .await
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn development_edge_runs_as_an_ordinary_user_and_status_works() {
    let d = dirs();
    // pipelines.md §9: the developer's own edge.json, no core, no Picket accounts or services.
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let sock = d.run.join("edge.sock");
    assert_eq!(picket_edge::admin::socket_mode(&sock).unwrap().0, 0o600);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&d.run).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let v = picket_edge::admin::call(&sock, "status", json!({}))
        .await
        .unwrap();
    assert_eq!(v["edge_version"], picket_api::VERSION);
    assert_eq!(v["core"]["state"], "not_set_up");
    assert_eq!(v["listeners"], json!([]));
    assert!(v["firewall"].is_null());
    assert_eq!(v["fingerprint"], r.edge.identity.fingerprint.as_str());
    // `explain` works offline, but needs a config to explain against.
    let e = picket_edge::admin::call(&sock, "explain", json!({"name": "x"}))
        .await
        .unwrap_err();
    assert!(
        matches!(e, picket_edge::admin::CallError::Remote(ref a) if a.code == "not_ready"),
        "{e}"
    );
    // `update --check` with no config: nothing is offered, so nothing is installable.
    let v = picket_edge::admin::call(&sock, "update", json!({"check": true}))
        .await
        .unwrap();
    assert_eq!(v["running"], picket_api::VERSION);
    assert_eq!(v["installable"], false);
    assert!(v["offered"].is_null());
    let v = picket_edge::admin::call(&sock, "flush", json!({})).await.unwrap();
    assert_eq!(v["dns"], true);
    let v = picket_edge::admin::call(&sock, "allows.list", json!({}))
        .await
        .unwrap();
    assert_eq!(v, json!([]));
    r.shutdown().await;
    assert!(!sock.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_results_import_once_even_with_a_bad_version() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    std::fs::create_dir_all(d.result.parent().unwrap()).unwrap();
    std::fs::write(
        &d.result,
        json!({"result_id": "a1b2c3d4e5f60718", "request_id": "6666666666666666", "outcome": "failed",
               "stage": "readiness", "version": "", "at": picket_api::time::format_micros(&Timestamp::now())})
        .to_string(),
    )
    .unwrap();
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert_eq!(
        edge.state.get().applied.install_now.as_deref(),
        Some("6666666666666666"),
        "recorded at start"
    );
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .update
            .as_ref()
            .is_some_and(|u| u.result_id == "a1b2c3d4e5f60718"))
        .await
    );
    let evs = events(&core, "update_failed");
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0]["stage"], "readiness");
    assert_eq!(evs[0]["version"], "");
    // hello/heartbeats carry it as `update`.
    assert!(
        wait_until(T, || core
            .with(|s| s.heartbeats.last().is_some_and(|h| h.update.is_some())))
        .await
    );
    r.shutdown().await;
    // One result across restarts: imported once.
    let r = start(&d, tuning(&d), |_| {}).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(events(&core, "update_failed").len(), 1);
    r.shutdown().await;
}

/// The edge reports while it can't read what the updater wrote, and no longer once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_result_that_cannot_be_read_is_a_condition() {
    use std::os::unix::fs::PermissionsExt as _;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let told = || r.edge.conditions.is_set("update_result_unread", None);
    std::fs::create_dir_all(d.result.parent().unwrap()).unwrap();
    std::fs::write(&d.result, "{}").unwrap();
    let mode = |m| std::fs::set_permissions(&d.result, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    assert!(wait_until(T, told).await);
    mode(0o600);
    assert!(wait_until(T, || !told()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tofu_setup_pins_only_a_verified_key() {
    let core = MockCore::start().await;
    let d = dirs();
    let common = picket_edge::cli::Common {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    std::fs::create_dir_all(d.config.parent().unwrap()).unwrap();
    std::fs::write(&d.config, br#"{"updates_enabled": false, "x-keep": 1}"#).unwrap();
    // Declined: nothing written.
    let e = picket_edge::cli::setup(
        &common,
        Some(core.url()),
        None,
        None,
        false,
        None,
        &mut &b"n\n"[..],
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("not trusted"));
    assert!(!std::fs::read_to_string(&d.config).unwrap().contains("core_key"));
    // Accepted: the verified fingerprint is pinned, other fields kept.
    picket_edge::cli::setup(
        &common,
        Some(core.url()),
        None,
        Some("ucg-fiber".into()),
        false,
        None,
        &mut &b"y\n"[..],
    )
    .await
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&d.config).unwrap()).unwrap();
    assert_eq!(v["core_key"], core.id.fingerprint.as_str());
    assert_eq!(v["x-keep"], 1);
    let id = picket_edge::identity::load_existing(&picket_edge::paths::DataLayout::new(&d.data)).unwrap();
    assert_eq!(id.name, "ucg-fiber");
    // A name instead of an IP literal is refused, and an IPv4 address not written as a dotted
    // quad (octal here: it would dial 192.168.1.16).
    for bad in ["https://core.lan:7443", "https://192.168.1.020:7443"] {
        assert!(
            picket_edge::cli::setup(&common, Some(bad.into()), None, None, true, None, &mut &b""[..])
                .await
                .is_err(),
            "{bad}"
        );
    }
    // A server whose handshake isn't signed by the key it presents: no fingerprint is taken.
    let liar = MockCore::start_with(support::core_identity(), Some(())).await;
    let url = picket_edge::local_config::CoreUrl::parse(&liar.url()).unwrap();
    assert!(picket_edge::cli::tofu_fingerprint(&url, &id).await.is_err());
}

/// Core at another address: with the pinned key it is the same Core and nothing is asked. Any other key
/// is asked about, and changes nothing without a yes.
#[tokio::test]
async fn setup_asks_only_about_a_key_that_is_not_the_pinned_one() {
    let (core, other) = (MockCore::start().await, MockCore::start().await);
    let d = dirs();
    let common = picket_edge::cli::Common {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    std::fs::create_dir_all(d.config.parent().unwrap()).unwrap();
    let moved = json!({"core_url": "https://192.0.2.20:7443", "core_key": core.id.fingerprint});
    std::fs::write(&d.config, moved.to_string()).unwrap();
    let setup = async |core: &MockCore, mut answer: &[u8]| {
        picket_edge::cli::setup(&common, Some(core.url()), None, None, false, None, &mut answer).await
    };
    let read =
        || -> serde_json::Value { serde_json::from_slice(&std::fs::read(&d.config).unwrap()).unwrap() };
    let pinned = |core: &MockCore| json!({"core_url": core.url(), "core_key": core.id.fingerprint});

    setup(&core, b"").await.unwrap();
    assert_eq!(read(), pinned(&core));

    let e = setup(&other, b"").await.unwrap_err();
    assert!(e.to_string().contains("not trusted"), "{e}");
    assert_eq!(read(), pinned(&core));
    setup(&other, b"y\n").await.unwrap();
    assert_eq!(read(), pinned(&other));
}

/// `setup --ssd-dir` on its own changes only `ssd_dir`, without contacting core or making this
/// edge's identity; with core's address and key it goes in with them.
#[tokio::test]
async fn setup_ssd_dir_changes_only_that() {
    use std::os::unix::fs::PermissionsExt;
    let d = dirs();
    let common = picket_edge::cli::Common {
        config: Some(d.config.clone()),
        data_dir: Some(d.data.clone()),
        runtime_dir: d.run.clone(),
    };
    let setup = async |core: Option<&str>, key: Option<&str>, ssd: Option<&str>| {
        picket_edge::cli::setup(
            &common,
            core.map(Into::into),
            key.map(Into::into),
            None,
            false,
            ssd.map(Into::into),
            &mut &b""[..],
        )
        .await
    };
    let read = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(&d.config).unwrap()).unwrap()
    };

    // Before the first install, to opt out of the SSD it would find: nothing exists yet.
    setup(None, None, Some("none")).await.unwrap();
    assert_eq!(read(), json!({"ssd_dir": "none"}));
    assert!(!d.data.exists());

    let mut want = json!({"data_dir": "/mnt/data/picket", "x-keep": {"a": 1}, "updates_enabled": false});
    std::fs::write(&d.config, want.to_string()).unwrap();
    std::fs::set_permissions(&d.config, std::fs::Permissions::from_mode(0o600)).unwrap();
    setup(None, None, Some("/mnt/ssd/picket")).await.unwrap();
    want["ssd_dir"] = json!("/mnt/ssd/picket");
    assert_eq!(read(), want);
    let mode = std::fs::metadata(&d.config).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // The overlap is with edge.json's data_dir, whatever --data-dir says.
    let e = setup(None, None, Some("/mnt/data/picket/ssd")).await.unwrap_err();
    assert!(e.to_string().contains("overlaps data_dir"), "{e}");
    assert_eq!(read(), want);

    // With core's address and key: a refused path changes nothing; without the flag it stays.
    let (url, key) = (
        "https://192.0.2.20:7443",
        picket_api::ids::fingerprint_spki(b"core"),
    );
    assert!(setup(Some(url), Some(&key), Some("rel/x")).await.is_err());
    assert_eq!(read(), want);
    assert!(!d.data.exists());
    setup(Some(url), Some(&key), None).await.unwrap();
    want["core_url"] = json!(url);
    want["core_key"] = json!(key);
    assert_eq!(read(), want);
    setup(Some(url), Some(&key), Some("none")).await.unwrap();
    want["ssd_dir"] = json!("none");
    assert_eq!(read(), want);

    setup(None, None, Some("auto")).await.unwrap();
    want.as_object_mut().unwrap().remove("ssd_dir");
    assert_eq!(read(), want);
}

/// Without an `ssd_dir`, a UniFi edge has an SSD once `install` recorded one in `ssd-id`, and
/// `"none"` turns it off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unifi_edge_uses_the_ssd_install_recorded() {
    let d = dirs();
    for (recorded, ssd_dir, want) in [
        (false, json!(null), None),
        (true, json!(null), Some("/srv/picket")),
        (true, json!("none"), None),
    ] {
        write_edge_json(&d.config, None, json!({"ssd_dir": ssd_dir}));
        std::fs::create_dir_all(&d.data).unwrap();
        if recorded {
            std::fs::write(d.data.join("ssd-id"), "0123456789abcdef0123456789abcdef\n").unwrap();
        }
        let t = tuning(&d);
        let r = start(&d, t, |_| {}).await;
        let unavailable = || {
            let held = r.edge.conditions.snapshot();
            held.iter().any(|c| c.kind == "ssd_unavailable")
        };
        // This host has no such drive: the edge says so only if it should have one.
        assert!(wait_until(T, || unavailable() == want.is_some()).await);
        let v = picket_edge::commands::status(&r.edge);
        assert_eq!(v["paths"]["ssd_dir"], json!(want), "{recorded} {ssd_dir}");
        assert_eq!(v["ssd"].is_null(), want.is_none());
        let reason = r.edge.storage.diag_log().reason;
        assert_eq!(reason.as_deref() == Some("not_configured"), want.is_none());
        let waits = r.edge.storage.bundles_root().is_none();
        assert_eq!(waits, want.is_some());
        r.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firmware_self_check_holds_its_condition_across_restarts() {
    struct Flag(Arc<std::sync::atomic::AtomicBool>);
    #[async_trait]
    impl SelfCheck for Flag {
        fn name(&self) -> &'static str {
            "listeners"
        }
        async fn passes(&self, _e: &Edge) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let fw = d.data.join("version");
    std::fs::create_dir_all(&d.data).unwrap();
    std::fs::write(&fw, "UCGF.ipq9574.v6.0.17.1\n").unwrap();
    let mk = |d: &Dirs| {
        let mut t = tuning(d);
        t.firmware_file = fw.clone();
        t.firmware.window = Duration::from_millis(100);
        t.firmware.during = Duration::from_millis(20);
        t.firmware.after = Duration::from_millis(50);
        t
    };
    // First start records the firmware.
    let r = start(&d, mk(&d), |_| {}).await;
    assert!(
        wait_until(T, || r.edge.state.get().firmware.last.as_deref()
            == Some("UCGF.ipq9574.v6.0.17.1"))
        .await
    );
    r.shutdown().await;
    // A firmware change with a failing check: the condition after the window, the result kept.
    std::fs::write(&fw, "UCGF.ipq9574.v6.0.18.2\n").unwrap();
    let ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let o = Arc::clone(&ok);
    let r = start(&d, mk(&d), move |h| h.add_self_check(Arc::new(Flag(o)))).await;
    let kind = picket_api::session::condition_kind::FIRMWARE_CHECK_FAILED;
    assert!(wait_until(T, || r.edge.conditions.is_set(kind, None)).await);
    let c = r
        .edge
        .conditions
        .snapshot()
        .into_iter()
        .find(|c| c.kind == kind)
        .unwrap();
    assert_eq!(c.detail.unwrap()["failed"], json!(["listeners"]));
    assert!(r.edge.state.get().firmware.check.is_some());
    assert_eq!(
        r.edge.state.get().firmware.last.as_deref(),
        Some("UCGF.ipq9574.v6.0.17.1")
    );
    r.shutdown().await;
    // After a restart the failed result holds the condition from the start, until a pass.
    let mut t = mk(&d);
    t.firmware.window = Duration::from_secs(3600);
    let o = Arc::clone(&ok);
    let r = start(&d, t, move |h| h.add_self_check(Arc::new(Flag(o)))).await;
    assert!(wait_until(T, || r.edge.conditions.is_set(kind, None)).await);
    ok.store(true, Ordering::SeqCst);
    assert!(wait_until(T, || !r.edge.conditions.is_set(kind, None)).await);
    assert_eq!(
        r.edge.state.get().firmware.last.as_deref(),
        Some("UCGF.ipq9574.v6.0.18.2")
    );
    assert!(r.edge.state.get().firmware.check.is_none());
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_is_a_new_boot_with_totals_from_zero() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    r.edge.metrics.count_decision(Decision::Allow);
    let boot1 = r.edge.boot.clone();
    assert!(
        wait_until(T, || core
            .with(|s| s.heartbeats.iter().any(|h| h.metrics.queries == 1)))
        .await
    );
    r.shutdown().await;
    let r = start(&d, tuning(&d), |_| {}).await;
    assert_ne!(r.edge.boot, boot1);
    let boot2 = r.edge.boot.clone();
    assert!(wait_until(T, || core.with(|s| s.heartbeats.iter().any(|h| h.boot == boot2))).await);
    let hb = core.with(|s| {
        s.heartbeats
            .iter()
            .rev()
            .find(|h| h.boot == boot2)
            .cloned()
            .unwrap()
    });
    assert_eq!(hb.metrics.queries, 0);
    // Record seqs start again under the new boot.
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_cache_write_failures_keep_verified_bytes_but_stop_moves() {
    use picket_edge::bundles::store::{self, Tree};
    use picket_edge::logs::spool::Loc;

    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    r.shutdown().await;

    let bytes = b"verified object";
    let id = picket_api::ids::object_id(bytes);
    let head = picket_api::edge_api::keys::bundle_head("b", &id);
    let blob = store::blob_key(&id);
    core.with(|s| {
        s.objects.insert(head.clone(), bytes.to_vec());
        s.objects.insert(blob.clone(), bytes.to_vec());
    });
    // A regular file in the way makes directory creation fail even when running as root.
    let root = d.data.join("bundles");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("b"), b"obstruction").unwrap();
    edge.storage.recount();
    let before = edge.storage.disk.get(Loc::DataDir);
    for key in [&head, &blob] {
        let fetched = store::fetch_bytes(&edge, &[], Some(&root), Tree::Hot, "b", &id, key, 1024)
            .await
            .unwrap();
        assert_eq!(fetched, bytes);
    }
    let dest = store::head_path(&root, "b", &id);
    let error = store::place(&edge, &[], &dest, &id, &head, 1024, true)
        .await
        .unwrap_err();
    assert_eq!(error.stage, "store");
    assert_eq!(edge.storage.disk.get(Loc::DataDir), before);

    std::fs::remove_file(root.join("b")).unwrap();
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    std::fs::write(&dest, vec![0; 65536]).unwrap();
    edge.storage.recount();
    store::place(&edge, &[], &dest, &id, &head, 1024, true)
        .await
        .unwrap();
    assert_eq!(std::fs::read(dest).unwrap(), bytes);
    let charged = edge.storage.disk.get(Loc::DataDir);
    edge.storage.recount();
    assert_eq!(charged, edge.storage.disk.get(Loc::DataDir));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downloads_verify_blake3_and_size_and_csr_posts() {
    let core = MockCore::start().await;
    let d = dirs();
    let layout = picket_edge::paths::DataLayout::new(&d.data);
    std::fs::create_dir_all(&d.data).unwrap();
    let id = picket_edge::identity::load_or_create(&layout).unwrap();
    let url = picket_edge::local_config::CoreUrl::parse(&core.url()).unwrap();
    let client = picket_edge::core_client::CoreClient::new(url, &id, &core.id.fingerprint).unwrap();
    let good = vec![7u8; 100_000];
    let good_id = picket_api::ids::object_id(&good);
    let bad_id = picket_api::ids::object_id(b"something else");
    core.with(|s| {
        s.objects.insert(format!("blobs/{good_id}"), good.clone());
        s.objects.insert(format!("blobs/{bad_id}"), good.clone());
    });
    let dir = d.data.join("bundles");
    std::fs::create_dir_all(&dir).unwrap();
    let (send, charge) = tokio::sync::oneshot::channel();
    let p = client
        .download_object(
            &format!("blobs/{good_id}"),
            &dir,
            &good_id,
            1 << 20,
            &|_| Ok(()),
            move |delta| {
                send.send((std::thread::current().id(), delta)).unwrap();
            },
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), good);
    let (installer, delta) = charge.await.unwrap();
    assert_ne!(installer, std::thread::current().id());
    assert_eq!(
        delta,
        picket_edge::fsutil::allocated_bytes(&std::fs::metadata(&p).unwrap()) as i64
    );
    let e = client
        .download_object(
            &format!("blobs/{bad_id}"),
            &dir,
            &bad_id,
            1 << 20,
            &|_| Ok(()),
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("blake3"), "{e}");
    let e = client
        .download_object(
            &format!("blobs/{good_id}"),
            &dir,
            &good_id,
            1000,
            &|_| Ok(()),
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("over"), "{e}");
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![good_id.clone()],
        "no temporary file or bad blob left behind"
    );
    assert!(matches!(
        client
            .download_object("blobs/missing", &dir, &good_id, 1 << 20, &|_| Ok(()), |_| {})
            .await,
        Err(picket_edge::core_client::ClientError::NotFound)
    ));
    assert!(client.get_object("../etc/passwd", None, 10).await.is_err());
    let r = client
        .post_csr(&picket_api::edge_api::CsrRequest {
            csr_pem: "pem".into(),
            listener: "lan-doh".into(),
        })
        .await
        .unwrap();
    assert_eq!(r.not_after, "2027-12-01T00:00:00Z");
    assert_eq!(core.with(|s| s.csrs[0]["listener"].clone()), "lan-doh");
    // Pinned to another key: refused as a key mismatch, not "unreachable".
    let other = support::core_identity();
    let url = picket_edge::local_config::CoreUrl::parse(&core.url()).unwrap();
    let wrong = picket_edge::core_client::CoreClient::new(url, &id, &other.fingerprint).unwrap();
    match wrong.get_object("configs/x.json", None, 10).await {
        Err(picket_edge::core_client::ClientError::KeyMismatch { presented }) => {
            assert_eq!(presented, core.id.fingerprint)
        }
        other => panic!("{other:?}"),
    }
    // Nothing listening: unreachable, never a mismatch (even after one).
    let addr = core.addr;
    drop(core);
    let refused = async || tokio::net::TcpStream::connect(addr).await.is_err();
    let closed = async {
        while !refused().await {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(T, closed)
        .await
        .expect("core's listener closes");
    assert!(matches!(
        wrong.get_object("configs/x.json", None, 10).await,
        Err(picket_edge::core_client::ClientError::Unreachable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnects_keep_open_conditions_and_hello_counts_starts_during_an_outage() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.with(|s| s.hellos.len() == 1)).await);
    assert!(wait_until(T, || core.with(|s| !s.fetches.is_empty())).await);
    // The listener manager has reconciled this config (it clears `listener_failed` for listeners
    // the config doesn't name), so nothing else touches the condition set below.
    assert!(wait_until(T, || !edge.dns.listeners.local_addrs("lan-dns").is_empty()).await);
    let fetches = core.with(|s| s.fetches.len());
    edge.conditions.set(
        picket_api::session::condition_kind::LISTENER_FAILED,
        Some("lan-dot"),
        None,
    );
    // Core drops the session: the edge reconnects, says hello again and fetches again.
    core.kick();
    assert!(
        wait_until(T, || core.with(|s| s.hellos.len() == 2)).await,
        "reconnected"
    );
    let h = core.with(|s| s.hellos[1].clone());
    assert_eq!(h.starts, 0);
    assert_eq!(h.boot, edge.boot, "same process, same boot");
    assert!(
        h.conditions
            .iter()
            .any(|c| c.kind == "listener_failed" && c.key.as_deref() == Some("lan-dot")),
        "a lost session clears nothing"
    );
    assert!(wait_until(T, || core.with(|s| s.fetches.len() > fetches)).await);
    r.shutdown().await;

    // Two starts while core is down.
    let id = core.id.same();
    drop(core);
    for _ in 0..2 {
        let r = start(&d, tuning(&d), |_| {}).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        r.shutdown().await;
    }
    // Core is back with its key (at a new address): hello carries the starts since the session.
    let core = MockCore::start_with(id, None).await;
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || core.with(|s| !s.hellos.is_empty())).await);
    assert_eq!(core.with(|s| s.hellos[0].starts), 3);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_config_object_is_fetched_periodically_without_changed() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id1 = core.set_config(&config_doc(8, None, json!({})));
    let mut t = tuning(&d);
    t.convergence.every = Duration::from_millis(300);
    let r = start(&d, t, |_| {}).await;
    assert!(wait_until(T, || crate::support::live(&r.edge, id1.as_str())).await);
    // No `changed`: the periodic fetch (every 60 s in production) picks the new object up.
    let id2 = core.set_config(&config_doc(9, None, json!({})));
    assert!(wait_until(T, || crate::support::live(&r.edge, id2.as_str())).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_errors_are_retried_without_spooling_and_without_core_everything_spools() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&config_doc(8, None, json!({})));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);
    assert!(wait_until(T, || core.with(|s| s.log_batches >= 1)).await);
    core.with(|s| s.log_script.extend([500, 503]));
    r.edge.logs.event("retried", picket_edge::logs::fields(&[]));
    assert!(wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["kind"] == "retried"))).await);
    assert!(core.with(|s| s.log_script.is_empty()), "both errors were served");
    let st = r.edge.log_control.status.load();
    assert_eq!(
        (st.mode, st.spool_segments),
        ("memory", 0),
        "within spool_after_s: no spool"
    );
    r.shutdown().await;

    // A development edge without core: every record goes to the spool.
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    r.edge.logs.event("offline", picket_edge::logs::fields(&[]));
    assert!(wait_until(T, || r.edge.log_control.status.load().spool_segments > 0).await);
    assert_eq!(r.edge.log_control.status.load().mode, "spool");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_edge_on_the_same_runtime_directory_is_refused_before_it_writes_anything() {
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let state_before = std::fs::read(d.data.join("state.json")).unwrap();
    let second = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d),
        |_| {},
    )
    .await;
    let Err(e) = second else {
        panic!("a second edge started")
    };
    assert!(format!("{e:#}").contains("another picket-edge"), "{e:#}");
    assert_eq!(
        std::fs::read(d.data.join("state.json")).unwrap(),
        state_before,
        "the running edge's state.json untouched (ready_version, starts)"
    );
    let v = picket_edge::admin::call(&d.run.join("edge.sock"), "status", json!({}))
        .await
        .unwrap();
    assert_eq!(v["boot"], r.edge.boot.as_str(), "the first edge keeps its socket");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_commands_that_panic_or_hang_answer_an_error() {
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    r.edge.admin.register("boom", |_e, _a| async move {
        if std::hint::black_box(true) {
            panic!("kaboom");
        }
        Ok(json!(null))
    });
    r.edge.admin.register("hang", |_e, _a| async move {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        Ok(json!(null))
    });
    let sock = d.run.join("edge.sock");
    // A panic must win over the timeout even where unwinding is slow (CI sets RUST_BACKTRACE,
    // and capturing a backtrace can take longer than a short timeout), so only the hang case
    // runs under the short one.
    for (cmd, want, timeout) in [
        ("boom", "kaboom", Duration::from_secs(30)),
        ("hang", "didn't finish", Duration::from_millis(100)),
    ] {
        r.edge.admin.set_timeout(timeout);
        match picket_edge::admin::call(&sock, cmd, json!({})).await {
            Err(picket_edge::admin::CallError::Remote(a)) => {
                assert_eq!(a.code, "internal");
                assert!(a.message.contains(want), "{a}");
            }
            other => panic!("{cmd}: {other:?}"),
        }
    }
    assert!(
        picket_edge::admin::call(&sock, "status", json!({})).await.is_ok(),
        "the socket keeps serving"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firmware_self_check_needs_bound_listeners_and_fails_a_hung_check() {
    struct Hung;
    #[async_trait]
    impl SelfCheck for Hung {
        fn name(&self) -> &'static str {
            "redirect"
        }
        async fn passes(&self, _e: &Edge) -> bool {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            true
        }
    }
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let fw = d.data.join("version");
    std::fs::create_dir_all(&d.data).unwrap();
    std::fs::write(&fw, "UCGF.ipq9574.v6.0.17.1\n").unwrap();
    let mk = |d: &Dirs| {
        let mut t = tuning(d);
        t.firmware_file = fw.clone();
        t.firmware.window = Duration::from_millis(50);
        t.firmware.during = Duration::from_millis(20);
        t.firmware.after = Duration::from_millis(50);
        t.firmware.check_timeout = Duration::from_millis(50);
        t
    };
    let r = start(&d, mk(&d), |_| {}).await;
    assert!(wait_until(T, || r.edge.state.get().firmware.last.is_some()).await);
    r.shutdown().await;
    std::fs::write(&fw, "UCGF.ipq9574.v6.0.18.2\n").unwrap();
    let r = start(&d, mk(&d), |h| h.add_self_check(Arc::new(Hung))).await;
    let kind = picket_api::session::condition_kind::FIRMWARE_CHECK_FAILED;
    let failed = |r: &Running| {
        r.edge
            .conditions
            .snapshot()
            .into_iter()
            .find(|c| c.kind == kind)
            .and_then(|c| c.detail)
            .map(|d| d["failed"].clone())
    };
    // No config, so no listener is bound; and the helper's check never answers.
    assert!(wait_until(T, || failed(&r) == Some(json!(["listeners", "redirect"]))).await);
    // `ready_version` alone isn't enough: the data path's check wants its listeners bound
    // (tests/dns.rs passes it with a bound listener).
    r.edge.state.mark_ready(picket_api::VERSION).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(failed(&r), Some(json!(["listeners", "redirect"])));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_runs_a_development_edge_and_the_cli_reaches_it() {
    use std::process::{Command, Stdio};
    let bin = env!("CARGO_BIN_EXE_picket-edge");
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path();
    std::fs::create_dir_all(cwd.join("dev")).unwrap();
    std::fs::write(cwd.join("dev/edge.json"), br#"{"updates_enabled": false}"#).unwrap();
    // pipelines.md §9: relative paths, an ordinary user, no systemd.
    let flags = [
        "--config",
        "./dev/edge.json",
        "--data-dir",
        "./dev/edge",
        "--runtime-dir",
        "./dev/run",
    ];
    let cmd = |args: &[&str]| {
        let mut c = Command::new(bin);
        c.current_dir(cwd)
            .args(args)
            .args(flags)
            .env_remove("NOTIFY_SOCKET")
            .env_remove("WATCHDOG_USEC")
            .env_remove("RUST_LOG")
            .env_remove("PICKET_EDGE_SERVICE");
        c
    };
    // Stopped during its start, it ends at once.
    let mut early = cmd(&["run"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = std::io::BufReader::new(early.stderr.take().unwrap());
    let status = tokio::task::spawn_blocking(move || {
        use std::io::BufRead as _;
        use std::os::unix::process::ExitStatusExt as _;
        let mut lines = log.lines();
        lines.next().unwrap().unwrap();
        let pid = rustix::process::Pid::from_child(&early);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        lines.map_while(Result::ok).for_each(drop);
        let status = early.wait().unwrap();
        // Before the edge watches for it, the signal ends it by itself.
        (status.code() == Some(0) || status.signal() == Some(15), status)
    });
    let (clean, status) = status.await.unwrap();
    assert!(clean, "{status:?}");
    let sock = cwd.join("dev/run/edge.sock");
    // It may have come as far as its socket.
    if sock.exists() {
        std::fs::remove_file(&sock).unwrap();
    }
    let mut child = cmd(&["run"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_until(T, || sock.exists()).await, "admin socket");
    let out = cmd(&["status", "--json"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["edge_version"], picket_api::VERSION);
    assert_eq!(v["paths"]["runtime_dir"], "./dev/run");
    assert!(v["memory"]["swap"]["disk"].is_object(), "{v}");
    assert!(v["memory"]["swap"]["zram"].is_object(), "{v}");
    let out = cmd(&["status"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("picket-edge"), "{text}");
    assert!(text.contains("swap "), "{text}");
    // `key` prints the identity the running edge uses.
    let out = cmd(&["key"]).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        v["fingerprint"].as_str().unwrap()
    );
    // A second edge with the same runtime directory exits at once.
    let out = cmd(&["run"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("another picket-edge"));
    // SIGTERM: a clean exit, the socket removed.
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&child),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "{status:?}");
    assert!(!sock.exists());
    let out = cmd(&["status"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("isn't running"));
}

fn sample_q() -> picket_api::logs::QueryRecord {
    serde_json::from_value(json!({
        "t": "q", "ts": "2026-11-13T10:22:01.123456Z", "boot": "x", "seq": 0,
        "listener": "lan-dns", "proto": "udp", "source_addr": "192.168.1.140", "qname": "example.com", "qtype": "A",
        "rcode": "NOERROR", "decision": "allow"
    }))
    .map(|r: picket_api::logs::LogRecord| match r {
        picket_api::logs::LogRecord::Query(q) => *q,
        _ => unreachable!(),
    })
    .unwrap()
}

/// A kill for memory core hasn't heard of yet (#56): every start holds `oom_killed` again until
/// a report carrying it reaches core, so a restart, or an hour without core, doesn't lose it.
/// Once core has it, a start that found no new kill holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kill_for_memory_is_held_until_core_has_had_it() {
    use picket_edge::oom::{ExitNote, note_exit};
    let held =
        |r: &Running| {
            r.edge.conditions.snapshot().iter().any(|c| {
                c.kind == "oom_killed" && c.detail.as_ref().is_some_and(|d| d["source"] == "systemd")
            })
        };
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    std::fs::create_dir_all(&d.data).unwrap();
    let layout = picket_edge::paths::DataLayout::new(&d.data);
    let note = ExitNote {
        result: "oom-kill".into(),
        code: "killed".into(),
        status: "KILL".into(),
        at: None,
        version: picket_api::release_version().to_owned(),
        ready: None,
    };
    assert!(note_exit(&layout, &note).unwrap());
    // No core: the kill is found, held, and not delivered.
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(
        wait_until(T, || held(&r)).await,
        "{:?}",
        r.edge.conditions.snapshot()
    );
    assert!(r.edge.state.get().oom_kill.as_ref().is_some_and(|o| !o.delivered));
    r.shutdown().await;
    // A clean restart, still without core: no new kill, held again.
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(
        wait_until(T, || held(&r)).await,
        "{:?}",
        r.edge.conditions.snapshot()
    );
    r.shutdown().await;
    // With core: the hello carries it, so it is delivered.
    let core = MockCore::start().await;
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .oom_kill
            .as_ref()
            .is_some_and(|o| o.delivered))
        .await,
        "{:?}",
        edge.state.get().oom_kill
    );
    assert!(
        core.with(|s| s
            .hellos
            .iter()
            .map(|h| &h.conditions)
            .chain(s.heartbeats.iter().map(|h| &h.conditions))
            .any(|c| c.iter().any(|c| c.kind == "oom_killed"))),
        "core had it"
    );
    r.shutdown().await;
    // Delivered, and no new kill: nothing is held.
    let r = start(&d, tuning(&d), |_| {}).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!held(&r), "{:?}", r.edge.conditions.snapshot());
    r.shutdown().await;
}

/// A DoT server on loopback for `upstream.test` answering every query (QR set, no records),
/// with its certificate (PEM) and how many connections it accepted.
async fn dot_fixture() -> (std::net::SocketAddr, String, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["upstream.test".to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
    let cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut s) = tls.accept(tcp).await else { return };
                while let Ok(len) = s.read_u16().await {
                    let mut q = vec![0; usize::from(len)];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    q[2] |= 0x80;
                    let mut framed = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&q);
                    if s.write_all(&framed).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, cert.pem(), accepts)
}

/// The `Proxy-Authorization` value for `user_pass` (`user:password`).
fn basic(user_pass: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(user_pass)
    )
}

/// An HTTP CONNECT proxy on loopback that admits only `require`'s current `Proxy-Authorization`
/// and records each one it was sent. A destination name is connected to at loopback.
async fn auth_proxy(
    require: Arc<std::sync::Mutex<String>>,
) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let (log, require) = (Arc::clone(&log), Arc::clone(&require));
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = c.read_u8().await else { return };
                    head.push(b);
                }
                let head = String::from_utf8(head).unwrap();
                let auth = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Proxy-Authorization: "))
                    .unwrap_or_default()
                    .to_owned();
                log.lock().unwrap().push(auth.clone());
                if auth != *require.lock().unwrap() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "test proxy; the client may hang up"
                    )]
                    let _ = c
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }
                // An address as is; a name (a provider's API, tunnelled by name) at loopback.
                let (host, port) = head.split(' ').nth(1).unwrap().rsplit_once(':').unwrap();
                let ip = host
                    .parse::<std::net::IpAddr>()
                    .unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
                let target = std::net::SocketAddr::new(ip, port.parse().unwrap());
                let Ok(mut up) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                if c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                    return;
                }
                #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    (addr, seen)
}

/// #66: an edge whose profile forwards through a group with an HTTP proxy restarts without core,
/// its route rebuilt from the stored config and its credentials from the stored envelope, and
/// still resolves through the proxy; a credential rotated in a new envelope reaches the running
/// route through the manifest, the connection opened with the old one isn't reused, and nothing
/// connects to the upstream directly when the proxy refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routed_group_restarts_offline_and_follows_a_credential_rotation() {
    let (dot, dot_pem, dot_accepts) = dot_fixture().await;
    let require = Arc::new(std::sync::Mutex::new(basic("edge:one")));
    let (proxy, seen) = auth_proxy(Arc::clone(&require)).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let routed = |secrets: Option<&str>| {
        let mut extra = json!({
            "profiles": {"default": {"upstream_group": "g"}},
            "upstreams": {"dot": {"protocol": "dot", "ip": "127.0.0.1", "port": dot.port(),
                                  "tls_host": "upstream.test", "trust_store": dot_pem}},
            "upstream_groups": {"g": {"upstreams": ["dot"], "strategy": "failover", "proxy": "relay"}},
            "proxies": {"relay": {"protocol": "http", "address": proxy.to_string(),
                                  "username": "edge", "password": "${secret:relay_pw}"}},
        });
        if let Some(s) = secrets {
            extra["secrets"] = json!({"id": s});
        }
        config_doc(8, None, extra)
    };
    core.set_config(&routed(None));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let env1 = core.seal_secrets(&key, &[("relay_pw", "r1", "one")]);
    let m1 = core.set_config(&routed(Some(&env1)));
    core.changed(&m1);
    let edge = Arc::clone(&r.edge);
    // In use before it is stored: a restart needs it stored.
    assert!(wait_until(T, || stored_envelopes(&edge) == [env1.as_str()]).await);
    assert!(
        wait_until(T, || edge.dns.pool.group("g").is_some()).await,
        "the routed group runs"
    );
    let ask = |edge: &Edge| {
        let pool = Arc::clone(&edge.dns.pool);
        async move {
            let req = picket_edge::dns::upstream::ResolveRequest {
                group: pool.group("g").unwrap(),
                qname: picket_wire::WireName::from_text("routed.example").unwrap(),
                qtype: 1,
                qclass: 1,
                do_up: true,
                cd: false,
                exclude: None,
                reject_stale: false,
                fail_fast: false,
            };
            pool.resolve(&req).await.is_ok()
        }
    };
    assert!(ask(&edge).await, "resolved through the proxy");
    assert_eq!(*seen.lock().unwrap(), [basic("edge:one")]);
    r.shutdown().await;
    drop(core);

    // Core is gone: the stored config and envelope rebuild the route at start.
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.dns.pool.group("g").is_some()).await,
        "the stored config runs"
    );
    assert_eq!(edge.secrets.have(), [env1.as_str()]);
    assert!(
        wait_until(T, || edge.dns.pool.routes.get("relay").is_some()).await,
        "the stored config's proxy"
    );
    // The credentials come from the stored envelope, installed after the routes have them.
    assert!(wait_until(T, || edge.secrets.held().envelope.is_some()).await);
    assert!(ask(&edge).await, "resolved through the proxy without core");
    assert_eq!(seen.lock().unwrap().len(), 2);
    r.shutdown().await;

    // Core rotates the credential: a new envelope, the same config.
    let core = MockCore::start().await;
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&routed(Some(&env1)));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    assert!(wait_until(T, || edge.dns.pool.group("g").is_some()).await);
    assert!(ask(&edge).await);
    *require.lock().unwrap() = basic("edge:two");
    let key = core.edge_secrets_key().unwrap();
    let env2 = core.seal_secrets(&key, &[("relay_pw", "r2", "two")]);
    let m2 = core.set_config(&routed(Some(&env2)));
    core.changed(&m2);
    assert!(wait_until(T, || edge.secrets.have() == [env2.as_str()]).await);
    // The connection opened with the old credential isn't reused.
    assert!(ask(&edge).await, "resolved with the rotated credential");
    assert_eq!(
        seen.lock().unwrap().last().map(String::as_str),
        Some(basic("edge:two").as_str())
    );

    // The proxy refuses (a credential it no longer takes): the query fails and nothing reaches
    // the upstream directly.
    *require.lock().unwrap() = "Basic none".to_owned();
    let accepted = dot_accepts.load(Ordering::SeqCst);
    edge.dns
        .pool
        .routes
        .set_secrets(Arc::new([("relay_pw".to_owned(), "three".to_owned())].into()));
    assert!(!ask(&edge).await, "refused by the proxy");
    assert_eq!(
        dot_accepts.load(Ordering::SeqCst),
        accepted,
        "nothing connected directly"
    );
    r.shutdown().await;
}

/// #2517: a config that can't go live yet and no longer names the proxy's secret leaves the
/// running config its value, also over a restart without core. The value goes with that config, or
/// at once when core withdraws it from the running config itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_config_leaves_the_running_one_its_secrets() {
    let (dot, dot_pem, _) = dot_fixture().await;
    let require = Arc::new(std::sync::Mutex::new(basic("edge:one")));
    let (proxy, _) = auth_proxy(Arc::clone(&require)).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let doc = |routed: bool, flush: Option<&str>, secrets: Option<&str>, stuck: bool| {
        let mut extra = json!({
            "profiles": {"default": {"upstream_group": "g"}},
            "upstreams": {"dot": {"protocol": "dot", "ip": "127.0.0.1", "port": dot.port(),
                                  "tls_host": "upstream.test", "trust_store": dot_pem}},
            "upstream_groups": {"g": {"upstreams": ["dot"], "strategy": "failover"}},
        });
        if routed {
            extra["upstream_groups"]["g"]["proxy"] = json!("relay");
            extra["proxies"] = json!({"relay": {"protocol": "http", "address": proxy.to_string(),
                                  "username": "edge", "password": "${secret:relay_pw}"}});
        }
        if let Some(s) = secrets {
            extra["secrets"] = json!({"id": s});
        }
        if stuck {
            extra["bundles"] = json!({"block-common": "a".repeat(64)});
        }
        config_doc(8, flush, extra)
    };
    let ask = |edge: &Edge| {
        let pool = Arc::clone(&edge.dns.pool);
        async move {
            let req = picket_edge::dns::upstream::ResolveRequest {
                group: pool.group("g").unwrap(),
                qname: picket_wire::WireName::from_text("routed.example").unwrap(),
                qtype: 1,
                qclass: 1,
                do_up: true,
                cd: false,
                exclude: None,
                reject_stale: false,
                fail_fast: false,
            };
            pool.resolve(&req).await.is_ok()
        }
    };
    // Requests are applied after the manifest's secrets.
    let flushed = |edge: &Edge, id: &str| edge.state.get().applied.flush_dns.as_deref() == Some(id);

    core.set_config(&doc(true, None, None, false));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let env1 = core.seal_secrets(&key, &[("relay_pw", "r1", "one"), ("gone", "r1", "unused")]);
    core.changed(&core.set_config(&doc(true, None, Some(&env1), false)));
    assert!(
        wait_until(T, || edge.secrets.have() == [env1.as_str()]
            && edge.dns.pool.group("g").is_some())
        .await
    );
    let running = edge.active().config_hash.clone();
    assert!(ask(&edge).await, "resolved through the proxy");

    // The group goes direct, and no secret is named any more.
    core.changed(&core.set_config(&doc(false, Some("1111111111111111"), None, true)));
    assert!(wait_until(T, || flushed(&edge, "1111111111111111")).await);
    assert_eq!(edge.active().config_hash, running, "the old config runs");
    assert!(ask(&edge).await, "its proxy keeps the password");
    assert_eq!(
        edge.secrets.held().values.keys().collect::<Vec<_>>(),
        ["relay_pw"]
    );
    assert!(edge.secrets.have().is_empty(), "core's envelope isn't in use");

    // The waiting config names another secret: it is taken at once, beside the kept one.
    let env2 = core.seal_secrets(&key, &[("other", "r1", "value")]);
    core.changed(&core.set_config(&doc(false, Some("2222222222222222"), Some(&env2), true)));
    assert!(wait_until(T, || flushed(&edge, "2222222222222222")).await);
    assert_eq!(edge.secrets.have(), [env2.as_str()]);
    assert_eq!(edge.secrets.held().values["other"], "value");
    assert!(ask(&edge).await);
    assert_eq!(stored_envelopes(&edge), [env2.clone(), env1.clone()]);
    r.shutdown().await;

    // Core is gone: the stored config starts with the value it needs.
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || edge.dns.pool.group("g").is_some()).await);
    assert_eq!(edge.active().config_hash, running);
    assert!(ask(&edge).await, "resolved through the proxy without core");
    r.shutdown().await;

    // The new config goes live: the old one's value goes with the old one.
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&doc(false, None, Some(&env2), false));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config_hash != running
            && stored_envelopes(&edge) == [env2.clone()])
        .await
    );
    assert!(!edge.secrets.held().values.contains_key("relay_pw"));
    let stored = d.data.join(format!("secrets/{env1}.json"));
    assert!(wait_until(T, || !stored.exists()).await);

    // Core withdraws the value from the config that runs.
    let env3 = core.seal_secrets(&key, &[("relay_pw", "r2", "one")]);
    core.changed(&core.set_config(&doc(true, None, Some(&env3), false)));
    assert!(
        wait_until(T, || edge.active().config_hash == running
            && edge.secrets.have() == [env3.as_str()])
        .await
    );
    assert!(ask(&edge).await);
    core.changed(&core.set_config(&doc(true, Some("3333333333333333"), None, false)));
    assert!(wait_until(T, || flushed(&edge, "3333333333333333")).await);
    assert!(edge.secrets.held().values.is_empty());
    assert!(!ask(&edge).await, "the proxy refuses");
    r.shutdown().await;
}

/// An HTTPS API on loopback for `api.example` answering every request with `{"risk": 9}`, with
/// its certificate (PEM) and how many connections it accepted.
async fn api_fixture() -> (std::net::SocketAddr, String, Arc<std::sync::atomic::AtomicUsize>) {
    use http_body_util::Full;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["api.example".to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(s) = tls.accept(tcp).await else { return };
                let svc = hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                        bytes::Bytes::from_static(br#"{"risk": 9}"#),
                    )))
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test server; the client may hang up"
                )]
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, cert.pem(), accepts)
}

/// #66: an edge with an HTTP lookup provider routed through a proxy restarts without core, the
/// provider's route rebuilt from the stored config and its credentials from the stored envelope,
/// and still looks up through the proxy; a credential rotated in a new envelope reaches its next
/// request, and nothing reaches the API directly when the proxy refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxied_lookup_provider_restarts_offline_and_follows_a_credential_rotation() {
    use picket_lookup::{Source, SyncRequest, SyncResult};
    let (dot, dot_pem, _) = dot_fixture().await;
    let (api, api_pem, api_accepts) = api_fixture().await;
    let require = Arc::new(std::sync::Mutex::new(basic("edge:one")));
    let (proxy, seen) = auth_proxy(Arc::clone(&require)).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let proxied = |secrets: Option<&str>| {
        let mut extra = json!({
            "profiles": {"default": {"upstream_group": "g",
                "lookup_providers": [{"provider": "api", "timing": "before_answer"}]}},
            "upstreams": {"dot": {"protocol": "dot", "ip": "127.0.0.1", "port": dot.port(),
                                  "tls_host": "upstream.test", "trust_store": dot_pem}},
            "upstream_groups": {"g": {"upstreams": ["dot"], "strategy": "failover"}},
            "proxies": {"relay": {"protocol": "http", "address": proxy.to_string(),
                                  "username": "edge", "password": "${secret:relay_pw}"}},
            "lookup_providers": {"api": {"module": "http_json", "cache_generation": "0123456789abcdef",
                "config": {"url": format!("https://api.example:{}/{{domain}}", api.port()),
                           "verdict": {"path": "$.risk", "block_if": ">= 7"}},
                "proxy": "relay", "trust_store": api_pem, "retries": false,
                "before_answer_timeout_ms": 3000}},
        });
        if let Some(s) = secrets {
            extra["secrets"] = json!({"id": s});
        }
        config_doc(8, None, extra)
    };
    let look = |edge: &Edge, name: &'static str| {
        let client = edge.dns.lookups.get("api").unwrap();
        async move {
            client
                .lookup_sync(SyncRequest {
                    name,
                    deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                    call: picket_lookup::Call::OnMiss,
                    tag: None,
                })
                .await
                .result
        }
    };
    let called = |r: &SyncResult| {
        matches!(
            r,
            SyncResult::Verdict {
                source: Source::Call,
                ..
            }
        )
    };
    core.set_config(&proxied(None));
    let r = start(&d, tuning(&d), |_| {}).await;
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let key = core.edge_secrets_key().unwrap();
    let env1 = core.seal_secrets(&key, &[("relay_pw", "r1", "one")]);
    let m1 = core.set_config(&proxied(Some(&env1)));
    core.changed(&m1);
    let edge = Arc::clone(&r.edge);
    // In use before it is stored: a restart needs it stored.
    assert!(wait_until(T, || stored_envelopes(&edge) == [env1.as_str()]).await);
    assert!(
        wait_until(T, || edge.dns.lookups.get("api").is_some()).await,
        "the provider runs"
    );
    let a = look(&edge, "one.example").await;
    assert!(called(&a), "looked up through the proxy: {a:?}");
    assert_eq!(*seen.lock().unwrap(), [basic("edge:one")]);
    r.shutdown().await;
    drop(core);

    // Core is gone: the stored config and envelope rebuild the provider's route at start.
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.dns.lookups.get("api").is_some()).await,
        "the stored config runs"
    );
    assert_eq!(edge.secrets.have(), [env1.as_str()]);
    assert!(
        wait_until(T, || edge.dns.pool.routes.get("relay").is_some()).await,
        "the stored config's proxy"
    );
    assert!(wait_until(T, || edge.secrets.held().envelope.is_some()).await);
    let a = look(&edge, "two.example").await;
    assert!(called(&a), "looked up through the proxy without core: {a:?}");
    assert_eq!(seen.lock().unwrap().len(), 2);
    r.shutdown().await;

    // Core rotates the credential: a new envelope, the same config.
    let core = MockCore::start().await;
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&proxied(Some(&env1)));
    let r = start(&d, tuning(&d), |_| {}).await;
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    assert!(wait_until(T, || edge.dns.lookups.get("api").is_some()).await);
    assert!(wait_until(T, || edge.secrets.held().envelope.is_some()).await);
    assert!(called(&look(&edge, "three.example").await));
    *require.lock().unwrap() = basic("edge:two");
    let key = core.edge_secrets_key().unwrap();
    let env2 = core.seal_secrets(&key, &[("relay_pw", "r2", "two")]);
    let m2 = core.set_config(&proxied(Some(&env2)));
    core.changed(&m2);
    assert!(wait_until(T, || edge.secrets.have() == [env2.as_str()]).await);
    // The connection opened with the old credential isn't reused.
    let a = look(&edge, "four.example").await;
    assert!(called(&a), "looked up with the rotated credential: {a:?}");
    assert_eq!(
        seen.lock().unwrap().last().map(String::as_str),
        Some(basic("edge:two").as_str())
    );

    // The proxy refuses (a credential it no longer takes): the lookup fails and nothing reaches
    // the API directly.
    *require.lock().unwrap() = "Basic none".to_owned();
    let accepted = api_accepts.load(Ordering::SeqCst);
    edge.dns
        .pool
        .routes
        .set_secrets(Arc::new([("relay_pw".to_owned(), "three".to_owned())].into()));
    let a = look(&edge, "five.example").await;
    assert!(
        matches!(a, SyncResult::Error { .. }),
        "refused by the proxy: {a:?}"
    );
    assert_eq!(
        api_accepts.load(Ordering::SeqCst),
        accepted,
        "nothing reached the API directly"
    );
    r.shutdown().await;
}
