//! The helper socket end to end, over real Unix sockets with the fake backend
//! (edge-firewall.md §4 "Socket", "Watchdog"; edge.md §15).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::fx;
use picket_edge_helper::engine::{self, Cmd, Engine};
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::fast::{self, FastHandle};
use picket_edge_helper::iptables::{Family, Platform, TableName};
use picket_edge_helper::server::{self, Server, ServerConfig, codec};
use picket_edge_helper::shared::Shared;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_util::codec::{Decoder, Encoder};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

struct H {
    path: PathBuf,
    b: Arc<FakeBackend>,
    fast: FastHandle,
    shared: Arc<Shared>,
    engine: SyncSender<Cmd>,
    srv: Arc<Server<FakeBackend>>,
    _dir: tempfile::TempDir,
    _stop: watch::Sender<bool>,
}

fn harness(cfg: ServerConfig) -> H {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("helper.sock");
    let b = Arc::new(FakeBackend::new());
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    b.set_table(
        Family::V6,
        TableName::Filter,
        &fx("filter6-block-all-reject.rules"),
    );
    let shared = Shared::new();
    let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
    e.startup();
    let (etx, erx) = sync_channel::<Cmd>(16);
    std::thread::spawn(move || engine::run(e, erx));
    let fast = fast::spawn(b.clone(), shared.clone(), etx.clone()).expect("the fast worker starts");
    let l = server::bind(&path, None).unwrap();
    let l = tokio::net::UnixListener::from_std(l).unwrap();
    let (stop, rx) = watch::channel(false);
    let srv = Server::new(b.clone(), shared.clone(), etx.clone(), fast.clone(), cfg);
    tokio::spawn(srv.clone().serve(l, rx));
    H {
        path,
        b,
        fast,
        shared,
        engine: etx,
        srv,
        _dir: dir,
        _stop: stop,
    }
}

fn admin_cfg() -> ServerConfig {
    ServerConfig {
        admin_uid: me(),
        ..ServerConfig::default()
    }
}

struct Client {
    s: UnixStream,
    buf: BytesMut,
    id: u64,
}

impl Client {
    async fn connect(h: &H) -> Client {
        Client {
            s: UnixStream::connect(&h.path).await.unwrap(),
            buf: BytesMut::new(),
            id: 0,
        }
    }
    async fn send_raw(&mut self, payload: Vec<u8>) {
        let mut out = BytesMut::new();
        codec().encode(Bytes::from(payload), &mut out).unwrap();
        self.s.write_all(&out).await.unwrap();
    }
    async fn send(&mut self, kind: &str, data: Value) -> u64 {
        self.id += 1;
        let f = json!({"type": kind, "id": self.id, "data": data});
        self.send_raw(serde_json::to_vec(&f).unwrap()).await;
        self.id
    }
    /// The next frame, or `None` once the helper closed the connection.
    async fn recv(&mut self) -> Option<Value> {
        let mut c = codec();
        loop {
            if let Some(f) = c.decode(&mut self.buf).unwrap() {
                return Some(serde_json::from_slice(&f).unwrap());
            }
            match timeout(Duration::from_secs(10), self.s.read_buf(&mut self.buf))
                .await
                .expect("no answer")
            {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }
    /// Sends a request and returns its response, skipping events.
    async fn call(&mut self, kind: &str, data: Value) -> Value {
        let id = self.send(kind, data).await;
        loop {
            let f = self.recv().await.expect("connection closed");
            if f["id"] == id {
                return f;
            }
        }
    }
    async fn closed(&mut self) -> bool {
        matches!(timeout(Duration::from_secs(3), self.recv()).await, Ok(None))
    }
}

#[tokio::test]
async fn hello_subscribes_to_events() {
    let h = harness(ServerConfig {
        admin_conns: 4,
        ..admin_cfg()
    });
    let mut edge = Client::connect(&h).await;
    let r = edge.call("hello", json!({"proto_version": 1})).await;
    assert_eq!(r["type"], "hello");
    assert_eq!(r["data"]["proto_version"], 1);
    assert_eq!(r["data"]["helper_version"], picket_api::VERSION);
    // The CLI disables; the subscribed connection hears about it.
    let mut cli = Client::connect(&h).await;
    let r = cli.call("disable", Value::Null).await;
    assert_eq!(r["type"], "disable");
    assert_eq!(r["data"]["conditions"]["helper_disabled"], true);
    let ev = edge.recv().await.unwrap();
    assert_eq!(ev["type"], "conditions");
    assert!(ev.get("id").is_none());
    assert_eq!(ev["data"]["helper_disabled"], true);
    // A connection that opted out gets no events.
    let mut quiet = Client::connect(&h).await;
    quiet
        .call("hello", json!({"proto_version": 1, "events": false}))
        .await;
    cli.call("enable", json!({})).await;
    let ev = edge.recv().await.unwrap();
    assert_eq!(ev["data"]["helper_disabled"], false);
    let r = quiet.call("status", Value::Null).await;
    assert_eq!(r["type"], "status", "only the response, no event first");
}

#[tokio::test]
async fn ensure_delete_dump_status() {
    let h = harness(admin_cfg());
    let mut c = Client::connect(&h).await;
    let r = c
        .call(
            "ensure",
            json!({"entries": [
                {"set": "picket4", "src": "192.168.1.10", "dst": "93.184.216.34", "timeout_s": 0},
                {"set": "UBIOS_ADDRv4_br0", "dst": "1.1.1.1", "timeout_s": 60},
                {"set": "picket-g4", "dst": "1.1.1.1", "timeout_s": 4000000000u64},
            ]}),
        )
        .await;
    assert_eq!(r["type"], "ensure");
    assert_eq!(r["data"]["ok"], false);
    assert_eq!(
        r["data"]["failed"],
        json!([{"index": 1, "reason": "invalid_set"}])
    );
    let m = h.b.members("picket4");
    assert_eq!(m[0].1, Some(1), "timeout 0 clamped to 1");
    assert_eq!(
        h.b.members("picket-g4")[0].1,
        Some(2_147_483),
        "clamped to the kernel's maximum"
    );

    let r = c.call("dump", json!({"set": "picket-g4", "limit": 10})).await;
    assert_eq!(
        r["data"]["entries"],
        json!([{"dst": "1.1.1.1", "timeout_s": 2_147_483}])
    );
    assert!(r["data"].get("next_cursor").is_none());

    let r = c
        .call(
            "delete",
            json!({"entries": [{"set": "picket-g4", "dst": "1.1.1.1"}]}),
        )
        .await;
    assert_eq!(r["data"]["ok"], true);
    assert!(h.b.members("picket-g4").is_empty());

    let r = c.call("status", Value::Null).await;
    assert_eq!(r["data"]["rejects"], 0);
    assert_eq!(r["data"]["sets"].as_array().unwrap().len(), 4);
    assert_eq!(r["data"]["sets"][0]["name"], "picket4");
    assert_eq!(r["data"]["sets"][0]["entries"], 1);
    assert_eq!(r["data"]["sets"][0]["max"], 262_144);
}

#[tokio::test]
async fn bad_requests_get_errors() {
    let h = harness(admin_cfg());
    let mut c = Client::connect(&h).await;
    let r = c.call("frobnicate", json!({})).await;
    assert_eq!(r["type"], "error");
    assert_eq!(r["data"]["code"], "unknown_type");
    let r = c.call("dump", json!({"set": "picket-static4", "limit": 1})).await;
    assert_eq!(r["data"]["code"], "invalid");
    let r = c
        .call(
            "apply",
            json!({"interfaces": [{"name": "br0+", "mode": "enforce"}]}),
        )
        .await;
    assert_eq!(r["data"]["code"], "invalid");
    let many: Vec<Value> = (0..4097)
        .map(|_| json!({"set": "picket-g4", "dst": "1.1.1.1"}))
        .collect();
    let r = c.call("ensure", json!({"entries": many})).await;
    assert_eq!(r["data"]["code"], "invalid");
    let r = c.call("ensure", json!({"entries": "lots"})).await;
    assert_eq!(r["data"]["code"], "invalid");
    let r = c
        .call(
            "apply",
            json!({"interfaces": [{"name": "br0\n-A FORWARD -j ACCEPT", "mode": "enforce"}]}),
        )
        .await;
    assert_eq!(r["data"]["code"], "invalid");
    c.send_raw(b"{not json".to_vec()).await;
    let r = c.recv().await.unwrap();
    assert_eq!(r["data"]["code"], "invalid");
    // Still serving.
    assert_eq!(c.call("status", Value::Null).await["type"], "status");
}

#[tokio::test]
async fn peers_other_than_the_edge_and_root_are_refused() {
    let h = harness(ServerConfig {
        admin_uid: me().wrapping_add(1),
        edge_uid: None,
        ..ServerConfig::default()
    });
    let mut c = Client::connect(&h).await;
    c.send("status", Value::Null).await;
    assert!(c.closed().await);
}

#[tokio::test]
async fn connection_caps_per_user() {
    // The edge's own cap.
    let h = harness(ServerConfig {
        admin_uid: me().wrapping_add(1),
        edge_uid: Some(me()),
        edge_conns: 1,
        ..ServerConfig::default()
    });
    let mut a = Client::connect(&h).await;
    assert_eq!(a.call("status", Value::Null).await["type"], "status");
    let mut b = Client::connect(&h).await;
    b.send("status", Value::Null).await;
    assert!(b.closed().await, "over the edge's cap");
    drop(a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = Client::connect(&h).await;
    assert_eq!(
        c.call("status", Value::Null).await["type"],
        "status",
        "slot released"
    );
}

#[tokio::test]
async fn admin_slots_are_separate_from_the_edge_ones() {
    use picket_edge_helper::server::ServerConfig as C;
    // Root (here: the test's UID) has its own slots: the edge filling its cap can't lock it out.
    let h = harness(C {
        admin_uid: me(),
        edge_uid: Some(me().wrapping_add(7)),
        edge_conns: 0,
        admin_conns: 2,
        ..C::default()
    });
    let mut a = Client::connect(&h).await;
    let mut b = Client::connect(&h).await;
    assert_eq!(a.call("status", Value::Null).await["type"], "status");
    assert_eq!(b.call("status", Value::Null).await["type"], "status");
    let mut c = Client::connect(&h).await;
    c.send("status", Value::Null).await;
    assert!(c.closed().await);
}

#[tokio::test]
async fn socket_mode_is_0660() {
    use std::os::unix::fs::PermissionsExt;
    let h = harness(admin_cfg());
    let md = std::fs::metadata(&h.path).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o660);
    // A second bind replaces a stale socket but refuses to clobber anything else.
    let other = h.path.with_file_name("not-a-socket");
    std::fs::write(&other, b"x").unwrap();
    assert!(server::bind(&other, None).is_err());
}

#[tokio::test]
async fn slow_frames_are_cut_off() {
    let h = harness(ServerConfig {
        frame_deadline: Duration::from_millis(200),
        ..admin_cfg()
    });
    let mut c = Client::connect(&h).await;
    // A frame announcing 100 bytes that never completes.
    c.s.write_all(&[0, 0, 0, 100, b'{', b'"']).await.unwrap();
    assert!(c.closed().await);
    // Idle connections without a started frame stay open.
    let mut idle = Client::connect(&h).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(idle.call("status", Value::Null).await["type"], "status");
}

#[tokio::test]
async fn oversized_frames_close_the_connection() {
    let h = harness(admin_cfg());
    let mut c = Client::connect(&h).await;
    let n: u32 = 2 << 20;
    c.s.write_all(&n.to_be_bytes()).await.unwrap();
    assert!(c.closed().await);
}

#[tokio::test]
async fn ensure_never_waits_behind_a_held_restore() {
    let h = harness(admin_cfg());
    h.b.close_gate(); // iptables-restore now waits, as on the xtables lock
    let mut control = Client::connect(&h).await;
    let mut fast_conn = Client::connect(&h).await;
    let apply_id = control
        .send(
            "apply",
            json!({"interfaces": [{"name": "br0", "mode": "enforce"}], "static": [], "exempt": []}),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t0 = std::time::Instant::now();
    let r = fast_conn
        .call(
            "ensure",
            json!({"entries": [{"set": "picket-g4", "dst": "9.9.9.9", "timeout_s": 60}]}),
        )
        .await;
    assert_eq!(r["data"]["ok"], true);
    assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    // A dump and a status on the fast connection don't wait for the engine either.
    assert_eq!(
        fast_conn
            .call("dump", json!({"set": "picket-g4", "limit": 5}))
            .await["type"],
        "dump"
    );
    h.b.open_gate();
    let r = loop {
        let f = control.recv().await.unwrap();
        if f["id"] == apply_id {
            break f;
        }
    };
    assert_eq!(r["type"], "apply");
    assert_eq!(r["data"]["ok"], true);
}

#[tokio::test]
async fn cli_disable_and_enable() {
    let h = harness(admin_cfg());
    let r = picket_edge_helper::cli::control(&h.path, "disable")
        .await
        .unwrap();
    assert!(r.conditions.helper_disabled);
    let r = picket_edge_helper::cli::control(&h.path, "enable").await.unwrap();
    assert!(!r.conditions.helper_disabled);
    // Refused peers get a clear error.
    let h2 = harness(ServerConfig {
        admin_uid: me().wrapping_add(1),
        ..ServerConfig::default()
    });
    let e = picket_edge_helper::cli::control(&h2.path, "disable")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("closed the connection"), "{e}");
}

#[tokio::test]
async fn watchdog_probe_detects_a_stalled_fast_path() {
    let h = harness(admin_cfg());
    assert!(server::probe(&h.fast, Duration::from_secs(2)).await);
    h.b.probe_hang.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!server::probe(&h.fast, Duration::from_millis(300)).await);
    h.b.probe_hang.store(false, std::sync::atomic::Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watchdog_is_not_fed_while_the_engine_thread_stalls() {
    // edge-firewall.md §4 "Watchdog", §5: a hung helper is restarted once its watchdog lapses.
    let h = harness(admin_cfg());
    let wait = Duration::from_secs(2);
    assert!(server::feed_watchdog(&h.fast, &h.shared, &*h.b, wait).await);
    // The next re-assert has a chain to repair, and its iptables-restore hangs (held here).
    h.b.close_gate();
    {
        let mut st = h.b.st();
        let t = st.tables.get_mut(&(Family::V4, TableName::Filter)).unwrap();
        t.chains
            .iter_mut()
            .find(|c| c.name == "PICKET-FWD")
            .unwrap()
            .rules
            .pop();
    }
    tokio::time::sleep(engine::REASSERT + Duration::from_millis(700)).await;
    // The fast path still answers, but no pass has finished for longer than ENGINE_STALL.
    h.b.advance(server::ENGINE_STALL + Duration::from_secs(1));
    assert!(server::probe(&h.fast, wait).await);
    assert!(!server::feed_watchdog(&h.fast, &h.shared, &*h.b, wait).await);
    // Still stuck a re-assert period later (an idle engine would have finished a pass by now).
    tokio::time::sleep(engine::REASSERT + Duration::from_millis(500)).await;
    assert!(!server::feed_watchdog(&h.fast, &h.shared, &*h.b, wait).await);
    // The engine thread gets going again: fed again once its pass ends.
    h.b.open_gate();
    let mut fed = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if server::feed_watchdog(&h.fast, &h.shared, &*h.b, wait).await {
            fed = true;
            break;
        }
    }
    assert!(fed);
}

#[tokio::test]
async fn disable_and_enable_need_root() {
    // The peer is the edge, not root: the emergency switch is the CLI's alone, so a (buggy or
    // compromised) edge can't lift an admin's `disable` or set one.
    let h = harness(ServerConfig {
        admin_uid: me().wrapping_add(1),
        edge_uid: Some(me()),
        ..ServerConfig::default()
    });
    let mut c = Client::connect(&h).await;
    for k in ["disable", "enable"] {
        let r = c.call(k, json!({})).await;
        assert_eq!(r["type"], "error", "{k}");
        assert_eq!(r["data"]["code"], "forbidden", "{k}");
    }
    let r = c.call("status", Value::Null).await;
    assert_eq!(r["data"]["conditions"]["helper_disabled"], false);
}

#[tokio::test]
async fn ensure_into_a_full_set_fails_and_sends_set_full() {
    let h = harness(admin_cfg());
    let mut events = Client::connect(&h).await;
    events.call("hello", json!({"proto_version": 1})).await;
    // Shrink picket-g4 to two entries and fill it.
    h.b.st().sets.get_mut("picket-g4").unwrap().maxelem = 2;
    let mut c = Client::connect(&h).await;
    let r = c
        .call(
            "ensure",
            json!({"entries": [
                {"set": "picket-g4", "dst": "203.0.113.1", "timeout_s": 60},
                {"set": "picket-g4", "dst": "203.0.113.2", "timeout_s": 60},
                {"set": "picket-g4", "dst": "203.0.113.3", "timeout_s": 60},
            ]}),
        )
        .await;
    assert_eq!(r["data"]["ok"], false);
    assert_eq!(r["data"]["failed"], json!([{"index": 2, "reason": "set_full"}]));
    let ev = loop {
        let f = events.recv().await.expect("set_full event");
        if f["type"] == "set_full" {
            break f;
        }
    };
    assert_eq!(ev["data"]["set"], "picket-g4");
    assert!(ev.get("id").is_none());
}

#[tokio::test]
async fn dump_pages_a_large_set_within_the_frame_limit() {
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;
    let h = harness(admin_cfg());
    // The widest entries there are: IPv6 pairs with full-length addresses, the longest timeout.
    let ops: Vec<SetOp> = (0..10_000u32)
        .map(|i| {
            let src: std::net::Ipv6Addr = format!("fd12:3456:789a:ffff:ffff:ffff:ffff:{:x}", i)
                .parse()
                .unwrap();
            let dst: std::net::Ipv6Addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
            SetOp {
                set: "picket6",
                elem: Elem::host_pair(src.into(), dst.into()),
                timeout: Some(picket_api::helper::MAX_TIMEOUT_S),
            }
        })
        .collect();
    assert!(h.b.ipset_add(&ops).iter().all(|r| r.is_ok()));
    let mut c = Client::connect(&h).await;
    let mut cursor: Option<String> = None;
    let mut pages = Vec::new();
    loop {
        let mut req = json!({"set": "picket6", "limit": 4096});
        if let Some(cur) = &cursor {
            req["cursor"] = json!(cur);
        }
        let r = c.call("dump", req).await;
        assert_eq!(r["type"], "dump", "{r}");
        assert!(serde_json::to_vec(&r).unwrap().len() < picket_api::helper::MAX_FRAME);
        pages.push(r["data"]["entries"].as_array().unwrap().len());
        match r["data"]["next_cursor"].as_str() {
            Some(n) => cursor = Some(n.to_string()),
            None => break,
        }
    }
    assert_eq!(pages, vec![4096, 4096, 1808]);
    // The finished dump's cursor is gone.
    let r = c
        .call(
            "dump",
            json!({"set": "picket6", "limit": 10, "cursor": cursor.unwrap()}),
        )
        .await;
    assert_eq!(r["data"]["code"], "cursor_expired");
}

#[test]
fn dump_enforces_end_to_end_deadline_across_blocking_queue_and_cancels_queued_cleanup() {
    use std::net::Ipv4Addr;
    use std::sync::{Condvar, Mutex};

    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    // Single blocking thread lets us deterministically hold the blocking queue past `dump_timeout`.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let h = harness(ServerConfig {
            dump_timeout: Duration::from_millis(200),
            ..admin_cfg()
        });
        let wide1 = Elem {
            ip: Ipv4Addr::new(10, 9, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
            cidr2: Some(24),
        };
        let wide2 = Elem {
            ip: Ipv4Addr::new(10, 10, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
            cidr2: Some(24),
        };
        let host = Elem::host_pair(
            Ipv4Addr::new(192, 168, 1, 10).into(),
            Ipv4Addr::new(93, 184, 216, 34).into(),
        );
        assert!(
            h.b.ipset_add(&[
                SetOp {
                    set: "picket4",
                    elem: host,
                    timeout: Some(300),
                },
                SetOp {
                    set: "picket4",
                    elem: wide1,
                    timeout: Some(300),
                },
                SetOp {
                    set: "picket4",
                    elem: wide2,
                    timeout: Some(300),
                },
                SetOp {
                    set: "picket-g4",
                    elem: Elem::ip(Ipv4Addr::new(8, 8, 8, 8).into()),
                    timeout: Some(300),
                },
            ])
            .iter()
            .all(|r| r.is_ok())
        );

        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_blocker = Arc::clone(&gate);
        let blocker = tokio::task::spawn_blocking(move || {
            let (m, cv) = &*gate_blocker;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
        });
        // Wait until the single blocking thread is actively occupied.
        {
            let (m, cv) = &*gate;
            let mut g = m.lock().unwrap();
            while !g.0 {
                g = cv.wait(g).unwrap();
            }
        }

        h.b.st().ctl_deadline_calls = 0;
        let mut c = Client::connect(&h).await;
        let r = c.call("dump", json!({"set": "picket4", "limit": 10})).await;
        assert_eq!(r["type"], "error", "{r}");
        assert_eq!(r["data"]["code"], "internal", "{r}");

        // Release the blocking thread and drain the cancelled dump closure.
        {
            let (m, cv) = &*gate;
            let mut g = m.lock().unwrap();
            g.1 = true;
            cv.notify_all();
        }
        blocker.await.unwrap();
        tokio::task::spawn_blocking(|| ()).await.unwrap();

        assert_eq!(
            h.b.st().ctl_deadline_calls,
            0,
            "cancelled queued dump must not touch backend or apply detached cleanup"
        );
        assert_eq!(
            h.b.members("picket4").len(),
            3,
            "wide-prefix entries remain untouched by timed-out worker"
        );

        // Sibling set and subsequent healthy dump succeed cleanly.
        let g4 = c.call("dump", json!({"set": "picket-g4", "limit": 10})).await;
        assert_eq!(g4["type"], "dump", "{g4}");
        assert_eq!(g4["data"]["entries"].as_array().unwrap().len(), 1);

        let p4 = c.call("dump", json!({"set": "picket4", "limit": 10})).await;
        assert_eq!(p4["type"], "dump", "{p4}");
        assert_eq!(p4["data"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(
            h.b.members("picket4").len(),
            1,
            "healthy follow-up dump cleans the two wide-prefix members"
        );
    });
}

#[tokio::test]
async fn dump_enforces_ctl_lock_contention_budget_over_socket() {
    use std::net::Ipv4Addr;

    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::dump::DUMP_REQUEST_BUDGET;
    use picket_edge_helper::ipset::{Elem, IpsetError};

    let h = harness(admin_cfg());
    let wide = Elem {
        ip: Ipv4Addr::new(10, 9, 0, 0).into(),
        cidr: Some(24),
        ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
        cidr2: Some(24),
    };
    assert!(
        h.b.ipset_add(&[
            SetOp {
                set: "picket4",
                elem: wide,
                timeout: Some(300),
            },
            SetOp {
                set: "picket-g4",
                elem: Elem::ip(Ipv4Addr::new(8, 8, 8, 8).into()),
                timeout: Some(300),
            },
        ])
        .iter()
        .all(|r| r.is_ok())
    );
    {
        let mut st = h.b.st();
        st.ctl_lock_delays.push_back(Duration::from_secs(6));
        st.del_ctl_delay = Duration::from_secs(5);
        st.del_ctl_faults.push_back((0, IpsetError::Timeout));
    }
    let t0 = h.b.mono();
    let mut c = Client::connect(&h).await;
    let r = c.call("dump", json!({"set": "picket4", "limit": 10})).await;
    assert_eq!(r["type"], "error", "{r}");
    assert_eq!(r["data"]["code"], "internal", "{r}");
    assert_eq!(
        h.b.mono() - t0,
        DUMP_REQUEST_BUDGET,
        "shared ctl lock wait + cleanup timeout must clamp to exact 8 s request deadline"
    );

    // Sibling set dumps cleanly immediately afterward.
    {
        let mut st = h.b.st();
        st.ctl_lock_delays.clear();
        st.del_ctl_delay = Duration::ZERO;
    }
    let g4 = c.call("dump", json!({"set": "picket-g4", "limit": 10})).await;
    assert_eq!(g4["type"], "dump", "{g4}");
    assert_eq!(g4["data"]["entries"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn dump_response_write_timeout_bounds_to_dump_budget_and_releases_cursor() {
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    // Give `write_timeout` a much larger budget (10 s) than `dump_timeout` (250 ms) so we prove
    // writing a large dump page is bounded by the remaining `dump_timeout`, NOT `write_timeout`,
    // and releases the published cursor from `DumpStore` when the stalled peer times out.
    let h = harness(ServerConfig {
        dump_timeout: Duration::from_millis(250),
        write_timeout: Duration::from_secs(10),
        admin_conns: 4,
        ..admin_cfg()
    });
    let ops: Vec<SetOp> = (0..10_000u32)
        .map(|i| {
            let src: std::net::Ipv6Addr = format!("fd12:3456:789a:ffff:ffff:ffff:ffff:{:x}", i)
                .parse()
                .unwrap();
            let dst: std::net::Ipv6Addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
            SetOp {
                set: "picket6",
                elem: Elem::host_pair(src.into(), dst.into()),
                timeout: Some(picket_api::helper::MAX_TIMEOUT_S),
            }
        })
        .collect();
    assert!(h.b.ipset_add(&ops).iter().all(|r| r.is_ok()));

    // First, establish a live cursor on a healthy client so DumpStore has 1/2 slots used.
    let mut healthy = Client::connect(&h).await;
    let p1 = healthy.call("dump", json!({"set": "picket6", "limit": 1})).await;
    assert_eq!(p1["type"], "dump", "{p1}");
    let healthy_cursor = p1["data"]["next_cursor"].as_str().unwrap().to_string();

    // Second client sends a large 4096-entry dump page (~700 KiB > Unix socket send buffer) and
    // refuses to read. The server must time out the response write at `dump_timeout` (250 ms, well
    // under `write_timeout` = 10 s), release the stalled client's published cursor, and close it.
    let mut stalled = Client::connect(&h).await;
    let start = tokio::time::Instant::now();
    stalled
        .send("dump", json!({"set": "picket6", "limit": 4096}))
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Drain whatever buffered bytes fit in the socket before the server closed it, then verify EOF
    // arrived well before `write_timeout`.
    let mut sink = [0u8; 65_536];
    let closed_early = timeout(Duration::from_secs(2), async {
        loop {
            match stalled.s.read(&mut sink).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        closed_early && start.elapsed() < Duration::from_secs(3),
        "stalled dump response write must abort at dump_timeout, not write_timeout ({:?})",
        start.elapsed()
    );

    // Healthy client's cursor was NOT evicted AND a new second dump fits without evicting it,
    // proving the stalled peer's published cursor was released cleanly on write timeout.
    let mut c2 = Client::connect(&h).await;
    let p2_other = c2.call("dump", json!({"set": "picket6", "limit": 1})).await;
    assert_eq!(p2_other["type"], "dump", "{p2_other}");
    let resume = healthy
        .call(
            "dump",
            json!({"set": "picket6", "limit": 1, "cursor": healthy_cursor}),
        )
        .await;
    assert_eq!(
        resume["type"], "dump",
        "stalled peer's cursor must have been released so healthy cursor survives a second dump: {resume}"
    );
}

#[tokio::test]
async fn dump_pinned_cursor_survives_two_later_first_pages_until_response_guard_commits() {
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(10),
        admin_conns: 4,
        ..admin_cfg()
    });
    let ops: Vec<SetOp> = (0..10_000u32)
        .map(|i| {
            let src: std::net::Ipv6Addr = format!("fd12:3456:789a:ffff:ffff:ffff:ffff:{:x}", i)
                .parse()
                .unwrap();
            let dst: std::net::Ipv6Addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
            SetOp {
                set: "picket6",
                elem: Elem::host_pair(src.into(), dst.into()),
                timeout: Some(picket_api::helper::MAX_TIMEOUT_S),
            }
        })
        .collect();
    assert!(h.b.ipset_add(&ops).iter().all(|r| r.is_ok()));

    // Client 1 requests a ~700 KiB page (> Unix socket buffer) and pauses reading so its
    // `DumpReplyGuard` remains active (cursor pinned) while two later first-page dumps finish.
    let mut c1 = Client::connect(&h).await;
    c1.send("dump", json!({"set": "picket6", "limit": 4096})).await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut c2 = Client::connect(&h).await;
    let p2 = c2.call("dump", json!({"set": "picket6", "limit": 1})).await;
    assert_eq!(p2["type"], "dump", "{p2}");

    let mut c3 = Client::connect(&h).await;
    let p3 = c3.call("dump", json!({"set": "picket6", "limit": 1})).await;
    assert_eq!(p3["type"], "dump", "{p3}");

    // Now Client 1 drains page 1 (committing & unpinning its cursor) and fetches page 2:
    // its cursor must NOT have been evicted by the two later first-page dumps.
    let p1 = c1.recv().await.expect("client 1 page 1");
    assert_eq!(p1["type"], "dump", "{p1}");
    let cur1 = p1["data"]["next_cursor"].as_str().unwrap().to_string();
    let p1_next = c1
        .call("dump", json!({"set": "picket6", "limit": 10, "cursor": cur1}))
        .await;
    assert_eq!(
        p1_next["type"], "dump",
        "pinned cursor must survive two later first-page dumps while reply guard is active: {p1_next}"
    );
    assert_eq!(p1_next["data"]["entries"].as_array().unwrap().len(), 10);
}

#[tokio::test]
async fn dump_peer_disconnect_during_capture_cancels_foreign_cleanup_and_releases_slot() {
    use std::net::Ipv4Addr;
    use std::sync::{Condvar, Mutex};

    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        admin_conns: 4,
        ..admin_cfg()
    });
    let host = Elem::host_pair(
        Ipv4Addr::new(192, 168, 1, 10).into(),
        Ipv4Addr::new(93, 184, 216, 34).into(),
    );
    let mut ops = vec![SetOp {
        set: "picket4",
        elem: host,
        timeout: Some(300),
    }];
    for i in 1..=3u8 {
        ops.push(SetOp {
            set: "picket4",
            elem: Elem {
                ip: Ipv4Addr::new(10, i, 0, 0).into(),
                cidr: Some(24),
                ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
                cidr2: Some(24),
            },
            timeout: Some(300),
        });
    }
    assert!(h.b.ipset_add(&ops).iter().all(|r| r.is_ok()));

    // Pause capture right after listing (before `cleanup_foreign` runs) so we can disconnect the
    // peer deterministically mid-capture.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    {
        let mut st = h.b.st();
        st.ctl_del_calls = 0;
        st.on_list_after = Some(Box::new(move |_| {
            let (m, cv) = &*gate_hook;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            let (_g, wait) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
                .unwrap();
            assert!(!wait.timed_out(), "test gate released in time");
        }));
    }

    let mut dc = Client::connect(&h).await;
    dc.send("dump", json!({"set": "picket4", "limit": 10})).await;

    // Wait for capture to reach `on_list_after`, then close the peer socket immediately.
    let gate_wait = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*gate_wait;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();
    drop(dc);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Release capture hook and drain blocking worker.
    {
        let (m, cv) = &*gate;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    assert_eq!(
        h.b.st().ctl_del_calls,
        0,
        "peer disconnect during capture must cancel worker before foreign cleanup runs"
    );
    assert_eq!(
        h.b.members("picket4").len(),
        4,
        "wide-prefix members remain untouched after disconnected capture"
    );

    // Subsequent healthy dump runs cleanup cleanly and proves no dump slots leaked.
    let mut ok = Client::connect(&h).await;
    let r = ok.call("dump", json!({"set": "picket4", "limit": 10})).await;
    assert_eq!(r["type"], "dump", "{r}");
    assert_eq!(r["data"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(h.b.members("picket4").len(), 1);
}

#[tokio::test]
async fn dump_write_half_close_and_pipelining_deliver_replies_while_full_hangup_cancels() {
    use std::net::Ipv4Addr;
    use std::sync::{Condvar, Mutex};

    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        admin_conns: 6,
        ..admin_cfg()
    });
    let host = Elem::host_pair(
        Ipv4Addr::new(192, 168, 1, 20).into(),
        Ipv4Addr::new(93, 184, 216, 40).into(),
    );
    let foreign = Elem {
        ip: Ipv4Addr::new(10, 9, 0, 0).into(),
        cidr: Some(24),
        ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
        cidr2: Some(24),
    };
    assert!(
        h.b.ipset_add(&[SetOp {
            set: "picket4",
            elem: host,
            timeout: Some(300),
        }])
        .iter()
        .all(Result::is_ok)
    );

    // Part A: one-shot `dump` followed immediately by write-half close (`SHUT_WR`) while capture
    // is in flight still delivers the full dump reply to the open read half.
    let gate_a = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_a_hook = Arc::clone(&gate_a);
    h.b.st().on_list_after = Some(Box::new(move |_| {
        let (m, cv) = &*gate_a_hook;
        let mut g = m.lock().unwrap();
        g.0 = true;
        cv.notify_all();
        let (_g, wait) = cv
            .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
            .unwrap();
        assert!(!wait.timed_out(), "part A gate released in time");
    }));

    let mut half = Client::connect(&h).await;
    half.send("dump", json!({"set": "picket4", "limit": 10})).await;
    // Half-close write side immediately (valid one-shot client still reading its reply).
    half.s.shutdown().await.unwrap();

    let wait_a = Arc::clone(&gate_a);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_a;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    {
        let (m, cv) = &*gate_a;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    let reply = half.recv().await.expect("half-closed client must receive reply");
    assert_eq!(
        reply["type"], "dump",
        "half-closed client must receive reply: {reply}"
    );
    assert_eq!(reply["data"]["entries"].as_array().unwrap().len(), 1);
    // Server closes cleanly after delivering the reply.
    assert!(
        half.closed().await,
        "server must close cleanly after delivering reply"
    );

    // Part B: write-half close (`SHUT_WR`) followed later by full socket drop STILL detects full
    // hangup and cancels foreign cleanup before it runs.
    assert!(
        h.b.ipset_add(&[SetOp {
            set: "picket4",
            elem: foreign,
            timeout: Some(300),
        }])
        .iter()
        .all(Result::is_ok)
    );
    let gate_b = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_b_hook = Arc::clone(&gate_b);
    {
        let mut st = h.b.st();
        st.ctl_del_calls = 0;
        st.on_list_after = Some(Box::new(move |_| {
            let (m, cv) = &*gate_b_hook;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            let (_g, wait) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
                .unwrap();
            assert!(!wait.timed_out(), "part B gate released in time");
        }));
    }
    let mut half_then_drop = Client::connect(&h).await;
    half_then_drop
        .send("dump", json!({"set": "picket4", "limit": 10}))
        .await;
    let wait_b = Arc::clone(&gate_b);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_b;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();
    // First half-close, then fully drop the client socket.
    half_then_drop.s.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(half_then_drop);
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let (m, cv) = &*gate_b;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        h.b.st().ctl_del_calls,
        0,
        "full close after write-half close must cancel foreign cleanup"
    );
    assert_eq!(h.b.members("picket4").len(), 2);

    // Part C: ordinary pipelining (`dump` + `status` sent together) delivers both responses in order.
    let mut pipe = Client::connect(&h).await;
    let id1 = pipe.send("dump", json!({"set": "picket4", "limit": 10})).await;
    let id2 = pipe.send("status", json!({})).await;
    let r1 = pipe.recv().await.expect("pipelined dump reply");
    let r2 = pipe.recv().await.expect("pipelined status reply");
    assert_eq!(r1["type"], "dump", "{r1}");
    assert_eq!(r1["id"], id1);
    assert_eq!(r2["type"], "status", "{r2}");
    assert_eq!(r2["id"], id2);
    assert_eq!(h.b.members("picket4").len(), 1);
}

#[tokio::test]
async fn dump_full_pipelined_buffer_still_detects_full_hangup_and_server_shutdown_cancels() {
    use std::net::Ipv4Addr;
    use std::sync::{Condvar, Mutex};

    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        admin_conns: 6,
        ..admin_cfg()
    });
    let host = Elem::host_pair(
        Ipv4Addr::new(192, 168, 1, 21).into(),
        Ipv4Addr::new(93, 184, 216, 41).into(),
    );
    let foreign = Elem {
        ip: Ipv4Addr::new(10, 10, 0, 0).into(),
        cidr: Some(24),
        ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
        cidr2: Some(24),
    };
    assert!(
        h.b.ipset_add(&[
            SetOp {
                set: "picket4",
                elem: host,
                timeout: Some(300),
            },
            SetOp {
                set: "picket4",
                elem: foreign,
                timeout: Some(300),
            },
        ])
        .iter()
        .all(Result::is_ok)
    );

    // Part A: fill the peer's pipelined socket buffer until `WouldBlock`, then drop the socket
    // mid-capture. Full hangup (`EPOLLHUP`/`EPIPE`) must still fire without reading pipelined bytes.
    let gate_a = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_a_hook = Arc::clone(&gate_a);
    {
        let mut st = h.b.st();
        st.ctl_del_calls = 0;
        st.on_list_after = Some(Box::new(move |_| {
            let (m, cv) = &*gate_a_hook;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            let (_g, wait) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
                .unwrap();
            assert!(!wait.timed_out(), "pipelined-buffer gate released in time");
        }));
    }

    let mut full_pipe = Client::connect(&h).await;
    full_pipe
        .send("dump", json!({"set": "picket4", "limit": 10}))
        .await;
    let wait_a = Arc::clone(&gate_a);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_a;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();

    // Saturate the kernel Unix-socket buffer with valid pipelined `status` frames (bounded!).
    let mut one_status = BytesMut::new();
    codec()
        .encode(
            Bytes::from(serde_json::to_vec(&json!({"type": "status", "id": 99, "data": {}})).unwrap()),
            &mut one_status,
        )
        .unwrap();
    let chunk = one_status.repeat(64);
    let mut pushed = 0usize;
    while pushed < 8 << 20 {
        match full_pipe.s.try_write(&chunk) {
            Ok(0) => break,
            Ok(n) => pushed += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("unexpected write error while filling pipelined buffer: {e}"),
        }
    }
    assert!(pushed > 0, "must have queued pipelined unread bytes");

    // Full drop with saturated pipelined buffer still cancels foreign cleanup immediately.
    drop(full_pipe);
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let (m, cv) = &*gate_a;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        h.b.st().ctl_del_calls,
        0,
        "full hangup behind saturated pipelined buffer must cancel foreign cleanup"
    );
    assert_eq!(h.b.members("picket4").len(), 2);

    // Prove no dump slot leaked after Part A (a fresh dump of `picket6` succeeds immediately).
    let mut check = Client::connect(&h).await;
    let r = check.call("dump", json!({"set": "picket6", "limit": 10})).await;
    assert_eq!(r["type"], "dump", "dump slot must be free after full hangup: {r}");

    // Part B: server shutdown during capture cancels foreign cleanup immediately and frees slot.
    let gate_b = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_b_hook = Arc::clone(&gate_b);
    h.b.st().on_list_after = Some(Box::new(move |_| {
        let (m, cv) = &*gate_b_hook;
        let mut g = m.lock().unwrap();
        g.0 = true;
        cv.notify_all();
        let (_g, wait) = cv
            .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
            .unwrap();
        assert!(!wait.timed_out(), "shutdown gate released in time");
    }));
    let mut alive = Client::connect(&h).await;
    alive.send("dump", json!({"set": "picket4", "limit": 10})).await;
    let wait_b = Arc::clone(&gate_b);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_b;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();
    h._stop.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let (m, cv) = &*gate_b;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        h.b.st().ctl_del_calls,
        0,
        "server shutdown during capture must cancel foreign cleanup"
    );
    assert_eq!(h.b.members("picket4").len(), 2);
}

#[tokio::test]
async fn dump_recreation_during_capture_flushes_rules_repaired_and_rejects_stale_page_and_cursor() {
    use std::net::Ipv4Addr;
    use std::sync::{Condvar, Mutex};

    use picket_api::helper::{error_code, sets};
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        admin_conns: 4,
        ..admin_cfg()
    });
    let add_entries = |b: &FakeBackend, octet: u8, n: u8| {
        let ops: Vec<SetOp> = (1..=n)
            .map(|i| SetOp {
                set: sets::PICKET4,
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, octet, 10).into(),
                    Ipv4Addr::new(93, 184, octet, i).into(),
                ),
                timeout: Some(300),
            })
            .collect();
        assert!(b.ipset_add(&ops).iter().all(Result::is_ok));
    };
    add_entries(&h.b, 1, 6);

    let mut edge = Client::connect(&h).await;
    let hello = edge
        .call("hello", json!({"proto_version": 1, "events": true}))
        .await;
    assert_eq!(hello["type"], "hello", "{hello}");
    let inc0 = hello["data"]["set_incarnations"]["picket4"]
        .as_u64()
        .expect("hello must report timed-set incarnations");
    assert!(inc0 >= 1);

    // Part A: dump captures pre-recreation rows, pauses in `on_list_after`, engine destroys +
    // recreates `picket4` (bumping incarnation and queueing `rules_repaired`), then capture
    // finishes. Server MUST flush `rules_repaired` first and replace the stale dump reply with
    // `cursor_expired` rather than sending pre-recreation rows.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    h.b.st().on_list_after = Some(Box::new(move |_| {
        let (m, cv) = &*gate_hook;
        let mut g = m.lock().unwrap();
        g.0 = true;
        cv.notify_all();
        let (_g, wait) = cv
            .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
            .unwrap();
        assert!(!wait.timed_out(), "recreation gate released in time");
    }));

    let req_id = edge
        .send("dump", json!({"set": sets::PICKET4, "limit": 10}))
        .await;
    let gate_wait = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*gate_wait;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();

    // Destroy `picket4` and trigger the engine to recreate it and publish `rules_repaired`.
    h.b.destroy_behind_back(sets::PICKET4);
    h.engine.send(Cmd::Trigger).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if h.shared.set_incarnation(sets::PICKET4) > inc0
            && h.b.ipset_header(sets::PICKET4).unwrap().is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inc1 = h.shared.set_incarnation(sets::PICKET4);
    assert!(inc1 > inc0, "engine recreation must advance incarnation");
    // Give engine a beat to finish publishing `rules_repaired` to subscriber mailboxes.
    tokio::time::sleep(Duration::from_millis(30)).await;

    {
        let (m, cv) = &*gate;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }

    let first = edge.recv().await.expect("first frame after recreation");
    let second = edge.recv().await.expect("second frame after recreation");
    assert_eq!(
        first["type"], "rules_repaired",
        "rules_repaired MUST precede the dump reply on the wire: first={first}, second={second}"
    );
    assert!(
        first["data"]["recreated_sets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == sets::PICKET4),
        "{first}"
    );
    assert_eq!(
        first["data"]["set_incarnations"][sets::PICKET4].as_u64(),
        Some(inc1),
        "{first}"
    );
    assert_eq!(
        second["type"], "error",
        "stale dump reply must fail closed: {second}"
    );
    assert_eq!(second["id"], req_id);
    assert_eq!(second["data"]["code"], error_code::CURSOR_EXPIRED, "{second}");

    // Part B: multi-page cursor from `inc1` is invalidated when `picket4` is recreated again,
    // flushing `rules_repaired` first and returning `cursor_expired` for Page 2.
    add_entries(&h.b, 2, 6);
    let p1 = edge.call("dump", json!({"set": sets::PICKET4, "limit": 2})).await;
    assert_eq!(p1["type"], "dump", "{p1}");
    assert_eq!(p1["data"]["entries"].as_array().unwrap().len(), 2);
    assert_eq!(p1["data"]["set_incarnation"].as_u64(), Some(inc1));
    assert!(p1["data"]["sampled_at_ms"].as_u64().is_some());
    let cur = p1["data"]["next_cursor"].as_str().unwrap().to_string();

    h.b.destroy_behind_back(sets::PICKET4);
    h.engine.send(Cmd::Trigger).unwrap();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline2 {
        if h.shared.set_incarnation(sets::PICKET4) > inc1
            && h.b.ipset_header(sets::PICKET4).unwrap().is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inc2 = h.shared.set_incarnation(sets::PICKET4);
    assert!(inc2 > inc1);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let p2_id = edge
        .send("dump", json!({"set": sets::PICKET4, "limit": 2, "cursor": cur}))
        .await;
    let f1 = edge.recv().await.expect("first frame on stale cursor");
    let f2 = edge.recv().await.expect("second frame on stale cursor");
    assert_eq!(f1["type"], "rules_repaired", "f1={f1}, f2={f2}");
    assert_eq!(f1["data"]["set_incarnations"][sets::PICKET4].as_u64(), Some(inc2));
    assert_eq!(f2["type"], "error", "{f2}");
    assert_eq!(f2["id"], p2_id);
    assert_eq!(f2["data"]["code"], error_code::CURSOR_EXPIRED, "{f2}");

    // A fresh dump after recreation sees the new empty set at `inc2`.
    let fresh = edge
        .call("dump", json!({"set": sets::PICKET4, "limit": 10}))
        .await;
    assert_eq!(fresh["type"], "dump", "{fresh}");
    assert!(fresh["data"]["entries"].as_array().unwrap().is_empty());
    assert_eq!(fresh["data"]["set_incarnation"].as_u64(), Some(inc2));
}

#[tokio::test]
async fn dump_read_half_close_under_reply_backpressure_cancels_cleanup_while_write_half_close_delivers() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Condvar, Mutex};

    use picket_api::helper::sets;
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        admin_conns: 6,
        ..admin_cfg()
    });
    // Populate `picket6` so one dump page produces a ~260 KiB reply (> sk_sndbuf / 2 on Linux
    // AF_UNIX, placing the server's socket under reply backpressure once unread while still
    // completing `write_all` so the server advances to the pipelined `picket4` dump).
    let v6_ops: Vec<SetOp> = (0..3200u32)
        .map(|i| {
            let src: Ipv6Addr = format!("fd12:3456:789a:ffff:ffff:ffff:ffff:{i:x}")
                .parse()
                .unwrap();
            let dst: Ipv6Addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
            SetOp {
                set: sets::PICKET6,
                elem: Elem::host_pair(src.into(), dst.into()),
                timeout: Some(picket_api::helper::MAX_TIMEOUT_S),
            }
        })
        .collect();
    assert!(h.b.ipset_add(&v6_ops).iter().all(Result::is_ok));

    let host = Elem::host_pair(
        Ipv4Addr::new(192, 168, 1, 30).into(),
        Ipv4Addr::new(93, 184, 216, 50).into(),
    );
    let foreign_ops = |n: u8| -> Vec<SetOp> {
        (1..=n)
            .map(|i| SetOp {
                set: sets::PICKET4,
                elem: Elem {
                    ip: Ipv4Addr::new(10, 40 + i, 0, 0).into(),
                    cidr: Some(24),
                    ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
                    cidr2: Some(24),
                },
                timeout: Some(300),
            })
            .collect()
    };
    let mut p4_ops = vec![SetOp {
        set: sets::PICKET4,
        elem: host,
        timeout: Some(300),
    }];
    p4_ops.extend(foreign_ops(3));
    assert!(h.b.ipset_add(&p4_ops).iter().all(Result::is_ok));

    // Size the unread `picket6` prefetch reply to ~60% of `sk_sndbuf` (strictly > sk_sndbuf / 2
    // so `unix_poll()` clears `EPOLLOUT`, and strictly < sk_sndbuf so `write_all` completes and
    // the server immediately starts the pipelined `picket4` dump).
    let probe_client = Client::connect(&h).await;
    let sndbuf = rustix::net::sockopt::socket_send_buffer_size(&probe_client.s).unwrap();
    drop(probe_client);
    // Each IPv6 pair JSON entry is ~100 bytes.
    let v6_limit = ((sndbuf * 3 / 5) / 100).clamp(500, 3200);

    // Part A: Under reply backpressure, peer closes ONLY its read half (`SHUT_RD`, keeping write
    // half open) while `picket4` capture is paused before foreign cleanup. Server MUST cancel
    // capture before `cleanup_foreign` runs (`ctl_del_calls == 0`) and free the dump slot.
    let mut rd_closed = Client::connect(&h).await;
    rd_closed
        .send("dump", json!({"set": sets::PICKET6, "limit": v6_limit}))
        .await;
    let bp_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < bp_deadline {
        if rustix::io::ioctl_fionread(&rd_closed.s).unwrap() > (sndbuf / 2) as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        rustix::io::ioctl_fionread(&rd_closed.s).unwrap() > (sndbuf / 2) as u64,
        "unread picket6 reply must exceed sk_sndbuf / 2 to establish reply backpressure"
    );

    let gate_a = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_a_hook = Arc::clone(&gate_a);
    {
        let mut st = h.b.st();
        st.ctl_del_calls = 0;
        st.on_list_after = Some(Box::new(move |_| {
            let (m, cv) = &*gate_a_hook;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            let (_g, wait) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
                .unwrap();
            assert!(!wait.timed_out(), "backpressure SHUT_RD gate released in time");
        }));
    }
    rd_closed
        .send("dump", json!({"set": sets::PICKET4, "limit": 10}))
        .await;

    let wait_a = Arc::clone(&gate_a);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_a;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();

    // Close ONLY the read half (write half stays open!) while unread `picket6` reply backpressures
    // the server's socket send buffer.
    rustix::net::shutdown(&rd_closed.s, rustix::net::Shutdown::Read).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let (m, cv) = &*gate_a;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    tokio::task::spawn_blocking(|| ()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(
        h.b.st().ctl_del_calls,
        0,
        "SHUT_RD under reply backpressure must cancel dump before foreign cleanup runs"
    );
    assert_eq!(
        h.b.members(sets::PICKET4).len(),
        4,
        "foreign members must remain untouched after SHUT_RD under backpressure"
    );
    drop(rd_closed);

    // Part B: Under the exact same reply backpressure, a healthy one-shot peer that closes ONLY
    // its write half (`SHUT_WR`) still receives BOTH replies once it drains.
    let mut wr_closed = Client::connect(&h).await;
    let id_v6 = wr_closed
        .send("dump", json!({"set": sets::PICKET6, "limit": v6_limit}))
        .await;
    let bp_deadline_b = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < bp_deadline_b {
        if rustix::io::ioctl_fionread(&wr_closed.s).unwrap() > (sndbuf / 2) as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rustix::io::ioctl_fionread(&wr_closed.s).unwrap() > (sndbuf / 2) as u64);

    let gate_b = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_b_hook = Arc::clone(&gate_b);
    h.b.st().on_list_after = Some(Box::new(move |_| {
        let (m, cv) = &*gate_b_hook;
        let mut g = m.lock().unwrap();
        g.0 = true;
        cv.notify_all();
        let (_g, wait) = cv
            .wait_timeout_while(g, Duration::from_secs(2), |s| !s.1)
            .unwrap();
        assert!(!wait.timed_out(), "backpressure SHUT_WR gate released in time");
    }));
    let id_v4 = wr_closed
        .send("dump", json!({"set": sets::PICKET4, "limit": 10}))
        .await;
    let wait_b = Arc::clone(&gate_b);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_b;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();

    // Healthy write-half close (`SHUT_WR`) while unread `picket6` reply sits in socket buffer.
    rustix::net::shutdown(&wr_closed.s, rustix::net::Shutdown::Write).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let (m, cv) = &*gate_b;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }

    let r_v6 = wr_closed.recv().await.expect("buffered picket6 reply");
    let r_v4 = wr_closed.recv().await.expect("picket4 reply after SHUT_WR");
    assert_eq!(r_v6["type"], "dump", "{r_v6}");
    assert_eq!(r_v6["id"], id_v6);
    assert_eq!(r_v4["type"], "dump", "{r_v4}");
    assert_eq!(r_v4["id"], id_v4);
    assert_eq!(r_v4["data"]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(h.b.members(sets::PICKET4).len(), 1);
    assert!(wr_closed.closed().await);
}

#[tokio::test]
async fn dump_partial_write_recreation_aborts_stale_stream_while_sibling_recreation_delivers() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use picket_api::helper::sets;
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    let h = harness(ServerConfig {
        dump_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        admin_conns: 4,
        ..admin_cfg()
    });
    // Populate `picket6` with 5000 IPv6 pair entries so one 4096-entry page (~700 KiB) exceeds
    // Unix socket `SO_SNDBUF` and guarantees a partial write while the peer pauses reading.
    let v6_ops: Vec<SetOp> = (0..5000u32)
        .map(|i| {
            let src: Ipv6Addr = format!("fd12:3456:789a:ffff:ffff:ffff:ffff:{i:x}")
                .parse()
                .unwrap();
            let dst: Ipv6Addr = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
            SetOp {
                set: sets::PICKET6,
                elem: Elem::host_pair(src.into(), dst.into()),
                timeout: Some(picket_api::helper::MAX_TIMEOUT_S),
            }
        })
        .collect();
    assert!(h.b.ipset_add(&v6_ops).iter().all(Result::is_ok));
    assert!(
        h.b.ipset_add(&[SetOp {
            set: sets::PICKET4,
            elem: Elem::host_pair(
                Ipv4Addr::new(192, 168, 7, 1).into(),
                Ipv4Addr::new(93, 184, 216, 7).into(),
            ),
            timeout: Some(300),
        }])
        .iter()
        .all(Result::is_ok)
    );

    // Part A: Sibling (`picket4`) recreated while `picket6` is mid-partial-write -> `picket6`
    // completes cleanly once drained, followed by `rules_repaired(picket4)` on the same stream.
    let mut c_sib = Client::connect(&h).await;
    let hello = c_sib
        .call("hello", json!({"proto_version": 1, "events": true}))
        .await;
    assert_eq!(hello["type"], "hello", "{hello}");
    let p4_inc0 = h.shared.set_incarnation(sets::PICKET4);
    let p6_id = c_sib
        .send("dump", json!({"set": sets::PICKET6, "limit": 4096}))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    h.b.destroy_behind_back(sets::PICKET4);
    h.engine.send(Cmd::Trigger).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl && h.shared.set_incarnation(sets::PICKET4) == p4_inc0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.shared.set_incarnation(sets::PICKET4) > p4_inc0);

    let r1 = c_sib
        .recv()
        .await
        .expect("healthy picket6 partial write finishes");
    let r2 = c_sib.recv().await.expect("sibling rules_repaired follows");
    assert_eq!(r1["type"], "dump", "{r1}");
    assert_eq!(r1["id"], p6_id);
    assert_eq!(r1["data"]["entries"].as_array().unwrap().len(), 4096);
    assert_eq!(r2["type"], "rules_repaired", "{r2}");
    assert_eq!(r2["data"]["recreated_sets"], json!([sets::PICKET4]));
    drop(c_sib);

    // Part B: Same set (`picket6`) recreated while `picket6` is mid-partial-write -> server aborts
    // the stream mid-frame so the peer hits EOF (never decoding stale rows) and frees the cursor.
    let p6_inc0 = h.shared.set_incarnation(sets::PICKET6);
    let mut c_same = Client::connect(&h).await;
    c_same
        .send("dump", json!({"set": sets::PICKET6, "limit": 4096}))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    h.b.destroy_behind_back(sets::PICKET6);
    h.engine.send(Cmd::Trigger).unwrap();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl2 && h.shared.set_incarnation(sets::PICKET6) == p6_inc0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let p6_inc1 = h.shared.set_incarnation(sets::PICKET6);
    assert!(p6_inc1 > p6_inc0);

    assert!(
        c_same.recv().await.is_none(),
        "partial dump write aborted by same-set recreation must end in EOF, never stale rows"
    );

    // Fresh client sees the recreated empty `picket6` at `p6_inc1` with no leaked dump slots.
    let mut c_fresh = Client::connect(&h).await;
    let fresh = c_fresh
        .call("dump", json!({"set": sets::PICKET6, "limit": 10}))
        .await;
    assert_eq!(fresh["type"], "dump", "{fresh}");
    assert!(fresh["data"]["entries"].as_array().unwrap().is_empty());
    assert_eq!(fresh["data"]["set_incarnation"].as_u64(), Some(p6_inc1));
}

#[test]
fn blocking_job_cap_bounds_cancelled_peers_reclaims_queued_work_and_preserves_readiness() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Condvar, Mutex};

    use picket_api::helper::{error_code, sets};
    use picket_edge_helper::backend::{Backend, SetOp};
    use picket_edge_helper::ipset::Elem;

    // Part A: Cap outstanding blocking jobs across cancelled/disconnected peers independently of
    // socket lifetime; preserve fast/status/hello readiness under saturation and reclaim permits
    // once running blocking closures exit.
    let rt_a = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt_a.block_on(async {
        let h = harness(ServerConfig {
            dump_timeout: Duration::from_millis(400),
            max_blocking_jobs: 2,
            admin_conns: 4,
            ..admin_cfg()
        });
        let wide4 = Elem {
            ip: Ipv4Addr::new(10, 80, 0, 0).into(),
            cidr: Some(24),
            ip2: Some(Ipv4Addr::new(203, 0, 113, 0).into()),
            cidr2: Some(24),
        };
        let wide6 = Elem {
            ip: "fd80::".parse::<Ipv6Addr>().unwrap().into(),
            cidr: Some(64),
            ip2: Some("2001:db8::".parse::<Ipv6Addr>().unwrap().into()),
            cidr2: Some(64),
        };
        assert!(
            h.b.ipset_add(&[
                SetOp {
                    set: sets::PICKET4,
                    elem: wide4,
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET6,
                    elem: wide6,
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET_G4,
                    elem: Elem::ip(Ipv4Addr::new(8, 8, 8, 8).into()),
                    timeout: Some(300),
                },
            ])
            .iter()
            .all(Result::is_ok)
        );

        let gate1 = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate2 = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let g1_hook = Arc::clone(&gate1);
        let g2_hook = Arc::clone(&gate2);
        {
            let mut st = h.b.st();
            st.ctl_del_calls = 0;
            st.del_ctl_before_acquire_hooks.push_back(Box::new(move |_| {
                let (m, cv) = &*g1_hook;
                let mut g = m.lock().unwrap();
                g.0 = true;
                cv.notify_all();
                let (_g, wait) = cv
                    .wait_timeout_while(g, Duration::from_secs(3), |s| !s.1)
                    .unwrap();
                assert!(!wait.timed_out(), "blocking cap gate 1 released");
            }));
            st.del_ctl_before_acquire_hooks.push_back(Box::new(move |_| {
                let (m, cv) = &*g2_hook;
                let mut g = m.lock().unwrap();
                g.0 = true;
                cv.notify_all();
                let (_g, wait) = cv
                    .wait_timeout_while(g, Duration::from_secs(3), |s| !s.1)
                    .unwrap();
                assert!(!wait.timed_out(), "blocking cap gate 2 released");
            }));
        }

        let mut c1 = Client::connect(&h).await;
        let mut c2 = Client::connect(&h).await;
        c1.send("dump", json!({"set": sets::PICKET4, "limit": 10})).await;
        c2.send("dump", json!({"set": sets::PICKET6, "limit": 10})).await;

        let w1 = Arc::clone(&gate1);
        let w2 = Arc::clone(&gate2);
        tokio::task::spawn_blocking(move || {
            for gate in [w1, w2] {
                let (m, cv) = &*gate;
                let mut g = m.lock().unwrap();
                while !g.0 {
                    g = cv.wait(g).unwrap();
                }
            }
        })
        .await
        .unwrap();

        // Disconnect BOTH sockets while their blocking workers remain running.
        drop(c1);
        drop(c2);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            h.srv.available_blocking_permits(),
            0,
            "disconnected peers must NOT release blocking permits while workers are still running"
        );

        // Even across more sequential connections than `admin_conns`, saturated blocking jobs
        // refuse extra dumps with BUSY immediately while keeping status/hello/ensure ready.
        for _ in 0..6 {
            let mut c = Client::connect(&h).await;
            let busy = c.call("dump", json!({"set": sets::PICKET_G4, "limit": 10})).await;
            assert_eq!(busy["type"], "error", "{busy}");
            assert_eq!(busy["data"]["code"], error_code::BUSY, "{busy}");

            let st = c.call("status", json!({})).await;
            assert_eq!(
                st["type"], "status",
                "status must stay ready via snapshot fallback while blocking jobs are saturated: {st}"
            );
            let ens = c
                .call(
                    "ensure",
                    json!({"entries": [{"set": sets::PICKET_G4, "dst": "1.1.1.1", "timeout_s": 60}]}),
                )
                .await;
            assert_eq!(ens["type"], "ensure", "{ens}");
        }
        assert_eq!(h.srv.available_blocking_permits(), 0);

        // Release both cancelled workers: they skip cleanup, exit, and reclaim both permits.
        for gate in [&gate1, &gate2] {
            let (m, cv) = &**gate;
            let mut g = m.lock().unwrap();
            g.1 = true;
            cv.notify_all();
        }
        let reclaim_dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < reclaim_dl && h.srv.available_blocking_permits() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(h.srv.available_blocking_permits(), 2);
        assert_eq!(
            h.b.st().ctl_del_calls,
            0,
            "cancelled saturated workers must abort before submitting foreign cleanup"
        );

        let mut healthy = Client::connect(&h).await;
        let g4 = healthy
            .call("dump", json!({"set": sets::PICKET_G4, "limit": 10}))
            .await;
        assert_eq!(g4["type"], "dump", "{g4}");
        assert_eq!(g4["data"]["entries"].as_array().unwrap().len(), 2);
    });

    // Part B: With a saturated 1-thread blocking pool and `max_blocking_jobs = 1`, a timed-out
    // queued dump keeps its deadline, rejects concurrent dumps as BUSY without queueing unbounded
    // work, and reclaims its queued work + permit without running once the blocking pool frees.
    let rt_b = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt_b.block_on(async {
        let h = harness(ServerConfig {
            dump_timeout: Duration::from_millis(180),
            max_blocking_jobs: 1,
            admin_conns: 4,
            ..admin_cfg()
        });
        assert!(
            h.b.ipset_add(&[SetOp {
                set: sets::PICKET_G4,
                elem: Elem::ip(Ipv4Addr::new(9, 9, 9, 9).into()),
                timeout: Some(300),
            }])
            .iter()
            .all(Result::is_ok)
        );

        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let gate_bg = Arc::clone(&gate);
        let blocker = tokio::task::spawn_blocking(move || {
            let (m, cv) = &*gate_bg;
            let mut g = m.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
        });
        {
            let (m, cv) = &*gate;
            let mut g = m.lock().unwrap();
            while !g.0 {
                g = cv.wait(g).unwrap();
            }
        }

        h.b.st().ctl_deadline_calls = 0;
        let mut c1 = Client::connect(&h).await;
        let id1 = c1
            .send("dump", json!({"set": sets::PICKET_G4, "limit": 10}))
            .await;
        let dl_sat = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < dl_sat && h.srv.available_blocking_permits() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(h.srv.available_blocking_permits(), 0);

        // Concurrent dump while queued work occupies the sole permit fails fast with BUSY.
        let mut c2 = Client::connect(&h).await;
        let busy = c2
            .call("dump", json!({"set": sets::PICKET_G4, "limit": 10}))
            .await;
        assert_eq!(busy["type"], "error", "{busy}");
        assert_eq!(busy["data"]["code"], error_code::BUSY, "{busy}");

        // First dump hits its 180 ms deadline and aborts its queued blocking task.
        let r1 = c1.recv().await.expect("timed out dump reply");
        assert_eq!(r1["type"], "error", "{r1}");
        assert_eq!(r1["id"], id1);
        assert_eq!(r1["data"]["code"], error_code::INTERNAL, "{r1}");

        // Release blocker: aborted queued task drops without executing and reclaims permit 1/1.
        {
            let (m, cv) = &*gate;
            let mut g = m.lock().unwrap();
            g.1 = true;
            cv.notify_all();
        }
        blocker.await.unwrap();
        let dl_rec = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < dl_rec && h.srv.available_blocking_permits() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(h.srv.available_blocking_permits(), 1);
        assert_eq!(
            h.b.st().ctl_deadline_calls,
            0,
            "aborted queued dump must be reclaimed without invoking backend"
        );

        let ok = c1
            .call("dump", json!({"set": sets::PICKET_G4, "limit": 10}))
            .await;
        assert_eq!(ok["type"], "dump", "{ok}");
        assert_eq!(ok["data"]["entries"].as_array().unwrap().len(), 1);
    });
}

#[tokio::test]
async fn dump_no_set_preserves_incarnation_and_intervening_recreation_returns_cursor_expired() {
    use std::sync::{Condvar, Mutex};

    use picket_api::helper::{error_code, sets};
    use picket_edge_helper::backend::Backend;

    let h = harness(admin_cfg());
    h.b.destroy_behind_back(sets::PICKET4);

    let mut c = Client::connect(&h).await;
    let hello = c.call("hello", json!({"proto_version": 1, "events": true})).await;
    assert_eq!(hello["type"], "hello", "{hello}");
    let inc0 = hello["data"]["set_incarnations"][sets::PICKET4]
        .as_u64()
        .expect("hello reports picket4 incarnation");

    // 1. Legitimate absence over real Unix socket carries observed `set_incarnation`.
    let no_set = c.call("dump", json!({"set": sets::PICKET4, "limit": 10})).await;
    assert_eq!(no_set["type"], "error", "{no_set}");
    assert_eq!(no_set["data"]["code"], error_code::NO_SET, "{no_set}");
    assert_eq!(no_set["data"]["set_incarnation"].as_u64(), Some(inc0), "{no_set}");

    // 2. Intervening recreation while `dump` observed `no_set` at `inc0`: helper must flush
    //    `rules_repaired(inc1)` FIRST and answer `cursor_expired` instead of stale `no_set`.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_hook = Arc::clone(&gate);
    h.b.st().on_list_no_set = Some(Box::new(move |_| {
        let (m, cv) = &*gate_hook;
        let mut g = m.lock().unwrap();
        g.0 = true;
        cv.notify_all();
        let (_g, wait) = cv
            .wait_timeout_while(g, Duration::from_secs(3), |s| !s.1)
            .unwrap();
        assert!(!wait.timed_out(), "no_set pause gate released in time");
    }));

    let req_id = c.send("dump", json!({"set": sets::PICKET4, "limit": 10})).await;
    let wait_gate = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || {
        let (m, cv) = &*wait_gate;
        let mut g = m.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    })
    .await
    .unwrap();

    h.engine.send(Cmd::Trigger).unwrap();
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl {
        if h.shared.set_incarnation(sets::PICKET4) > inc0
            && h.b.ipset_header(sets::PICKET4).unwrap().is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inc1 = h.shared.set_incarnation(sets::PICKET4);
    assert!(inc1 > inc0, "engine must recreate picket4");
    tokio::time::sleep(Duration::from_millis(20)).await;

    {
        let (m, cv) = &*gate;
        let mut g = m.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    let f1 = c.recv().await.expect("rules_repaired before cursor_expired");
    let f2 = c.recv().await.expect("cursor_expired reply");
    assert_eq!(f1["type"], "rules_repaired", "{f1}");
    assert_eq!(f1["data"]["set_incarnations"][sets::PICKET4].as_u64(), Some(inc1));
    assert_eq!(f2["type"], "error", "{f2}");
    assert_eq!(f2["id"], req_id);
    assert_eq!(f2["data"]["code"], error_code::CURSOR_EXPIRED, "{f2}");

    // 3. Subsequent dump reads the recreated replacement set cleanly at `inc1`.
    let fresh = c.call("dump", json!({"set": sets::PICKET4, "limit": 10})).await;
    assert_eq!(fresh["type"], "dump", "{fresh}");
    assert_eq!(fresh["data"]["set_incarnation"].as_u64(), Some(inc1));
}
