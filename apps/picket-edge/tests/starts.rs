//! Starts from disk the edge doesn't live through (`picket_edge::starts`, decision record 0340):
//! the real binary, killed by a crash's signal at points of its start, with `note-exit` run after
//! each end as the unit's `ExecStopPost` does; and what a closed edge does.
//!
//! A config that needs the firewall helper, on a machine without one, holds the binary for 5 s
//! before it opens its admin socket (seeding) and for 5 s after its bundles are loaded, right
//! before the config goes live: that is where these tests end it.

use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use rustix::process::Signal;
use serde_json::{Value, json};

use picket_edge::bundles::PublicationObserver;
use picket_edge::edge::{ActiveState, Edge};
use picket_edge::oom::{ExitNote, note_exit};
use picket_edge::paths::DataLayout;
use picket_edge::service::{self, Running};
use picket_edge::starts::StartMark;
use picket_edge::state::{State, StateStore};

use crate::bundlekit::*;
use crate::dnsh::*;
use crate::support::{Dirs, MockCore, dirs, simulated_tuning, wait_until, write_edge_json};

const T: Duration = Duration::from_secs(30);

fn config(up: &FakeUpstream, head: Option<&str>, needs_helper: bool) -> Value {
    let mut c = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g", "block_response": {"type": "nxdomain", "ttl": 10}}},
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "logging": {"spool_after_s": 1},
    });
    if let Some(h) = head {
        c["profiles"]["default"]["block"] = json!(["b"]);
        c["bundles"] = json!({"b": h});
    }
    if needs_helper {
        c["unifi"] =
            json!({"networks": [{"network": picket_edge::testkit::NETWORK, "destination": "enforce"}]});
    }
    c
}

async fn upstream() -> FakeUpstream {
    FakeUpstream::plain(|m: &Msg, _: &[u8]| Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 0)])))
        .await
}

async fn start(d: &Dirs) -> Running {
    let mut t = simulated_tuning(&d.data);
    t.firewall.socket = d.run.join("no-helper.sock");
    t.firewall.seed_wait = Duration::from_millis(50);
    t.bundles.start_retry = Duration::from_millis(200);
    service::start(d.options(), t, |_| {}).await.unwrap()
}

/// Runs each of `configs` once in this process, so that the edge has them stored, newest last,
/// and leaves an edge that can't reach core. Returns their ids.
async fn store(core: &MockCore, d: &Dirs, configs: &[Value]) -> Vec<String> {
    write_edge_json(&d.config, Some(core), json!({}));
    let mut ids = Vec::new();
    let mut r = None;
    for c in configs {
        let object = core.set_config(c);
        ids.push(core.config_id());
        match &r {
            None => r = Some(start(d).await),
            Some(_) => core.changed(&object),
        }
        let edge = Arc::clone(&r.as_ref().unwrap().edge);
        let id = core.config_id();
        assert!(
            wait_until(T, || edge.active().config_hash.as_ref() == Some(&id)
                && edge.state.get().configs.first().map(|c| &c.hash) == Some(&id)
                && edge.state.get().attempt.is_none())
            .await,
            "stored: {:?}",
            edge.convergence.load()
        );
    }
    r.unwrap().shutdown().await;
    write_edge_json(&d.config, None, json!({}));
    ids
}

fn state(d: &Dirs) -> Arc<State> {
    StateStore::load(&d.data.join("state.json")).unwrap().get()
}

fn command(d: &Dirs, what: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_picket-edge"));
    c.arg(what)
        .arg("--config")
        .arg(&d.config)
        .arg("--data-dir")
        .arg(&d.data)
        .arg("--runtime-dir")
        .arg(&d.run)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("WATCHDOG_USEC")
        .env_remove("PICKET_EDGE_SERVICE")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

/// One run of the binary.
struct Process<'a> {
    d: &'a Dirs,
    child: Child,
    /// How many starts `state.json` counted before this one.
    before: u32,
}

impl Drop for Process<'_> {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.child.kill().unwrap();
            self.child.wait().unwrap();
        }
    }
}

impl<'a> Process<'a> {
    fn run(d: &'a Dirs) -> Self {
        let before = state(d).starts;
        let child = command(d, "run").spawn().unwrap();
        Self { d, child, before }
    }

    /// Whether this run, not the one before, has marked its start.
    fn marked(&self) -> bool {
        let s = state(self.d);
        s.starts > self.before && s.start.is_some()
    }

    /// Waits until it holds before its config is read for the start.
    async fn seeding(&self) {
        assert!(wait_until(T, || self.marked()).await, "marked");
        assert!(self.status().is_none(), "it is still seeding");
    }

    /// Waits until its bundles are loaded and its config is held right before it goes live.
    async fn loaded(&self) {
        let mut last = None;
        assert!(
            wait_until(T, || {
                last = self.status();
                last.as_ref()
                    .is_some_and(|s| s["memory"]["accounted"].as_u64() > Some(0))
            })
            .await,
            "bundles loaded: {last:?}"
        );
        assert!(self.marked() && last.unwrap()["config"].is_null(), "not live yet");
    }

    fn status(&self) -> Option<Value> {
        let out = command(self.d, "status")
            .arg("--json")
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| serde_json::from_slice(&out.stdout).unwrap())
    }

    /// Waits until it runs `config` and replies to a client, and returns its status.
    async fn serving(&self, config: &str) -> Value {
        let mut last = None;
        let short = picket_api::ids::short_id(config);
        assert!(
            wait_until(T, || {
                last = self.status();
                last.as_ref()
                    .is_some_and(|s| s["config"] == short && s["listeners"][0]["local"][0].is_string())
            })
            .await,
            "{last:?}"
        );
        let s = last.unwrap();
        // A reply, whatever it says: this machine's own interfaces aren't on the test's networks.
        // `answers` checks what a client with an assignment gets.
        let addr = s["listeners"][0]["local"][0].as_str().unwrap().parse().unwrap();
        udp_q(addr, &Q::new("allowed.example", 1)).await;
        s
    }

    /// Ends it with `signal` (Rust's own handler swallows a SEGV sent from outside), and tells `note-exit` as systemd would.
    fn end(mut self, signal: Signal) {
        rustix::process::kill_process(rustix::process::Pid::from_child(&self.child), signal).unwrap();
        let status = self.child.wait().unwrap();
        let (result, code, name) = match status.signal() {
            None => ("success", "exited", "0"),
            Some(15) => ("success", "killed", "TERM"),
            Some(9) => ("signal", "killed", "KILL"),
            Some(_) => ("core-dump", "dumped", "ABRT"),
        };
        let noted = Command::new(env!("CARGO_BIN_EXE_picket-edge"))
            .args(["note-exit", "--data-dir"])
            .arg(&self.d.data)
            .env("SERVICE_RESULT", result)
            .env("EXIT_CODE", code)
            .env("EXIT_STATUS", name)
            .status()
            .unwrap();
        assert!(noted.success());
    }
}

/// `start_fallback`'s detail, as `status` has it.
fn fallback(status: &Value) -> Option<&Value> {
    let c = status["conditions"].as_array().unwrap();
    c.iter()
        .find(|c| c["kind"] == "start_fallback")
        .map(|c| &c["detail"])
}

/// Three crashes before the stored config is live, wherever they come, close the edge. The start
/// after a closed one tries the config again, and one crash closes it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_crashes_in_a_start_from_disk_close_the_edge() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    store(&core, &d, &[config(&up, Some(&head), true)]).await;

    let p = Process::run(&d);
    p.seeding().await;
    p.end(Signal::ABORT);
    // Ends nobody can lay at the start's door in between: they neither count nor end the count.
    for signal in [Signal::TERM, Signal::KILL] {
        let p = Process::run(&d);
        p.seeding().await;
        p.end(signal);
    }
    let p = Process::run(&d);
    p.loaded().await;
    p.end(Signal::ABORT);
    let p = Process::run(&d);
    p.seeding().await;
    assert_eq!(state(&d).failed_starts.as_ref().unwrap().crashes, 2);
    p.end(Signal::ABORT);

    for crashes in [3, 4] {
        let p = Process::run(&d);
        let mut s = None;
        assert!(
            wait_until(T, || {
                s = p.status();
                s.is_some() && state(&d).failed_starts.as_ref().is_some_and(|f| f.settled)
            })
            .await
        );
        let s = s.unwrap();
        assert_eq!(fallback(&s).expect("reported")["crashes"], crashes);
        assert_eq!(
            (&s["closed"], &s["config"], &s["listeners"]),
            (&json!(true), &Value::Null, &json!([]))
        );
        assert_eq!(state(&d).configs.len(), 1, "what is stored is kept");
        p.end(Signal::TERM);
        let p = Process::run(&d);
        p.seeding().await;
        p.end(Signal::ABORT);
    }
}

/// What a client with an assignment gets: the address of a name that passes, and no such name for
/// one on the block list.
async fn answers(r: &Running) -> std::net::SocketAddr {
    let l = &r.edge.dns.listeners;
    assert!(wait_until(T, || !l.local_addrs("lan-dns").is_empty()).await);
    let addr = l.local_addrs("lan-dns")[0];
    let passes = udp_q(addr, &Q::new("allowed.example", 1)).await;
    assert_eq!(
        passes.ips(),
        ["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]
    );
    let blocked = udp_q(addr, &Q::new("blocked.example", 1)).await;
    assert_eq!((blocked.rcode, blocked.ips().len()), (3, 0));
    addr
}

/// Whether a client's query to `addr` finds nobody there. Asked again like a client does: the query or
/// the kernel's refusal can get lost.
async fn no_answer(addr: std::net::SocketAddr) -> bool {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    let query = Q::new("allowed.example", 1).bytes();
    let refused = |e: std::io::Error| e.kind() == std::io::ErrorKind::ConnectionRefused;
    let ask = async {
        loop {
            // An earlier query's refusal can come as this one is sent.
            if let Err(e) = socket.send(&query).await {
                return refused(e);
            }
            let wait = std::time::Duration::from_secs(1);
            if let Ok(reply) = tokio::time::timeout(wait, socket.recv(&mut [0; 512])).await {
                return reply.is_err_and(refused);
            }
        }
    };
    tokio::time::timeout(T, ask)
        .await
        .expect("an answer or a refusal")
}

/// Whether the edge's data directory, with all in it, takes writes.
fn writable(d: &Dirs, yes: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = vec![d.data.clone()];
    while let Some(dir) = dirs.pop() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                dirs.push(e.path());
            }
        }
        if !yes {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
    }
}

/// #2562: a start whose data directory takes no writes answers DNS from what is stored, and stores
/// its state once it does. A crash before it still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_cannot_write_answers_and_stores_its_state_later() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let cfg = config(&up, Some(&publish(&core, &b.head, &b.blobs)), false);
    store(&core, &d, std::slice::from_ref(&cfg)).await;
    // The last run stopped in another boot, so the start has a clock floor to store as well.
    let layout = DataLayout::new(&d.data);
    let floor = picket_edge::assignment::ClockFloor {
        at: 1000,
        boot_id: Some("another".into()),
        boot_s: 0,
        stopped: true,
    };
    let stored = StateStore::load(&layout.state_json()).unwrap();
    stored.update(|s| s.unifi_clock_floor = Some(floor)).unwrap();
    std::fs::remove_file(d.data.join("identity/secrets.key")).unwrap();
    let before = state(&d);

    writable(&d, false);
    let r = start(&d).await;
    answers(&r).await;
    assert_eq!(*state(&d), *before, "nothing could be stored");
    let ready = || r.edge.state.get().ready_version.is_some();
    assert!(wait_until(T, ready).await);
    assert_eq!(r.edge.state.get().starts, before.starts + 1);
    writable(&d, true);
    assert!(wait_until(T, || state(&d).starts == before.starts + 1).await);
    let now = state(&d);
    assert_eq!(now.start, None, "the start is over");
    assert!(!now.unifi_clock_floor.as_ref().unwrap().stopped);
    r.shutdown().await;

    // The third crash in a row can't be stored, and closes the edge all the same.
    crashed(&d, 2);
    let layout = DataLayout::new(&d.data);
    StateStore::load(&layout.state_json())
        .unwrap()
        .record_start(Some(StartMark::now()));
    let note = ExitNote {
        result: "core-dump".into(),
        ..Default::default()
    };
    assert!(note_exit(&layout, &note).unwrap());
    writable(&d, false);
    let r = start(&d).await;
    assert!(r.edge.closed);
    writable(&d, true);
    let crashes = || state(&d).failed_starts.as_ref().map(|f| f.crashes);
    assert!(wait_until(T, || crashes() == Some(3)).await);
    assert!(wait_until(T, || !layout.exit_note().exists()).await);
    r.shutdown().await;
}

/// #2587: an edge that starts while its data directory takes no writes says so in its first hello, and
/// no longer once it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_hears_that_an_edge_cannot_store_its_state() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let cfg = config(&up, None, false);
    store(&core, &d, std::slice::from_ref(&cfg)).await;
    core.with(|s| s.hellos.clear());
    write_edge_json(&d.config, Some(&core), json!({}));
    writable(&d, false);
    let r = start(&d).await;
    let hello = wait_until(T, || core.with(|s| !s.hellos.is_empty())).await;
    let told = core.with(|s| s.hellos.first().map(|h| h.conditions.clone()));
    writable(&d, true);
    assert!(hello);
    assert!(
        told.iter().flatten().any(|c| c.kind == "state_not_saved"),
        "{told:?}"
    );
    assert!(wait_until(T, || !r.edge.conditions.is_set("state_not_saved", None)).await);
    r.shutdown().await;
}

/// A client's queries before the crashes, while the edge is closed, and once core sent a config
/// that runs. Core hears of it in the closed edge's first hello.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_answers_no_client_until_core_sends_a_config_that_runs() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let mut cfg = config(&up, Some(&publish(&core, &b.head, &b.blobs)), false);
    // The same port in every run, so the query goes where the stored config would listen, on an
    // address no other test uses.
    cfg["listeners"][0]["bind"] = json!("127.0.77.1:5377");
    store(&core, &d, std::slice::from_ref(&cfg)).await;
    let r = start(&d).await;
    let addr = answers(&r).await;
    r.shutdown().await;

    // Without core: the start after a closed one tries what is stored again, and it runs.
    crashed(&d, 3);
    let r = start(&d).await;
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .failed_starts
            .as_ref()
            .is_some_and(|f| f.settled))
        .await
    );
    assert!(no_answer(addr).await);
    r.shutdown().await;
    let r = start(&d).await;
    answers(&r).await;
    assert_eq!(r.edge.state.get().failed_starts, None);
    assert!(!r.edge.conditions.is_set("start_fallback", None));
    r.shutdown().await;

    crashed(&d, 3);
    core.with(|s| {
        s.config = None;
        s.hellos.clear();
    });
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d).await;
    assert!(wait_until(T, || core.with(|s| !s.hellos.is_empty())).await);
    let told = core.with(|s| s.hellos[0].conditions.clone());
    assert!(told.iter().any(|c| c.kind == "start_fallback"), "{told:?}");
    assert!(r.edge.dns.listeners.status().is_empty());
    assert!(no_answer(addr).await);

    let object = core.set_config(&cfg);
    core.changed(&object);
    assert!(wait_until(T, || crate::support::live(&r.edge, &object)).await);
    answers(&r).await;
    assert!(wait_until(T, || r.edge.state.get().failed_starts.is_none()).await);
    assert!(wait_until(T, || !r.edge.conditions.is_set("start_fallback", None)).await);
    r.shutdown().await;
    // And from its disk again.
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d).await;
    answers(&r).await;
    r.shutdown().await;
}

/// A closed edge reaches core, which names the stored config, held back after three killed attempts
/// (#2393). The stored assignment stays, so a start without core serves
/// again. So it does when core names another meanwhile, which the edge can't take while it is closed (#2870), also
/// one for a new configuration when neither can be used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_keeps_its_assignment_for_its_next_start() {
    use picket_api::session::ActivationState::{Blocked, Retrying};
    use picket_edge::oom::{KILLED_REFUSE_AFTER, KilledAttempts, cause, target_key};
    for (replaced, by_config) in [(false, false), (true, false), (true, true)] {
        let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
        let b = build_bundle("b", &["||blocked.example^"], None);
        let head = publish(&core, &b.head, &b.blobs);
        let mut cfg = config(&up, Some(&head), false);
        store(&core, &d, std::slice::from_ref(&cfg)).await;
        let stored = StateStore::load(&d.data.join("state.json")).unwrap();
        let id = core.config_id();
        let killed = KilledAttempts {
            target: target_key(&id, &[("b".to_owned(), head)].into(), &Default::default()),
            object: id.clone(),
            config: id.clone(),
            kills: KILLED_REFUSE_AFTER,
            cause: cause::OOM_KILL.into(),
            at: picket_api::time::Timestamp::now(),
            served: true,
            version: picket_api::release_version().to_owned(),
        };
        stored.update(|s| s.killed = Some(killed)).unwrap();
        crashed(&d, 3);
        if replaced {
            cfg["lan"] = json!({"profile": "default", "clients": {"127.0.0.9": {"profiles": ["default"]}}});
            if by_config {
                // Its list is missing, and so is its assignment.
                cfg["bundles"]["b"] = "ab".repeat(32).into();
                cfg["limits"]["client_inflight"] = 9_999.into();
                let (next, _) = crate::support::lan_assignment(&mut cfg.clone()).unwrap();
                let layout = picket_edge::paths::DataLayout::new(&d.data);
                let fp = picket_edge::identity::load_existing(&layout).unwrap().fp_path();
                core.with(|s| s.unavailable.insert(format!("assignments/{fp}/{next}.json")));
            }
            core.set_config(&cfg);
            assert_eq!(core.config_id() == id, !by_config);
        }

        write_edge_json(&d.config, Some(&core), json!({}));
        let r = start(&d).await;
        let edge = Arc::clone(&r.edge);
        let blocked =
            |a: &picket_api::session::ActivationStatus| a.state == if by_config { Retrying } else { Blocked };
        let held_back = || edge.convergence.load().activation.as_ref().is_some_and(blocked);
        assert!(wait_until(T, held_back).await);
        // Nor does naming it all again change that. Rounds run one after the other, so a round is over
        // once the next one fetches.
        for again in ["again", "and again"] {
            let n = core.with(|s| s.fetches.len());
            core.changed(again);
            assert!(wait_until(T, || core.with(|s| s.fetches.len()) > n).await);
        }
        assert!(
            edge.assignment.held().is_some(),
            "replaced {replaced}, by a config {by_config}"
        );
        assert_eq!(edge.active().config, None);
        drop(edge);
        r.shutdown().await;

        write_edge_json(&d.config, None, json!({}));
        let r = start(&d).await;
        answers(&r).await;
        r.shutdown().await;
    }
}

/// Once the config is live nothing counts, or a client that finds a query that crashes the edge
/// could take its newest config away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashes_once_the_config_is_live_never_count() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let ids = store(&core, &d, &[config(&up, None, false)]).await;
    for _ in 0..7 {
        let p = Process::run(&d);
        let s = p.serving(ids.last().unwrap()).await;
        assert_eq!(fallback(&s), None);
        let st = state(&d);
        assert_eq!((&st.start, &st.failed_starts), (&None, &None));
        p.end(Signal::ABORT);
    }
}

/// Leaves the state `times` starts that crashed leave.
pub fn crashed(d: &Dirs, times: u32) {
    let layout = DataLayout::new(&d.data);
    for _ in 0..times {
        let store = StateStore::load(&layout.state_json()).unwrap();
        store.record_start(Some(StartMark::now()));
        let note = ExitNote {
            result: "core-dump".into(),
            ..Default::default()
        };
        assert!(note_exit(&layout, &note).unwrap());
        picket_edge::oom::at_start(&layout, &store, None);
    }
}

/// Copies the edge's data the moment a config goes live, as a power cut then would leave it.
#[derive(Debug)]
struct Snapshots(tempfile::TempDir);

impl PublicationObserver for Snapshots {
    fn published(&self, edge: &Edge, state: &ActiveState) {
        let Some(config) = &state.config_hash else { return };
        let to = self.0.path().join(config);
        if !to.exists() {
            std::fs::create_dir(&to).unwrap();
            // What the activation writes: other tasks may be writing the rest now.
            let files = ["state.json", "config", "assignments", "bundles"].map(|f| edge.layout.root.join(f));
            let copied = Command::new("cp").arg("-a").args(files).arg(&to).status();
            assert!(copied.unwrap().success());
        }
    }
}

/// A crash or power cut right after a config went live brings back that config, with its bundle
/// heads, and not the one before it: a client gets what the newest asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_is_stored_before_it_goes_live() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    write_edge_json(&d.config, Some(&core), json!({}));
    let older = config(&up, Some(&publish_list(&core, "||other.example^")), false);
    let mut newest = config(&up, Some(&publish_list(&core, "||blocked.example^")), false);
    newest["logging"] = json!({"spool_after_s": 7});
    let snapshots = Arc::new(Snapshots(tempfile::tempdir().unwrap()));
    let mut t = simulated_tuning(&d.data);
    t.firewall.socket = d.run.join("no-helper.sock");
    t.bundles.observe = Some(Arc::clone(&snapshots) as Arc<dyn PublicationObserver>);
    let object = core.set_config(&older);
    let r = service::start(d.options(), t, |_| {}).await.unwrap();
    assert!(wait_until(T, || crate::support::live(&r.edge, &object)).await);
    let object = core.set_config(&newest);
    core.changed(&object);
    assert!(wait_until(T, || crate::support::live(&r.edge, &object)).await);
    answers(&r).await;
    r.shutdown().await;

    let mut cut = dirs();
    cut.data = snapshots.0.path().join(core.config_id());
    write_edge_json(&cut.config, None, json!({}));
    let r = start(&cut).await;
    assert_eq!(r.edge.active().config_hash, Some(core.config_id()));
    answers(&r).await;
    r.shutdown().await;
}

fn publish_list(core: &MockCore, rule: &str) -> String {
    let b = build_bundle("b", &[rule], None);
    publish(core, &b.head, &b.blobs)
}

/// A damaged stored config closes the edge, which says so again after a restart. `cleanup-unifi`
/// still finds a config named that it can't read, instead of none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_stored_config_closes_the_edge_until_core_sends_one() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let cfg = config(&up, Some(&publish(&core, &b.head, &b.blobs)), false);
    let ids = store(&core, &d, std::slice::from_ref(&cfg)).await;
    let file = d.data.join(format!("config/{}.json", ids[0]));
    std::fs::write(&file, b"{").unwrap();
    for _ in 0..2 {
        let r = start(&d).await;
        assert_eq!(r.edge.active().config, None);
        assert!(r.edge.conditions.is_set("start_fallback", None));
        assert!(r.edge.dns.listeners.status().is_empty());
        r.shutdown().await;
    }
    let layout = DataLayout::new(&d.data);
    assert!(picket_edge::controller::cleanup::nothing_to_clean(&layout).is_err());

    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d).await;
    answers(&r).await;
    assert!(wait_until(T, || !r.edge.conditions.is_set("start_fallback", None)).await);
    r.shutdown().await;
    // The file is whole again.
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d).await;
    answers(&r).await;
    r.shutdown().await;
}

/// #2579: a `state.json` that can't be read ends the start and stays as it is. Such an end is no crash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_that_cannot_be_read_ends_the_start_and_counts_as_no_crash() {
    use std::os::unix::fs::PermissionsExt;
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let cfg = config(&up, Some(&publish(&core, &b.head, &b.blobs)), false);
    store(&core, &d, std::slice::from_ref(&cfg)).await;
    crashed(&d, 2);
    let before = state(&d);
    let file = d.data.join("state.json");
    let mode = |m: u32| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
    for _ in 0..3 {
        mode(0o000);
        let r = service::start(d.options(), simulated_tuning(&d.data), |_| {}).await;
        assert!(r.is_err());
        let note = ExitNote {
            result: "exit-code".into(),
            code: "exited".into(),
            status: "1".into(),
            ..Default::default()
        };
        note_exit(&DataLayout::new(&d.data), &note).unwrap();
        mode(0o600);
        assert_eq!(*state(&d), *before);
    }
    let r = start(&d).await;
    assert!(!r.edge.closed);
    answers(&r).await;
    r.shutdown().await;
}

/// A closed edge leaves the firewall as its last config left it: it doesn't even connect to the
/// helper. With the same config, an ordinary start does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_sends_nothing_to_the_helper() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    store(&core, &d, &[config(&up, None, true)]).await;
    write_edge_json(&d.config, Some(&core), json!({}));
    let socket = d.run.join("helper.sock");
    std::fs::create_dir_all(&d.run).unwrap();
    let helper = tokio::net::UnixListener::bind(&socket).unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&seen);
    tokio::spawn(async move {
        while helper.accept().await.is_ok() {
            counted.fetch_add(1, SeqCst);
        }
    });
    let run = async || {
        let mut t = simulated_tuning(&d.data);
        t.firewall.socket.clone_from(&socket);
        t.firewall.seed_wait = Duration::from_millis(500);
        t.firewall.reconnect = (Duration::from_millis(20), Duration::from_millis(50));
        service::start(d.options(), t, |_| {}).await.unwrap()
    };
    let r = run().await;
    assert!(
        wait_until(T, || seen.load(SeqCst) > 0).await,
        "an ordinary start does"
    );
    r.shutdown().await;

    crashed(&d, 3);
    // Core has no config for it, so it stays closed.
    core.with(|s| {
        s.config = None;
        s.heartbeats.clear();
    });
    seen.store(0, SeqCst);
    let r = run().await;
    assert!(r.edge.conditions.is_set("start_fallback", None));
    // Several rounds of every worker: the heartbeats come after them.
    assert!(wait_until(T, || core.with(|s| s.heartbeats.len() >= 5)).await);
    assert_eq!(seen.load(SeqCst), 0, "the helper was never asked anything");
    assert!(r.edge.dns.listeners.status().is_empty());
    r.shutdown().await;
}

/// A mark that says nothing about this release's starts, or a write cut short, counts nothing.
#[test]
fn old_marks_and_a_cut_write_count_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = DataLayout::new(tmp.path());
    let crashes = |change: &dyn Fn(&mut StartMark), note: Option<(&str, &str)>| {
        let store = StateStore::load(&layout.state_json()).unwrap();
        let mut mark = StartMark::now();
        change(&mut mark);
        store.update(|s| s.start = Some(mark)).unwrap();
        if let Some((result, status)) = note {
            let note = ExitNote {
                result: result.into(),
                status: status.into(),
                ..Default::default()
            };
            note_exit(&layout, &note).unwrap();
        }
        // A power cut in the middle of a write leaves the file it was to replace, and a part.
        std::fs::write(tmp.path().join(".state.json.tmp"), b"{\"start\": {\"st").unwrap();
        let store = StateStore::load_or_reset(&layout.state_json()).unwrap();
        picket_edge::oom::at_start(&layout, &store, None);
        let st = store.get();
        assert_eq!(st.start, None);
        st.failed_starts.as_ref().map_or(0, |f| f.crashes)
    };
    assert_eq!(
        crashes(&|m| m.version = "0.0.1".into(), Some(("core-dump", "ABRT"))),
        0
    );
    assert_eq!(
        crashes(&|m| m.kernel.boot_id = Some("another".into()), None),
        0,
        "a power cut"
    );
    assert_eq!(crashes(&|_| {}, Some(("success", "0"))), 0, "a stop");
    assert_eq!(crashes(&|_| {}, Some(("exit-code", "1"))), 0, "a full disk");
    assert_eq!(crashes(&|_| {}, Some(("core-dump", "ABRT"))), 1);
    assert_eq!(crashes(&|_| {}, None), 1, "the same boot, and no note");
    assert_eq!(crashes(&|_| {}, Some(("exit-code", "101"))), 2, "a panic");
}
