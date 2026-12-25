//! Starts from disk the edge doesn't live through (`picket_edge::starts`, decision record 0340):
//! the real binary, killed by a crash's signal at points of its start, with `note-exit` run after
//! each end as the unit's `ExecStopPost` does; and what an edge that fell back does.
//!
//! A config that needs the firewall helper, on a machine without one, holds the binary for 5 s
//! before it opens its admin socket (seeding) and for 5 s after its bundles are loaded, right
//! before the config goes live: that is where these tests end it.

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use rustix::process::Signal;
use serde_json::{Value, json};

use picket_edge::oom::{ExitNote, note_exit};
use picket_edge::paths::DataLayout;
use picket_edge::service::{self, Running};
use picket_edge::starts::{StartMark, Step};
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
        "profiles": {"default": {"upstream_group": "g"}},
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
    FakeUpstream::plain(|_: &Msg, _: &[u8]| Act::Answer(Ans::records(vec![]))).await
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

    /// Waits until it runs `config` and its listener is open to clients, and returns its status.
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
        let addr = s["listeners"][0]["local"][0].as_str().unwrap();
        tokio::net::TcpStream::connect(addr)
            .await
            .expect("a client gets in");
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

/// `start_fallback` as `status` has it: its key and detail.
fn fallback(status: &Value) -> Option<(&Value, &Value)> {
    status["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "start_fallback")
        .map(|c| (&c["key"], &c["detail"]))
}

/// Three crashes before the newest config is live, wherever they come, lead to the older one,
/// whole. The start after that one tries the newest again, and one crash leads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashes_in_a_start_from_disk_lead_to_the_older_config() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let ids = store(
        &core,
        &d,
        &[config(&up, Some(&head), false), config(&up, Some(&head), true)],
    )
    .await;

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

    let p = Process::run(&d);
    let s = p.serving(&ids[0]).await;
    let (step, f) = fallback(&s).expect("reported");
    assert_eq!((step, &f["crashes"]), (&json!("older_config"), &json!(3)), "{f}");
    assert_eq!(f["running"], picket_api::ids::short_id(&ids[0]));
    assert!(f["running_stored_at"].is_string(), "{f}");
    assert_eq!(s["bundles"].as_object().unwrap().len(), 1, "with its bundle: {s}");
    assert_eq!(
        state(&d).configs.first().unwrap().hash,
        ids[1],
        "the newest is kept"
    );
    p.end(Signal::TERM);

    let p = Process::run(&d);
    p.seeding().await;
    assert_eq!(state(&d).start.as_ref().unwrap().step, Step::Full);
    p.end(Signal::ABORT);
    let p = Process::run(&d);
    p.serving(&ids[0]).await;
}

/// With no older config the edge is closed: it answers no DNS and says so to core, whose
/// config then ends that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edge_answers_nothing_until_core_sends_a_config_that_runs() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    store(&core, &d, &[config(&up, None, true)]).await;
    for _ in 0..3 {
        let p = Process::run(&d);
        p.seeding().await;
        p.end(Signal::ABORT);
    }
    core.with(|s| {
        s.config = None;
        s.hellos.clear();
    });
    write_edge_json(&d.config, Some(&core), json!({}));
    let p = Process::run(&d);
    assert!(wait_until(T, || core.with(|s| !s.hellos.is_empty())).await);
    let told = core.with(|s| s.hellos[0].conditions.clone());
    let told = told
        .iter()
        .find(|c| c.kind == "start_fallback")
        .expect("in its first hello");
    assert_eq!(told.key.as_deref(), Some("closed"));
    let s = p.status().unwrap();
    assert_eq!((&s["config"], &s["listeners"]), (&Value::Null, &json!([])));

    let object = core.set_config(&config(&up, None, false));
    core.changed(&object);
    p.serving(&core.config_id()).await;
    assert!(wait_until(T, || state(&d).failed_starts.is_none()).await);
    assert!(wait_until(T, || p.status().is_some_and(|s| fallback(&s).is_none())).await);
}

/// Once the config is live nothing counts, or a client that finds a query that crashes the edge
/// could take its newest config away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashes_once_the_config_is_live_never_count() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let ids = store(&core, &d, &[config(&up, None, false), config(&up, None, false)]).await;
    for _ in 0..7 {
        let p = Process::run(&d);
        let s = p.serving(ids.last().unwrap()).await;
        assert_eq!(fallback(&s), None);
        let st = state(&d);
        assert_eq!((&st.start, &st.failed_starts), (&None, &None));
        p.end(Signal::ABORT);
    }
}

/// Leaves the state a run at `step` that crashed for the `CRASHES_PER_STEP`-th time leaves.
pub fn crash_at(d: &Dirs, step: Step, times: u32) {
    let layout = DataLayout::new(&d.data);
    for _ in 0..times {
        let store = StateStore::load(&layout.state_json()).unwrap();
        store.record_start(Some(StartMark::now(step))).unwrap();
        let note = ExitNote {
            result: "core-dump".into(),
            ..Default::default()
        };
        assert!(note_exit(&layout, &note).unwrap());
        picket_edge::oom::at_start(&layout, &store, None).unwrap();
    }
}

/// The keys of the `start_fallback` conditions the edge holds.
fn steps_of(r: &Running) -> Vec<String> {
    let c = r.edge.conditions.snapshot();
    c.into_iter()
        .filter(|c| c.kind == "start_fallback")
        .filter_map(|c| c.key)
        .collect()
}

fn delete_all(dir: &Path, within: &str) -> usize {
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap().map(Result::unwrap) {
        if e.file_type().unwrap().is_dir() {
            n += delete_all(&e.path(), within);
        } else if dir.ends_with(within) {
            std::fs::remove_file(e.path()).unwrap();
            n += 1;
        }
    }
    n
}

/// An older config that lacks a bundle runs without it in an ordinary start (it is left out),
/// but not in a fallback: the edge is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_never_runs_an_older_config_without_a_bundle() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let ids = store(
        &core,
        &d,
        &[config(&up, Some(&head), false), config(&up, Some(&head), true)],
    )
    .await;
    crash_at(&d, Step::Full, 3);
    let r = start(&d).await;
    assert_eq!(r.edge.active().config_hash.as_ref(), Some(&ids[0]));
    assert_eq!(steps_of(&r), ["older_config"]);
    r.shutdown().await;

    assert!(delete_all(&d.data.join("bundles"), "heads") > 0);
    crash_at(&d, Step::Full, 1);
    let r = start(&d).await;
    assert_eq!(r.edge.active().config, None, "closed");
    assert_eq!(steps_of(&r), ["closed"]);
    assert!(r.edge.dns.listeners.status().is_empty());
    r.shutdown().await;
}

/// Core lists no head for a bundle it hasn't built, though the config's profiles name it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_never_runs_an_older_config_whose_bundle_was_never_built() {
    let (up, core, d) = (upstream().await, MockCore::start().await, dirs());
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let mut older = config(&up, Some(&head), false);
    older["profiles"]["default"]["block"] = json!(["b", "unbuilt"]);
    store(&core, &d, &[older, config(&up, Some(&head), false)]).await;
    crash_at(&d, Step::Full, 3);
    let r = start(&d).await;
    assert_eq!(r.edge.active().config, None);
    assert_eq!(steps_of(&r), ["closed"]);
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

    crash_at(&d, Step::Full, 3);
    // Core has no config for it, so it stays closed.
    core.with(|s| {
        s.config = None;
        s.heartbeats.clear();
    });
    seen.store(0, SeqCst);
    let r = run().await;
    assert_eq!(steps_of(&r), ["closed"]);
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
        let mut mark = StartMark::now(Step::Full);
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
        picket_edge::oom::at_start(&layout, &store, None).unwrap();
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
