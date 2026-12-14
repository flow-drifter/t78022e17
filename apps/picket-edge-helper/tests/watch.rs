//! Integration tests for event-driven firewall change detection (`LockWatch`, `watch_udapi`,
//! coalesced wakes, 2 s netlink set ticks, 10 s healthy backstop, and 2 s degraded fallback).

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

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::{Duration, Instant};

use common::{fx, lan, redirect, req};
use picket_api::edge_config::FwMode;
use picket_api::helper::RulesRepaired;
use picket_edge_helper::engine::{self, Cmd, Engine};
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::fast;
use picket_edge_helper::ipset::{SetFamily, SetType};
use picket_edge_helper::iptables::exec::parse_ip_addr_json;
use picket_edge_helper::iptables::nat::IfAddr;
use picket_edge_helper::iptables::{ExecError, Family, Platform, TableName};
use picket_edge_helper::rules::Desired;
use picket_edge_helper::server::{self, Server, ServerConfig};
use picket_edge_helper::shared::{Mailbox, Shared};
use picket_edge_helper::watch::{LockWatch, watch_udapi};
use tokio::sync::{oneshot, watch as tokio_watch};

const WAN: &str = "UBIOS_LAN_WAN_USER";

fn fixture_addrs() -> Vec<IfAddr> {
    parse_ip_addr_json(fx("ip-addr.json").as_bytes()).unwrap()
}

struct Harness {
    b: Arc<FakeBackend>,
    shared: Arc<Shared>,
    etx: SyncSender<Cmd>,
    lock_path: PathBuf,
    _dir: tempfile::TempDir,
    engine_thread: Option<std::thread::JoinHandle<()>>,
}

impl Harness {
    fn start(with_nat: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("xtables.lock");
        std::fs::write(&lock_path, b"").unwrap();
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
        b.st().addrs = fixture_addrs();
        if with_nat {
            b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-present.rules"));
            b.set_table(Family::V6, TableName::Nat, &fx("nat6-redirect-present.rules"));
        }
        let shared = Shared::new();
        let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
        let watcher = LockWatch::new(lock_path.clone(), shared.clone(), etx.clone());
        assert!(
            watcher.is_healthy(),
            "lock watcher should arm on tempdir lock file"
        );
        let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
        e.startup();
        let mut req = lan();
        if with_nat {
            req.redirect = vec![redirect(true)];
        }
        let resp = e.apply(&req).unwrap();
        assert!(resp.rules_ok, "initial apply failed: {resp:?}");
        assert!(
            e.settled(),
            "engine should be settled after initial apply: {resp:?}"
        );
        // Clear any wake left from startup/apply before starting the loop.
        let _ = shared.take_wake();
        let engine_thread = std::thread::spawn(move || engine::run_with_watcher(e, erx, Some(watcher)));
        Self {
            b,
            shared,
            etx,
            lock_path,
            _dir: dir,
            engine_thread: Some(engine_thread),
        }
    }

    fn has_v4_jump(&self) -> bool {
        self.b
            .rules(Family::V4, WAN)
            .iter()
            .any(|r| r.contains("PICKET-FWD"))
    }

    fn wipe_v4_filter(&self) {
        self.b.set_table(
            Family::V4,
            TableName::Filter,
            &fx("filter-block-all-reject.rules"),
        );
        assert!(!self.has_v4_jump());
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let (tx, rx) = oneshot::channel();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort test cleanup during drop"
        )]
        let _ = self.etx.send(Cmd::Shutdown(tx));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort test cleanup during drop"
        )]
        let _ = rx.blocking_recv();
        if let Some(h) = self.engine_thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort test cleanup during drop"
            )]
            let _ = h.join();
        }
    }
}

fn touch_lock_readonly(path: &Path) {
    // Legacy iptables opens /run/xtables.lock O_RDONLY and closes it, emitting IN_CLOSE_NOWRITE.
    let f = File::open(path).unwrap();
    drop(f);
}

fn wait_for(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

fn wait_repaired(mailbox: &Mailbox, timeout: Duration) -> Option<RulesRepaired> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Some(r) = mailbox.take().repaired {
            return Some(r);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    mailbox.take().repaired
}

#[test]
fn lock_close_nowrite_repairs_table_and_coalesces_burst() {
    let h = Harness::start(false);
    let mailbox = h.shared.subscribe();
    // Wait past MIN_GAP and SELF_RESTORE_WINDOW so the burst debounces cleanly.
    std::thread::sleep(Duration::from_millis(650));
    h.b.st().saves.clear();

    h.wipe_v4_filter();
    let t0 = Instant::now();
    // Simulate a 20-close UniFi burst (~100 ms total).
    for _ in 0..20 {
        touch_lock_readonly(&h.lock_path);
        std::thread::sleep(Duration::from_millis(5));
    }

    // Wait for the published rules_repaired event (emitted at the end of the pass, after restore).
    let repaired = wait_repaired(&mailbox, Duration::from_millis(1500))
        .expect("jump was not repaired promptly via IN_CLOSE_NOWRITE");
    let repair_elapsed = t0.elapsed();
    assert!(
        repair_elapsed < Duration::from_millis(1500),
        "repair took too long: {repair_elapsed:?}"
    );
    assert!(h.has_v4_jump());
    assert!(
        repaired.missing.contains(&"jump4:br0".to_string()),
        "{repaired:?}"
    );
    // Wait longer than MIN_GAP (500 ms) + LOCK_DEBOUNCE (250 ms) so an un-coalesced burst would
    // run a second pass here. One pass with a v4 repair does 3 filter saves (v4 read, v4 readback,
    // v6 read).
    std::thread::sleep(Duration::from_millis(900));
    let saves = h.b.st().saves.clone();
    let filter_saves = saves.iter().filter(|(_, t)| *t == TableName::Filter).count();
    assert_eq!(
        filter_saves, 3,
        "20-close burst should coalesce into one repair pass (v4 read + v4 readback + v6 read), got {saves:?}"
    );
}

#[test]
fn healthy_watcher_skips_table_saves_on_two_second_ticks_and_repairs_vanished_set() {
    let h = Harness::start(false);
    let mailbox = h.shared.subscribe();
    std::thread::sleep(Duration::from_millis(650));
    h.b.st().saves.clear();
    h.b.advance(Duration::from_secs(42));
    let expected_beat = h.b.st().mono.as_secs();

    // Wait for the 2 s netlink set tick to refresh engine_beat (bounded poll, no fixed delay),
    // then verify it ran without dumping any iptables table.
    assert!(
        wait_for(Duration::from_secs(4), || {
            h.shared.engine_beat.load(std::sync::atomic::Ordering::Relaxed) == expected_beat
        }),
        "2 s netlink set tick should refresh engine_beat"
    );
    assert!(
        h.b.st().saves.is_empty(),
        "healthy 2 s set tick must not dump iptables tables: {:?}",
        h.b.st().saves
    );

    // Destroying an ipset behind the helper's back (no lock event) is still caught on the next
    // 2 s set tick and escalates to a full pass emitting rules_repaired.
    h.b.destroy_behind_back("picket4-br0");
    let repaired = wait_repaired(&mailbox, Duration::from_secs(3))
        .expect("expected rules_repaired for recreated set on 2 s set tick");
    assert!(h.b.st().sets.contains_key("picket4-br0"));
    assert!(
        repaired.recreated_sets.contains(&"picket4".to_string()),
        "{repaired:?}"
    );
}

#[test]
fn lock_removal_falls_back_to_two_seconds_and_rearms_when_recreated() {
    let h = Harness::start(false);
    let mailbox = h.shared.subscribe();
    std::thread::sleep(Duration::from_millis(650));

    // Delete the lock file: watcher marks itself unhealthy and engine drops to 2 s fallback.
    std::fs::remove_file(&h.lock_path).unwrap();
    std::thread::sleep(Duration::from_millis(350));

    // Modify the table with NO lock file present: 2 s fallback repairs it well before 10 s.
    // Wait for the published rules_repaired event so the entire pass (both families) has finished.
    h.wipe_v4_filter();
    let _ = mailbox.take();
    assert!(
        wait_repaired(&mailbox, Duration::from_millis(3200)).is_some(),
        "2 s fallback did not repair table while lock file was absent"
    );
    assert!(h.has_v4_jump());

    // Recreate the lock file and wait for the next 2 s pass (both v4 and v6 filter saves) to run
    // maintain() and re-arm the watcher on the new inode.
    h.b.st().saves.clear();
    std::fs::write(&h.lock_path, b"").unwrap();
    assert!(
        wait_for(Duration::from_millis(2600), || {
            h.b.st()
                .saves
                .iter()
                .filter(|(_, t)| *t == TableName::Filter)
                .count()
                >= 2
        }),
        "expected 2 s tick to run maintain() and re-arm"
    );
    // Wait past MIN_GAP (500 ms), still ~1.4 s before any 2 s fallback could fire, then verify
    // fast lock-driven repair on the new inode completes well before 2 s.
    std::thread::sleep(Duration::from_millis(600));
    h.wipe_v4_filter();
    let t0 = Instant::now();
    touch_lock_readonly(&h.lock_path);
    assert!(
        wait_for(Duration::from_millis(900), || h.has_v4_jump()),
        "re-armed lock watcher did not repair on new inode"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(900),
        "re-armed repair took too long: {:?}",
        t0.elapsed()
    );
}

#[test]
fn degraded_engine_stays_on_two_second_reassert_with_healthy_lock_watch() {
    let h = Harness::start(false);
    std::thread::sleep(Duration::from_millis(650));

    // Cause a transient filter read failure so the engine becomes unsettled.
    h.b.st().save_fail.push((Family::V4, TableName::Filter));
    touch_lock_readonly(&h.lock_path);
    assert!(
        wait_for(Duration::from_millis(1500), || {
            h.shared
                .snapshot()
                .pending
                .iter()
                .any(|p| p.starts_with("save4:"))
        }),
        "engine did not enter degraded state"
    );

    // Clear the failure and wipe the jump WITHOUT touching the lock file: degraded mode must
    // keep retrying every 2 s rather than waiting 10 s.
    h.b.st().save_fail.clear();
    h.wipe_v4_filter();
    assert!(
        wait_for(Duration::from_millis(3200), || {
            h.has_v4_jump() && h.shared.snapshot().rules_ok
        }),
        "degraded engine did not recover on 2 s interval"
    );
}

#[test]
fn nat_changes_detected_on_lock_close_and_self_restore_does_not_spin() {
    let h = Harness::start(true);
    std::thread::sleep(Duration::from_millis(650));

    // Enable DNSFILTER on IPv6 NAT and remove redirect on IPv4 NAT, then close lock read-only.
    let mut nat6 = fx("nat6-redirect-present.rules");
    nat6.push_str(
        "-N DNSFILTER\n\
         -A UBIOS_PREROUTING_JUMP -j DNSFILTER\n\
         -A DNSFILTER -i br0 -p udp -m udp --dport 53 -j DNAT --to-destination [::1]:1053\n",
    );
    h.b.set_table(Family::V6, TableName::Nat, &nat6);
    h.b.set_table(Family::V4, TableName::Nat, &fx("nat-redirect-missing.rules"));
    touch_lock_readonly(&h.lock_path);

    assert!(
        wait_for(Duration::from_millis(1500), || {
            let c = h.shared.snapshot().conditions;
            c.unifi_conflict.contains(&"dnsfilter".to_string())
                && c.redirect_missing.contains(&"ipv4".to_string())
        }),
        "NAT changes were not detected promptly on lock close: {:?}",
        h.shared.snapshot().conditions
    );

    // Verify a failing restore followed immediately by a lock close (self-write) does NOT spin
    // at 250–500 ms.
    std::thread::sleep(Duration::from_millis(650));
    h.b.push_restore_error(ExecError::Timeout);
    h.wipe_v4_filter();
    touch_lock_readonly(&h.lock_path);
    assert!(
        wait_for(Duration::from_millis(1500), || {
            h.shared
                .snapshot()
                .pending
                .iter()
                .any(|p| p.starts_with("restore4:"))
        }),
        "expected failing restore pass"
    );
    // Simulate our own iptables-restore closing the lock immediately after returning.
    h.b.st().saves.clear();
    touch_lock_readonly(&h.lock_path);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(
        h.b.st().saves.is_empty(),
        "self-restore lock close must not spin before REASSERT (2 s), got saves: {:?}",
        h.b.st().saves
    );
    // Then the 2 s retry repairs it cleanly.
    assert!(
        wait_for(Duration::from_millis(2000), || h.has_v4_jump()),
        "failed restore did not recover on 2 s retry"
    );
}

#[test]
fn udapi_state_atomic_replace_triggers_repair() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("ubios-udapi-server.state");
    std::fs::write(&state_path, b"v1").unwrap();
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
    b.st().addrs = fixture_addrs();
    let shared = Shared::new();
    let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
    let _udapi = watch_udapi(&state_path, shared.clone(), etx.clone()).expect("udapi watcher arms");
    let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
    e.startup();
    assert!(e.apply(&lan()).unwrap().rules_ok);
    let _ = shared.take_wake();
    let handle = std::thread::spawn(move || engine::run_with_watcher(e, erx, None));

    std::thread::sleep(Duration::from_millis(650));
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    // Atomic write+rename, matching how UniFi replaces ubios-udapi-server.state.
    let tmp = dir.path().join("ubios-udapi-server.state.tmp");
    std::fs::write(&tmp, b"v2").unwrap();
    std::fs::rename(&tmp, &state_path).unwrap();

    assert!(
        wait_for(Duration::from_millis(1200), || {
            b.rules(Family::V4, WAN).iter().any(|r| r.contains("PICKET-FWD"))
        }),
        "udapi state replacement did not trigger fast repair"
    );
    let (tx, rx) = oneshot::channel();
    etx.send(Cmd::Shutdown(tx)).unwrap();
    rx.blocking_recv().unwrap();
    handle.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_and_state_burst_never_causes_busy_on_disable() {
    let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
    let sock = dir.path().join("helper.sock");
    let lock_path = dir.path().join("xtables.lock");
    let state_path = dir.path().join("ubios-udapi-server.state");
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::write(&state_path, b"v1").unwrap();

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
    b.st().addrs = fixture_addrs();

    let shared = Shared::new();
    let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
    let _udapi = watch_udapi(&state_path, shared.clone(), etx.clone()).unwrap();
    let watcher = LockWatch::new(lock_path.clone(), shared.clone(), etx.clone());
    let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
    e.startup();
    assert!(e.apply(&lan()).unwrap().rules_ok);
    let _ = shared.take_wake();
    let engine_thread = std::thread::spawn(move || engine::run_with_watcher(e, erx, Some(watcher)));
    let fast = fast::spawn(b.clone(), shared.clone(), etx.clone()).unwrap();
    {
        struct NoNet;
        impl picket_edge_helper::gateway::watchdog::Prober for NoNet {
            fn reachable(&self, _: std::net::SocketAddr) -> bool {
                false
            }
        }
        let gb: Arc<dyn picket_edge_helper::backend::Backend> = b.clone();
        let gs = shared.clone();
        std::thread::spawn(move || picket_edge_helper::gateway::run(gb, gs, Box::new(NoNet)));
    }
    let l = server::bind(&sock, None).unwrap();
    let l = tokio::net::UnixListener::from_std(l).unwrap();
    let (stop_tx, stop_rx) = tokio_watch::channel(false);
    let me = rustix::process::getuid().as_raw();
    let cfg = ServerConfig {
        admin_uid: me,
        edge_uid: Some(me),
        ..ServerConfig::default()
    };
    let srv = Server::new(b.clone(), shared.clone(), etx.clone(), fast, cfg);
    let serving = tokio::spawn(srv.serve(l, stop_rx));

    // Block the engine inside restore, then flood far more than CMD_QUEUE (16) lock + state events.
    tokio::time::sleep(Duration::from_millis(650)).await;
    b.st().saves.clear();
    b.close_gate();
    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    touch_lock_readonly(&lock_path);
    assert!(
        wait_for(Duration::from_millis(1500), || !b.st().saves.is_empty()),
        "engine did not enter blocked repair pass"
    );

    for i in 0..60 {
        touch_lock_readonly(&lock_path);
        if i % 3 == 0 {
            std::fs::write(&state_path, format!("v{i}")).unwrap();
        }
    }
    // Allow inotify callbacks from the 60-lock / 20-state burst to run while restore is still
    // blocked, then assert synchronous admission of Disable into CMD_QUEUE BEFORE opening the
    // restore gate so the test genuinely proves the wake storm did not saturate the queue.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (dtx, drx) = oneshot::channel();
    etx.try_send(Cmd::Disable(dtx))
        .expect("CMD_QUEUE must not be full under lock/state wake storm");
    // Also exercise the Unix-socket CLI control path concurrently while the gate is still closed.
    let sock_enable = sock.clone();
    let enable_task =
        tokio::spawn(async move { picket_edge_helper::cli::control(&sock_enable, "enable").await });
    b.open_gate();

    let disable_resp = tokio::time::timeout(Duration::from_secs(5), drx)
        .await
        .expect("disable timed out")
        .unwrap();
    assert!(disable_resp.conditions.helper_disabled, "{disable_resp:?}");
    let enable_resp = tokio::time::timeout(Duration::from_secs(5), enable_task)
        .await
        .expect("enable timed out")
        .unwrap()
        .expect("enable failed (must not return BUSY under wake storm)");
    assert!(!enable_resp.conditions.helper_disabled, "{enable_resp:?}");

    stop_tx.send(true).unwrap();
    serving.await.unwrap();
    let (tx, rx) = oneshot::channel();
    etx.send(Cmd::Shutdown(tx)).unwrap();
    rx.await.unwrap();
    engine_thread.join().unwrap();
}

#[test]
fn missed_lock_event_is_repaired_by_healthy_backstop() {
    let h = Harness::start(false);
    std::thread::sleep(Duration::from_millis(650));
    h.b.st().saves.clear();

    // Remove the jump silently with NO lock event (simulates a missed notification).
    h.wipe_v4_filter();
    std::thread::sleep(Duration::from_millis(2600));
    assert!(
        !h.has_v4_jump(),
        "healthy lock watch should be on 10 s backstop, not 2 s polling"
    );
    assert!(
        wait_for(Duration::from_secs(9), || h.has_v4_jump()),
        "healthy 10 s backstop did not repair missed lock event"
    );
}

/// Regression: if the lock file appears only *during* a command pass, calling `maintain()` before
/// the pass keeps `next_table` at 2 s so a concurrent rewrite is never hidden for 10 s.
#[test]
fn lock_created_during_apply_stays_on_two_second_reassert() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("xtables.lock");
    // Lock file absent when watcher starts.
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
    b.st().addrs = fixture_addrs();
    let shared = Shared::new();
    let (etx, erx) = sync_channel::<Cmd>(engine::CMD_QUEUE);
    let watcher = LockWatch::new(lock_path.clone(), shared.clone(), etx.clone());
    assert!(!watcher.is_healthy());
    let mut e = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
    e.startup();
    let engine_thread = std::thread::spawn(move || engine::run_with_watcher(e, erx, Some(watcher)));

    // Hold restore during apply, create the lock file mid-pass, then wipe v4 without touching the
    // lock file: because the watch was not armed before the pass, the engine must keep a 2 s
    // cadence and repair promptly instead of waiting 10 s.
    b.st().saves.clear();
    b.close_gate();
    let desired = Desired::from_request(&lan()).unwrap();
    let (atx, arx) = oneshot::channel();
    assert!(shared.put_apply(Box::new(desired), atx));
    etx.send(Cmd::ApplyPending).unwrap();
    assert!(
        wait_for(Duration::from_millis(1500), || !b.st().saves.is_empty()),
        "apply did not start"
    );
    std::fs::write(&lock_path, b"").unwrap();
    b.open_gate();
    let resp = arx.blocking_recv().unwrap();
    assert!(resp.rules_ok, "{resp:?}");

    b.set_table(
        Family::V4,
        TableName::Filter,
        &fx("filter-block-all-reject.rules"),
    );
    assert!(
        wait_for(Duration::from_millis(3200), || {
            b.rules(Family::V4, WAN).iter().any(|r| r.contains("PICKET-FWD"))
        }),
        "rewrite after mid-apply lock creation should repair on 2 s cadence, not wait 10 s"
    );

    let (tx, rx) = oneshot::channel();
    etx.send(Cmd::Shutdown(tx)).unwrap();
    rx.blocking_recv().unwrap();
    engine_thread.join().unwrap();
}

/// Regression: a refused `apply` (early return before running a pass) must not reset `next_table`
/// or starve periodic repairs.
#[test]
fn refused_apply_does_not_starve_periodic_repair() {
    let h = Harness::start(false);
    std::thread::sleep(Duration::from_millis(650));

    // Delete the lock file so periodic repair runs every 2 s.
    std::fs::remove_file(&h.lock_path).unwrap();
    std::thread::sleep(Duration::from_millis(350));

    // Create a referenced `picket4-br20` set so applying `br20` returns early on `reset:...`.
    h.b.put_set("picket4-br20", SetType::HashNetNet, SetFamily::Inet, &[]);
    let mut v4 = fx("filter-block-all-reject.rules");
    v4.push_str("-A UBIOS_LAN_WAN_USER -m set --match-set picket4-br20 src,dst -j ACCEPT\n");
    // Wipe Picket's br0 jump while leaving the referencing rule for br20.
    h.b.set_table(Family::V4, TableName::Filter, &v4);
    assert!(!h.has_v4_jump());

    let bad = Desired::from_request(&req(&[
        ("br0", FwMode::Enforce),
        ("br10", FwMode::Monitor),
        ("br20", FwMode::Enforce),
    ]))
    .unwrap();
    // Keep sending refused applies every 400 ms (faster than REASSERT = 2 s).
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(3200) && !h.has_v4_jump() {
        let (atx, arx) = oneshot::channel();
        if h.shared.put_apply(Box::new(bad.clone()), atx) {
            h.etx.send(Cmd::ApplyPending).unwrap();
        }
        let r = arx.blocking_recv().unwrap();
        assert!(
            r.pending.iter().any(|p| p.starts_with("reset:picket4-br20:")),
            "expected refused apply: {r:?}"
        );
        std::thread::sleep(Duration::from_millis(400));
    }
    assert!(
        h.has_v4_jump(),
        "repeated refused applies starved the 2 s periodic repair"
    );
}

/// Regression: an incomplete `disable` (removal failed or unconfirmed) must stay unsettled and
/// retry every 2 s even while the lock watcher is healthy.
#[test]
fn failed_disable_retries_at_two_seconds_with_healthy_lock_watch() {
    let h = Harness::start(false);
    std::thread::sleep(Duration::from_millis(650));

    // Fail the v4 restore during disable so the jump stays behind.
    h.b.push_restore_error(ExecError::Timeout);
    let (dtx, drx) = oneshot::channel();
    h.etx.send(Cmd::Disable(dtx)).unwrap();
    let resp = drx.blocking_recv().unwrap();
    assert!(resp.conditions.helper_disabled);
    assert!(
        h.has_v4_jump(),
        "v4 jump should still be present after failed restore"
    );

    // Without touching the lock file, the 2 s retry must finish removing the jump well before 10 s.
    assert!(
        wait_for(Duration::from_millis(3200), || {
            !h.has_v4_jump() && h.shared.snapshot().pending.is_empty()
        }),
        "incomplete disable did not finish removing jumps on 2 s retry"
    );
}

#[test]
fn address_read_failure_leaves_rules_ok_true_when_filter_verifies() {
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
    b.st().addrs = fixture_addrs();
    let shared = Shared::new();
    let mut e = Engine::new(b.clone(), shared, Platform::Unifi);
    e.startup();
    let mut r = lan();
    r.redirect = vec![redirect(true)];
    assert!(e.apply(&r).unwrap().rules_ok);
    b.st().addr_fail = true;
    let rep = e.pass(engine::Mode::Reassert);
    assert!(rep.pending.iter().any(|p| p.starts_with("addresses:")));
    assert!(
        rep.rules_ok,
        "address-read failure must not clear rules_ok when filter tables verify"
    );
    assert!(!e.settled(), "pending address error must keep 2 s retry cadence");
}
