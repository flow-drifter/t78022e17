//! Wall-clock synchronisation (README §2 Clocks): decisions that need wall-clock time (here: the
//! log retention window) wait until the clock is synchronised. Durations use the monotonic clock
//! everywhere else.
//!
//! Without `unsafe` there is no `adjtimex`, so the edge asks the system: systemd-timesyncd's
//! `/run/systemd/timesync/synchronized`, then `timedatectl show -p NTPSynchronized`, which
//! reports the kernel's sync state whatever NTP client sets it. Unknown counts as not
//! synchronised, which only ever keeps records longer. There are no "clock update_gates" heuristics
//! (such as a minimum year).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use tokio::sync::watch;

const TIMESYNCD_FLAG: &str = "/run/systemd/timesync/synchronized";
const SYNCED_POLL: Duration = Duration::from_secs(600);
const UNSYNCED_FLAG_POLL: Duration = Duration::from_secs(2);
const UNSYNCED_FULL_POLL_TICKS: u32 = 30;

/// The synchronisation flag, refreshed by [`Clock::run`].
pub struct Clock {
    synced: AtomicBool,
    /// Nothing probes: tests and `PICKET_CLOCK_SYNCED` pin the answer (tests may [`Clock::set`]
    /// it).
    pinned: bool,
    /// Every change of the flag, for work that waits for a synchronised clock (README §2 Clocks;
    /// edge.md §12: a temporary-allow re-check skipped while unsynchronised runs once it syncs).
    changes: watch::Sender<bool>,
}

impl Clock {
    pub fn new() -> Arc<Self> {
        Self::with(false, false)
    }

    /// A clock nothing probes (tests, and `PICKET_CLOCK_SYNCED`); only [`Clock::set`] changes it.
    pub fn fixed(synced: bool) -> Arc<Self> {
        Self::with(synced, true)
    }

    fn with(synced: bool, pinned: bool) -> Arc<Self> {
        Arc::new(Self {
            synced: AtomicBool::new(synced),
            pinned,
            changes: watch::channel(synced).0,
        })
    }

    /// Whether nothing probes this clock (tests, `PICKET_CLOCK_SYNCED`).
    pub fn pinned(&self) -> bool {
        self.pinned
    }

    /// The flag, sequentially consistent with [`Clock::set`]: work skipped on an unsynchronised
    /// clock pairs it with a flag of its own (edge.md §12: the bypass re-check stores `skipped`,
    /// then reads this; the task that follows the clock reads this, then swaps `skipped`), and
    /// that store-then-load handshake needs both sides SeqCst, or each can miss the other's write
    /// (ARM64 reorders a later relaxed load before an earlier store) and the re-check never runs.
    pub fn synced(&self) -> bool {
        self.synced.load(SeqCst)
    }

    /// Records the state (the probe; tests), telling subscribers when it changed.
    pub fn set(&self, synced: bool) {
        self.synced.store(synced, SeqCst);
        self.changes
            .send_if_modified(|v| std::mem::replace(v, synced) != synced);
    }

    /// The state's changes ([`watch::Receiver::changed`] wakes on each).
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.changes.subscribe()
    }

    /// Probes now (blocking: may run `timedatectl`).
    pub fn probe_now(&self) -> bool {
        if self.pinned {
            return self.synced();
        }
        let s = probe();
        self.set(s);
        s
    }

    /// Probes until synchronised, checking the timesyncd flag every 2 s and running the full
    /// `timedatectl` probe every 60 s, then re-probes every 10 minutes once synchronised.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        if self.pinned {
            return Ok(());
        }
        loop {
            let me = Arc::clone(&self);
            let s = tokio::task::spawn_blocking(move || me.probe_now())
                .await
                .unwrap_or(false);
            if s {
                tokio::time::sleep(SYNCED_POLL).await;
                continue;
            }
            if wait_for_flag(
                std::path::Path::new(TIMESYNCD_FLAG),
                UNSYNCED_FLAG_POLL,
                UNSYNCED_FULL_POLL_TICKS,
            )
            .await
            {
                self.set(true);
            }
        }
    }
}

/// Polls `path` up to `ticks` times, sleeping `interval` before each check. Returns `true` as soon
/// as the flag appears, or `false` when the full wait expires without it.
async fn wait_for_flag(path: &std::path::Path, interval: Duration, ticks: u32) -> bool {
    for _ in 0..ticks {
        tokio::time::sleep(interval).await;
        if matches!(tokio::fs::try_exists(path).await, Ok(true)) {
            return true;
        }
    }
    false
}

/// Whether systemd-timesyncd's flag says it has synchronised the clock since boot.
pub fn timesyncd_flag_present() -> bool {
    matches!(std::path::Path::new(TIMESYNCD_FLAG).try_exists(), Ok(true))
}

fn probe() -> bool {
    if timesyncd_flag_present() {
        return true;
    }
    timedatectl()
}

fn timedatectl() -> bool {
    use std::process::{Command, Stdio};
    let child = Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return false };
    // Bounded: give it 3 s, then kill it.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
                let _ = child.kill();
                #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
                let _ = child.wait();
                return false;
            }
        }
    }
    let mut out = String::new();
    if let Some(mut so) = child.stdout.take() {
        use std::io::Read;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort bounded read; empty/partial result is handled"
        )]
        let _ = (&mut so).take(64).read_to_string(&mut out);
    }
    out.trim() == "yes"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribers_hear_each_change() {
        let c = Clock::fixed(false);
        let mut rx = c.subscribe();
        c.set(false);
        assert!(!rx.has_changed().unwrap(), "no change, no wake-up");
        c.set(true);
        assert!(rx.has_changed().unwrap());
        assert!(*rx.borrow_and_update() && c.synced() && c.probe_now());
    }

    #[tokio::test]
    async fn wait_for_flag_wakes_when_flag_appears_and_times_out_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("synchronized");

        // Absent flag finishes after the configured ticks.
        assert!(!wait_for_flag(&flag, Duration::from_millis(5), 3).await);

        // Flag appearing mid-wait wakes early instead of waiting out the full cycle.
        let writer_path = flag.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            tokio::fs::write(&writer_path, b"").await.unwrap();
        });
        let started = tokio::time::Instant::now();
        assert!(wait_for_flag(&flag, Duration::from_millis(10), 200).await);
        assert!(started.elapsed() < Duration::from_secs(1));
        writer.await.unwrap();
    }
}
