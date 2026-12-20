//! Asks for a restart of systemd-timesyncd when an IPv4 default route appears while the clock
//! isn't synchronised.
//!
//! The edge serves DNS from its saved UniFi assignment only once the clock is synchronised
//! (`assignment.rs`). After a gateway reboot timesyncd tries its servers before the WAN's default
//! route exists, then waits: its poll interval (about a minute) after `Network is unreachable`, or
//! its 30 s back-off after failed name lookups. A new route doesn't wake it, so clients are refused
//! for that long. Restarted with the route up, it synchronises within a second.
//!
//! The edge runs unprivileged, so it only creates [`REQUEST_FILE`] in its runtime directory.
//! `picket-edge-timesync.path` starts the root oneshot `picket-edge-timesync.service`, whose only
//! action is `systemctl try-restart systemd-timesyncd.service` while timesyncd's flag is absent.
//! The oneshot then stays active for 15 s and drops requests made meanwhile: at most one restart
//! per 15 s, however often this process restarts, which keeps timesyncd under systemd's start
//! limit (5 starts in 10 s).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

use crate::clock::Clock;

/// The request's file name in the runtime directory; `picket-edge-timesync.path` watches
/// `/run/picket/timesync-restart`.
pub const REQUEST_FILE: &str = "timesync-restart";

/// Returns true iff an `ip -4 monitor route` (or `ip -4 route show table all`) line reports an
/// IPv4 default route added, in any table: UniFi gateways keep WAN default routes in policy tables
/// (201 and up). Deletions, unreachable and blackhole defaults don't count, nor one over a link
/// that is down (another WAN's, unplugged), which would only spend the restart's cooldown.
pub fn is_default_route_added(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.next() == Some("default") && !tokens.any(|t| t == "linkdown")
}

/// Follows the clock: while it isn't synchronised, follows IPv4 route events and asks for a
/// timesyncd restart when a default route appears, or exists when following starts. Returns when
/// `ip` can't be found: there are no routes to follow.
pub async fn run(clock: Arc<Clock>, runtime_dir: PathBuf) -> anyhow::Result<()> {
    let request = runtime_dir.join(REQUEST_FILE);
    let mut changes = clock.subscribe();
    // The clock starts unsynchronised until its first probe: probe now, so a restart of this
    // process on a synchronised gateway asks for nothing.
    let me = Arc::clone(&clock);
    tokio::task::spawn_blocking(move || me.probe_now())
        .await
        .context("clock probe")?;
    loop {
        while clock.synced() {
            if changes.changed().await.is_err() {
                return Ok(());
            }
        }
        let mut child = match Command::new("ip")
            .args(["-4", "monitor", "route"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!("no `ip` command: not following routes for clock sync");
                return Ok(());
            }
            Err(e) => return Err(e).context("can't run `ip -4 monitor route`"),
        };
        let stdout = child
            .stdout
            .take()
            .context("`ip -4 monitor route` has no stdout")?;
        // A default route that came up before the monitor started.
        if has_default_route().await && !clock.synced() {
            request_restart(&request);
        }
        let ended = follow(BufReader::new(stdout), &clock, &mut changes, &request).await;
        drop(child);
        if ended {
            // The supervisor restarts the task with back-off.
            anyhow::bail!("`ip -4 monitor route` ended");
        }
    }
}

/// Asks for a restart on each default route `monitor` reports while the clock isn't synchronised.
/// Returns false once the clock is synchronised, true when the stream ends.
async fn follow(
    monitor: impl AsyncBufRead + Unpin,
    clock: &Clock,
    changes: &mut watch::Receiver<bool>,
    request: &Path,
) -> bool {
    let mut lines = monitor.lines();
    loop {
        tokio::select! {
            line = lines.next_line() => match line {
                Ok(Some(text)) => {
                    if is_default_route_added(&text) && !clock.synced() {
                        request_restart(request);
                    }
                }
                Ok(None) | Err(_) => return true,
            },
            changed = changes.changed() => {
                if changed.is_err() || clock.synced() {
                    return false;
                }
            }
        }
    }
}

/// Whether any table has an IPv4 default route now.
async fn has_default_route() -> bool {
    let out = Command::new("ip")
        .args(["-4", "route", "show", "table", "all", "default"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(5), out).await {
        Ok(Ok(out)) => {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(is_default_route_added)
        }
        _ => false,
    }
}

/// Creates the request file; the path unit removes it.
fn request_restart(request: &Path) {
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(request)
    {
        Ok(_) => tracing::info!(
            "default route up with the clock unsynchronised: asking for a systemd-timesyncd restart"
        ),
        Err(e) => tracing::warn!(
            "can't ask for a systemd-timesyncd restart ({}): {e}",
            request.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_additions_are_recognised() {
        assert!(is_default_route_added(
            "default via 203.0.113.1 dev eth8 proto dhcp src 203.0.113.10 metric 1"
        ));
        assert!(is_default_route_added(
            "default via 203.0.113.1 dev eth8 table 201 proto dhcp src 203.0.113.10 metric 1"
        ));
        assert!(is_default_route_added("default dev ppp0 table 202 scope link"));
        assert!(!is_default_route_added(
            "Deleted default via 203.0.113.1 dev eth8 table 201"
        ));
        assert!(!is_default_route_added("unreachable default table 201"));
        assert!(!is_default_route_added("blackhole default"));
        assert!(!is_default_route_added("blackhole default table 250"));
        assert!(!is_default_route_added(
            "default via 198.51.100.1 dev eth9 table 202 proto dhcp linkdown"
        ));
        assert!(!is_default_route_added(
            "203.0.113.0/24 dev eth8 proto kernel scope link"
        ));
        assert!(!is_default_route_added(
            "local 203.0.113.10 dev eth8 table local proto kernel"
        ));
        assert!(!is_default_route_added(""));
    }

    /// The boot sequence the real gateway showed (#1341): a blackhole default in the PBR table,
    /// the WAN address's own routes, then one default route in policy table 201.
    const BOOT: &str = "blackhole default table 250 proto static\n\
        203.0.113.0/24 dev eth8 proto kernel scope link src 203.0.113.10\n\
        default via 203.0.113.1 dev eth8 table 201 proto dhcp src 203.0.113.10 metric 1\n";

    #[tokio::test]
    async fn a_default_route_on_an_unsynchronised_clock_asks_for_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join(REQUEST_FILE);
        let clock = Clock::fixed(false);
        let mut changes = clock.subscribe();
        assert!(
            follow(BOOT.as_bytes(), &clock, &mut changes, &request).await,
            "stream ended"
        );
        assert!(request.exists());
    }

    #[tokio::test]
    async fn no_request_without_a_usable_default_route_or_on_a_synchronised_clock() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join(REQUEST_FILE);
        let clock = Clock::fixed(false);
        let mut changes = clock.subscribe();
        let no_usable_default = "blackhole default table 250 proto static\n\
            unreachable default table 201\n\
            default via 198.51.100.1 dev eth9 table 202 proto dhcp linkdown\n\
            Deleted default via 203.0.113.1 dev eth8 table 201\n\
            203.0.113.0/24 dev eth8 proto kernel scope link src 203.0.113.10\n";
        assert!(follow(no_usable_default.as_bytes(), &clock, &mut changes, &request).await);
        assert!(!request.exists());

        clock.set(true);
        let mut changes = clock.subscribe();
        assert!(follow(BOOT.as_bytes(), &clock, &mut changes, &request).await);
        assert!(!request.exists(), "the clock is synchronised: nothing to ask");
    }

    #[tokio::test]
    async fn following_stops_once_the_clock_synchronises() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join(REQUEST_FILE);
        let clock = Clock::fixed(false);
        let mut changes = clock.subscribe();
        // A monitor that never ends.
        let (_writer, reader) = tokio::io::duplex(64);
        let follower = follow(BufReader::new(reader), &clock, &mut changes, &request);
        tokio::pin!(follower);
        tokio::select! {
            _ = &mut follower => panic!("returned on an unsynchronised clock"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        clock.set(true);
        let ended = tokio::time::timeout(Duration::from_secs(5), follower)
            .await
            .expect("stops when the clock synchronises");
        assert!(!ended);
        assert!(!request.exists());
    }

    #[tokio::test]
    async fn an_unwritable_request_is_reported_not_fatal() {
        let clock = Clock::fixed(false);
        let mut changes = clock.subscribe();
        let missing = Path::new("/nonexistent-picket-runtime-dir").join(REQUEST_FILE);
        assert!(follow(BOOT.as_bytes(), &clock, &mut changes, &missing).await);
    }
}
