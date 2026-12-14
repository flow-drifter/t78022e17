//! The gateway's management watchdog (#729): while Picket's Enforce rules are in the gateway's
//! path, the helper itself connects to the management endpoints (Core, and any the setting
//! adds) by address every [`Watchdog::every`]. When none answers [`Watchdog::fail_after`]
//! times in a row, management is lost and the rules are rolled back.
//!
//! It runs in the helper, not the edge: a stopped or stuck edge doesn't stop it. It needs no
//! DNS and no grant: its connections go by address, through the same rules as the gateway's
//! other traffic, protected like Core is. A connection refused counts as unreachable, since a
//! firewall's reject looks the same.

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Whether an endpoint answers.
pub trait Prober: Send + Sync {
    fn reachable(&self, to: SocketAddr) -> bool;
}

/// TCP connects within `timeout`.
pub struct TcpProber {
    pub timeout: Duration,
}

impl Prober for TcpProber {
    fn reachable(&self, to: SocketAddr) -> bool {
        TcpStream::connect_timeout(&to, self.timeout).is_ok()
    }
}

/// Default check interval and failures before a rollback.
pub const EVERY: Duration = Duration::from_secs(5);
pub const FAIL_AFTER: u32 = 3;

#[derive(Clone, Debug)]
pub struct Watchdog {
    pub every: Duration,
    pub fail_after: u32,
    next: Option<Duration>,
    pub failures: u32,
    pub last_ok_ms: Option<i64>,
}

impl Default for Watchdog {
    fn default() -> Self {
        Self {
            every: EVERY,
            fail_after: FAIL_AFTER,
            next: None,
            failures: 0,
            last_ok_ms: None,
        }
    }
}

impl Watchdog {
    /// Starts over: the first check is due at once.
    pub fn reset(&mut self) {
        self.next = None;
        self.failures = 0;
    }

    /// Whether a check is due at monotonic `now`; if so, the next one is scheduled.
    pub fn due(&mut self, now: Duration) -> bool {
        if self.next.is_some_and(|n| now < n) {
            return false;
        }
        self.next = Some(now + self.every);
        true
    }

    /// Records a check (`ok`: some endpoint answered) at wall time `wall_ms`: true when
    /// management is lost.
    pub fn record(&mut self, ok: bool, wall_ms: i64) -> bool {
        if ok {
            self.failures = 0;
            self.last_ok_ms = Some(wall_ms);
            false
        } else {
            self.failures = self.failures.saturating_add(1);
            self.failures >= self.fail_after
        }
    }
}

/// Whether any of `endpoints` answers. They are tried at once, each on a thread of its own, so
/// one check takes one probe's timeout however many endpoints there are (at most
/// `MAX_MANAGEMENT`), not their sum.
pub fn any_reachable(p: &dyn Prober, endpoints: &[SocketAddr]) -> bool {
    match endpoints {
        [] => false,
        [e] => p.reachable(*e),
        _ => std::thread::scope(|s| {
            let probes: Vec<_> = endpoints
                .iter()
                .map(|e| {
                    std::thread::Builder::new()
                        .spawn_scoped(s, move || p.reachable(*e))
                        .map_err(|_| *e)
                })
                .collect();
            // A panicking probe counts as unreachable; the scope joins every probe. One without
            // a thread is tried here.
            probes.into_iter().any(|h| match h {
                Ok(h) => h.join().unwrap_or(false),
                Err(e) => p.reachable(e),
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_missed_checks_in_a_row_lose_management() {
        let mut w = Watchdog::default();
        let s = Duration::from_secs;
        assert!(w.due(s(0)));
        assert!(!w.due(s(4)), "not before the interval");
        assert!(!w.record(false, 0));
        assert!(w.due(s(5)));
        assert!(!w.record(false, 0));
        // An answer starts the count over.
        assert!(!w.record(true, 7));
        assert_eq!(w.last_ok_ms, Some(7));
        assert!(!w.record(false, 0));
        assert!(!w.record(false, 0));
        assert!(w.record(false, 0), "the third in a row");
        w.reset();
        assert_eq!(w.failures, 0);
        assert!(w.due(s(6)), "due at once after a reset");
    }

    /// Sixteen silent endpoints cost one timeout, not sixteen; one that answers is enough.
    #[test]
    fn a_check_takes_one_timeout_whatever_the_endpoints() {
        struct Slow(SocketAddr);
        impl Prober for Slow {
            fn reachable(&self, to: SocketAddr) -> bool {
                std::thread::sleep(Duration::from_millis(200));
                to == self.0
            }
        }
        let eps: Vec<SocketAddr> = (0..16u16)
            .map(|i| SocketAddr::from(([192, 0, 2, 1], 1000 + i)))
            .collect();
        let t = std::time::Instant::now();
        assert!(!any_reachable(&Slow("192.0.2.9:1".parse().unwrap()), &eps));
        assert!(any_reachable(&Slow(eps[15]), &eps));
        assert!(!any_reachable(&Slow(eps[0]), &[]));
        assert!(
            t.elapsed() < Duration::from_millis(1600),
            "16 endpoints probed one after another would take 3.2 s per check: {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn the_tcp_prober_needs_an_answer() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let p = TcpProber {
            timeout: Duration::from_millis(500),
        };
        assert!(p.reachable(at));
        drop(l);
        assert!(!p.reachable(at), "refused is unreachable");
    }
}
