//! Read hints from an integrated edge that isn't the designated one (#729): it has no
//! controller access, so it tells core, and core asks the designated edge for a read through
//! the refresh request it already uses for conflicts (`requests.controller_refresh`, one shared
//! request at most every ten seconds).
//!
//! - **What hints.** The neighbour table shows, for an address in one of the assignment's
//!   local networks (its subnets; not link-local or routed ones), a MAC this edge hasn't seen,
//!   a new IPv4 address for one it has, or one on another link (a move between scoped
//!   interfaces). The neighbour watch announces only an address changing owner, so a device
//!   that keeps its address while moving to another link (overlapping subnets) hints nothing
//!   until it gains another address. A new IPv6 address hints too, but at most every [`V6_EVERY`]: temporary
//!   addresses come and go. The DNS path's refusals that a newer read may lift (an unknown
//!   network, an adoption pending or unreported) hint at most every [`REFUSAL_EVERY`]; the
//!   query path only sets a flag ([`super::Controller::note_unresolved`]).
//! - **Coalescing.** A hint waits [`super::Timing::coalesce`] for others to join it, then goes
//!   as a new random id in the next heartbeat (`unifi_hint`, sent at once). It carries no MAC or
//!   address: the designated edge reads the whole site anyway.
//! - **Retry.** A hint that no assignment read after it answers within
//!   [`super::Timing::retry`] (about ten seconds) is sent once more.
//! - **Bounds.** At most [`MAX_SEEN`] MACs are remembered, each with a few links and addresses;
//!   past that the memory starts afresh, which costs one more hint.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::time::Instant;

use crate::neighbours::Mac;

/// Least time between hints that only new IPv6 addresses ask for.
pub const V6_EVERY: Duration = Duration::from_secs(60);
/// Least time between hints (or, on the designated edge, reads) that DNS refusals ask for.
pub const REFUSAL_EVERY: Duration = Duration::from_secs(60);
/// Most MACs remembered.
pub const MAX_SEEN: usize = 4096;
const MAX_LINKS: usize = 4;
const MAX_V4: usize = 8;
const MAX_V6: usize = 16;

/// What a neighbour gain is to the controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Nothing it hasn't been told.
    None,
    /// A new MAC, a new IPv4 address or another link.
    Mapping,
    /// Only a new IPv6 address.
    V6,
}

#[derive(Debug, Default)]
struct Seen {
    links: BTreeSet<u32>,
    v4: BTreeSet<Ipv4Addr>,
    v6: BTreeSet<Ipv6Addr>,
}

/// Inserts `v` into a set of at most `max`, starting it afresh when full. True when new.
fn add<T: Ord>(set: &mut BTreeSet<T>, v: T, max: usize) -> bool {
    if set.contains(&v) {
        return false;
    }
    if set.len() >= max {
        set.clear();
    }
    set.insert(v)
}

/// Multiple temporary addresses can arrive before a read. They share one deadline,
/// so the next device never has to wait a minute for each address in a burst.
pub(super) fn v6_deadline(previous: Option<Instant>, now: Instant, earliest: Instant) -> Instant {
    match previous {
        Some(at) if at > now => at,
        Some(at) => earliest.max(at + V6_EVERY),
        None => earliest,
    }
}

/// The hint state (module docs).
#[derive(Debug, Default)]
pub struct Hints {
    seen: HashMap<Mac, Seen>,
    /// When the next hint goes.
    due: Option<Instant>,
    last_v6: Option<Instant>,
    last_refusal: Option<Instant>,
    /// The last hint sent: when, and its wall-clock second.
    sent: Option<(Instant, i64)>,
    retry: bool,
}

impl Hints {
    /// What `mac` gaining `ip`, held on `links`, changes. Call only for scoped addresses.
    pub fn gained(&mut self, mac: Mac, ip: IpAddr, links: &[u32]) -> Change {
        if self.seen.len() >= MAX_SEEN && !self.seen.contains_key(&mac) {
            self.seen.clear();
        }
        let new = !self.seen.contains_key(&mac);
        let s = self.seen.entry(mac).or_default();
        let mut moved = false;
        for l in links {
            moved |= add(&mut s.links, *l, MAX_LINKS);
        }
        let change = match ip.to_canonical() {
            IpAddr::V4(v4) => add(&mut s.v4, v4, MAX_V4),
            IpAddr::V6(v6) => {
                if add(&mut s.v6, v6, MAX_V6) && !new && !moved {
                    return Change::V6;
                }
                false
            }
        };
        if new || moved || change {
            Change::Mapping
        } else {
            Change::None
        }
    }

    fn at(&mut self, at: Instant) {
        self.due = Some(self.due.map_or(at, |d| d.min(at)));
    }

    /// Schedules a hint for `c`.
    pub fn schedule(&mut self, c: Change, now: Instant, coalesce: Duration) {
        match c {
            Change::None => {}
            Change::Mapping => self.at(now + coalesce),
            Change::V6 => {
                let at = v6_deadline(self.last_v6, now, now + coalesce);
                self.last_v6 = Some(at);
                self.at(at);
            }
        }
    }

    /// Whether a DNS refusal may ask for a read now (at most every [`REFUSAL_EVERY`]).
    pub fn refusal(&mut self, now: Instant) -> bool {
        if self.last_refusal.is_some_and(|l| now < l + REFUSAL_EVERY) {
            return false;
        }
        self.last_refusal = Some(now);
        true
    }

    /// When the worker must look again.
    pub fn next(&self, retry: Duration) -> Option<Instant> {
        let r = self.sent.filter(|_| self.retry).map(|(at, _)| at + retry);
        match (self.due, r) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether a hint goes now: one due, or the retry of one that no read answered
    /// (`answered`: the assignment in force rests on a read completed at or after this wall
    /// second).
    pub fn fire(
        &mut self,
        now: Instant,
        wall_s: i64,
        answered: impl Fn(i64) -> bool,
        retry: Duration,
    ) -> bool {
        if self.due.is_some_and(|d| d <= now) {
            self.due = None;
            self.sent = Some((now, wall_s));
            self.retry = true;
            return true;
        }
        if let Some((at, sent_s)) = self.sent
            && self.retry
            && now >= at + retry
        {
            self.retry = false;
            if !answered(sent_s) {
                self.sent = Some((now, wall_s));
                return true;
            }
        }
        false
    }

    /// Forgets everything (the edge isn't integrated, or is the designated edge).
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = [0xaa, 0, 0, 0, 0, 1];
    const C: Duration = Duration::from_secs(2);
    const R: Duration = Duration::from_secs(10);

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn new_macs_addresses_and_links_hint() {
        let mut h = Hints::default();
        assert_eq!(h.gained(A, ip("192.168.1.10"), &[2]), Change::Mapping, "new MAC");
        assert_eq!(h.gained(A, ip("192.168.1.10"), &[2]), Change::None);
        assert_eq!(h.gained(A, ip("2001:db8::10"), &[2]), Change::V6);
        assert_eq!(h.gained(A, ip("2001:db8::10"), &[2]), Change::None);
        assert_eq!(h.gained(A, ip("192.168.1.11"), &[2]), Change::Mapping, "new IPv4");
        assert_eq!(
            h.gained(A, ip("192.168.1.11"), &[3]),
            Change::Mapping,
            "another link"
        );
        assert_eq!(
            h.gained(A, ip("2001:db8::11"), &[4]),
            Change::Mapping,
            "a move with IPv6"
        );
        assert_eq!(
            h.gained(A, ip("::ffff:192.168.1.11"), &[3]),
            Change::None,
            "a mapped address is its IPv4 one"
        );
    }

    #[test]
    fn memory_is_bounded() {
        let mut h = Hints::default();
        for i in 0..=MAX_SEEN {
            let m = [0xaa, 0, 0, (i >> 16) as u8, (i >> 8) as u8, i as u8];
            h.gained(m, ip("192.168.1.10"), &[]);
        }
        assert!(h.seen.len() <= MAX_SEEN);
        for i in 0..100u8 {
            h.gained(
                A,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(i))),
                &[],
            );
        }
        assert!(h.seen[&A].v6.len() <= MAX_V6);
    }

    #[test]
    fn ipv6_address_bursts_do_not_build_up_a_queue() {
        let t = Instant::now();
        let mut h = Hints::default();
        for _ in 0..100 {
            h.schedule(Change::V6, t, C);
        }
        assert!(h.fire(t + C, 200, |_| true, R));
        for _ in 0..100 {
            h.schedule(Change::V6, t + C, C);
        }
        assert_eq!(h.due, Some(t + C + V6_EVERY));
        assert!(h.fire(t + C + V6_EVERY, 260, |_| true, R));
        h.schedule(Change::V6, t + C + V6_EVERY, C);
        assert_eq!(h.due, Some(t + C + V6_EVERY * 2));
    }

    #[test]
    fn hints_coalesce_pace_and_retry_once() {
        let t0 = Instant::now();
        let mut h = Hints::default();
        h.schedule(Change::Mapping, t0, C);
        h.schedule(Change::Mapping, t0 + Duration::from_secs(1), C);
        assert_eq!(h.next(R), Some(t0 + C), "coalesced to the first");
        assert!(!h.fire(t0 + Duration::from_secs(1), 100, |_| false, R));
        assert!(h.fire(t0 + C, 100, |_| false, R));
        assert!(!h.fire(t0 + C, 100, |_| false, R), "once");
        // No read answered it: once more after the retry, then no more.
        assert_eq!(h.next(R), Some(t0 + C + R));
        assert!(h.fire(t0 + C + R, 110, |s| s > 100, R));
        assert!(!h.fire(t0 + C + R + R, 120, |_| false, R));
        assert_eq!(h.next(R), None);

        // Answered: no retry.
        let t1 = t0 + Duration::from_secs(100);
        h.schedule(Change::Mapping, t1, C);
        assert!(h.fire(t1 + C, 200, |_| true, R));
        assert!(!h.fire(t1 + C + R, 210, |s| s <= 200, R));

        // IPv6 alone: at most every V6_EVERY.
        let t2 = t1 + Duration::from_secs(100);
        h.schedule(Change::V6, t2, C);
        assert_eq!(h.next(R), Some(t2 + C));
        assert!(h.fire(t2 + C, 300, |_| true, R));
        h.schedule(Change::V6, t2 + C, C);
        assert_eq!(h.due, Some(t2 + C + V6_EVERY));
        // A mapping change doesn't wait for it.
        h.schedule(Change::Mapping, t2 + C, C);
        assert_eq!(h.due, Some(t2 + C + C));

        assert!(h.refusal(t0));
        assert!(!h.refusal(t0 + Duration::from_secs(59)));
        assert!(h.refusal(t0 + REFUSAL_EVERY));
    }
}
