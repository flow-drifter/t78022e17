//! The rate limit of `blocked_name_reached` events: one for each device and name at once, then at
//! most one an hour with the connections since.

use std::collections::HashMap;
use std::time::Duration;

use picket_api::sensor::Observation;
use tokio::time::Instant;

use crate::neighbours::Mac;

/// At most one event per device and name this often.
pub const EVERY: Duration = Duration::from_secs(3600);
/// (device, name) pairs tracked.
pub const MAX_PAIRS: usize = 512;
/// Pairs one device holds.
pub const MAX_PER_DEVICE: usize = 32;

type Pair = (Mac, String);

struct Entry {
    /// When its last event was logged.
    logged: Instant,
    /// Connections since then, not yet in an event, and the latest of them.
    pending: u64,
    last: Observation,
}

#[derive(Default)]
pub struct Table {
    seen: HashMap<Pair, Entry>,
}

/// What became of one blocked connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    /// Log an event now, for this many connections.
    Due(u64),
    /// Counted for a later event.
    Counted,
    /// No room for another pair.
    LeftOut,
}

impl Table {
    pub fn note(&mut self, mac: Mac, seen: &Observation, now: Instant) -> Noted {
        if let Some(e) = self.seen.get_mut(&(mac, seen.name.clone())) {
            e.pending = e.pending.saturating_add(1);
            // Batches can come out of order.
            if seen.time >= e.last.time {
                e.last = seen.clone();
            }
            if now.saturating_duration_since(e.logged) < EVERY {
                return Noted::Counted;
            }
            e.logged = now;
            return Noted::Due(std::mem::take(&mut e.pending));
        }
        let of_device = self.seen.keys().filter(|(m, _)| *m == mac).count();
        if self.seen.len() >= MAX_PAIRS || of_device >= MAX_PER_DEVICE {
            return Noted::LeftOut;
        }
        let entry = Entry {
            logged: now,
            pending: 0,
            last: seen.clone(),
        };
        self.seen.insert((mac, seen.name.clone()), entry);
        Noted::Due(1)
    }

    /// Drops the connections no event has told of: `name` is allowed for the device now.
    pub fn allowed(&mut self, mac: Mac, name: &str) {
        if let Some(e) = self.seen.get_mut(&(mac, name.to_owned())) {
            e.pending = 0;
        }
    }

    /// Forgets the pairs whose hour is over (`all`: every pair) and returns those with connections
    /// no event has told of: the device, how many, and the latest.
    pub fn take_due(&mut self, now: Instant, all: bool) -> Vec<(Mac, u64, Observation)> {
        let over = |e: &Entry| all || now.saturating_duration_since(e.logged) >= EVERY;
        self.seen
            .extract_if(|_, e| over(e))
            .filter(|(_, e)| e.pending > 0)
            .map(|((mac, _), e)| (mac, e.pending, e.last))
            .collect()
    }

    /// Puts a pair of [`Self::take_due`] back for another hour, with the connections no event has
    /// told of.
    pub fn put_back(&mut self, mac: Mac, pending: u64, seen: &Observation, now: Instant) {
        let entry = Entry {
            logged: now,
            pending,
            last: seen.clone(),
        };
        self.seen.insert((mac, seen.name.clone()), entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(name: &str) -> Observation {
        serde_json::from_value(serde_json::json!({
            "time": "2026-12-01T00:00:00Z", "client": "192.168.1.5", "server": "93.184.216.34",
            "port": 443, "kind": "tls", "name": name,
        }))
        .unwrap()
    }

    #[test]
    fn one_event_a_pair_and_hour_with_the_connections_between() {
        let mut t = Table::default();
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let (a, b) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        assert_eq!(t.note(a, &seen("x.example"), at(0)), Noted::Due(1));
        assert_eq!(t.note(b, &seen("x.example"), at(0)), Noted::Due(1));
        assert_eq!(t.note(a, &seen("x.example"), at(5)), Noted::Counted);
        assert_eq!(t.note(a, &seen("x.example"), at(3599)), Noted::Counted);
        assert_eq!(t.note(a, &seen("x.example"), at(3600)), Noted::Due(3));
        assert_eq!(t.note(a, &seen("x.example"), at(3700)), Noted::Counted);

        // Allowed since: b's one connection isn't told of any more.
        assert_eq!(t.note(b, &seen("x.example"), at(10)), Noted::Counted);
        t.allowed(b, "x.example");

        // b's hour is over with nothing to tell; a's isn't.
        assert_eq!(t.take_due(at(3800), false), []);
        assert_eq!(t.take_due(at(7200), false), [(a, 1, seen("x.example"))]);
        assert_eq!(t.take_due(at(9999), true), [], "both are forgotten");

        // An older one that comes later counts, but isn't the latest.
        let mut old = seen("x.example");
        old.time -= jiff::SignedDuration::from_secs(60);
        assert_eq!(t.note(b, &seen("x.example"), at(9999)), Noted::Due(1));
        assert_eq!(t.note(b, &old, at(9999)), Noted::Counted);
        assert_eq!(t.take_due(at(9999), true), [(b, 1, seen("x.example"))]);

        // Put back with what no event has told of.
        t.put_back(a, 4, &seen("x.example"), at(10_000));
        assert_eq!(t.note(a, &seen("x.example"), at(10_001)), Noted::Counted);
        assert_eq!(t.take_due(at(13_600), false), [(a, 5, seen("x.example"))]);
    }

    #[test]
    fn a_device_and_all_devices_hold_a_limited_number_of_names() {
        let mut t = Table::default();
        let now = Instant::now();
        let mac = |n: usize| [2, 0, 0, 0, 0, u8::try_from(n).unwrap()];
        for i in 0..MAX_PER_DEVICE {
            assert_eq!(
                t.note(mac(0), &seen(&format!("n{i}.example")), now),
                Noted::Due(1)
            );
        }
        assert_eq!(t.note(mac(0), &seen("more.example"), now), Noted::LeftOut);
        assert_eq!(t.note(mac(0), &seen("n0.example"), now), Noted::Counted);
        for i in MAX_PER_DEVICE..MAX_PAIRS {
            let name = seen(&format!("n{i}.example"));
            assert_eq!(t.note(mac(i / MAX_PER_DEVICE), &name, now), Noted::Due(1));
        }
        assert_eq!(t.note(mac(99), &seen("n0.example"), now), Noted::LeftOut);
    }
}
