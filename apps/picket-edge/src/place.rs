//! Where bundle files are kept: the SSD, or internal storage while the SSD is down for long or on an
//! edge without one (docs/decisions/0031).
//!
//! Internal storage is flash that UniFi OS runs from. It wears with every write, and a full one stops
//! the gateway, so the edge is slow to write there, leaves room, and bounds what it writes in a day.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

const GIB: u64 = 1 << 30;
const DAY: Duration = Duration::from_secs(24 * 3600);

/// When the place changes, and what may be written to internal storage.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How long the SSD is down without a break, since the edge started or later, before anything is
    /// written to internal storage. A drive that comes and goes is over sooner, and so is a late
    /// mount: a gateway mounts its drive within a minute of its start, before the edge runs.
    /// Filtering goes on from memory meanwhile.
    pub down_after: Duration,
    /// How long the SSD passes without a break before the files go back to it. A drive that comes and
    /// goes keeps the copy, so it is written once.
    pub back_after: Duration,
    /// The least room left free, or a tenth of the file system if that is more: for UniFi OS's own
    /// updates, logs and database.
    pub reserve: u64,
    /// The most written in 24 h: a first copy of the largest bundles planned (about 1 GiB), and as
    /// much again for updates, which are a few MiB each unless a list is replaced as a whole.
    pub per_day: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            down_after: Duration::from_secs(300),
            back_after: Duration::from_secs(600),
            reserve: 2 * GIB,
            per_day: 2 * GIB,
        }
    }
}

/// Which storage holds the bundle files, and what was written to internal storage.
#[derive(Debug)]
pub struct BundlePlace {
    internal: bool,
    passing: bool,
    /// Since when the SSD passes, or doesn't.
    since: Instant,
    written: VecDeque<(Instant, u64)>,
}

impl BundlePlace {
    /// `internal`: there is no SSD, or an earlier run left its files on internal storage.
    pub fn new(internal: bool, now: Instant) -> Self {
        Self {
            internal,
            passing: false,
            since: now,
            written: VecDeque::new(),
        }
    }

    pub fn internal(&self) -> bool {
        self.internal
    }

    pub fn ssd(&mut self, passing: bool, now: Instant) {
        if passing != self.passing {
            self.passing = passing;
            self.since = now;
        }
    }

    /// Takes internal storage as the place once the SSD has been down for long. True when it did.
    pub fn leave_ssd(&mut self, limits: &Limits, now: Instant) -> bool {
        let leaves = !self.internal && !self.passing && now.duration_since(self.since) >= limits.down_after;
        self.internal |= leaves;
        leaves
    }

    /// The files should go back to the SSD. It becomes the place once they are there
    /// ([`Self::back_on_ssd`]).
    pub fn back_due(&self, limits: &Limits, now: Instant) -> bool {
        self.internal && self.passing && now.duration_since(self.since) >= limits.back_after
    }

    pub fn back_on_ssd(&mut self) {
        self.internal = false;
    }

    /// Whether `need` bytes may be written to internal storage, with `free` of `size` bytes free. They
    /// count as written from then on, also when the write fails half-way: its bytes wear the flash too.
    /// The error is the reason, as the `bundles_off_ssd` condition gives it.
    pub fn admit(
        &mut self,
        need: u64,
        (free, size): (u64, u64),
        limits: &Limits,
        now: Instant,
    ) -> Result<(), &'static str> {
        if free < need.saturating_add(limits.reserve.max(size / 10)) {
            return Err("no_room");
        }
        self.written.retain(|(at, _)| now.duration_since(*at) < DAY);
        let today = self.written.iter().fold(need, |n, (_, b)| n.saturating_add(*b));
        if today > limits.per_day {
            return Err("write_limit");
        }
        self.written.push_back((now, need));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_place_changes_only_after_a_time_without_a_break() {
        let l = Limits::default();
        let t0 = Instant::now(); // flaky-ok: only an origin the times are measured from
        let at = |s: u64| t0 + Duration::from_secs(s);
        // A drive that mounts four minutes after the start, and then comes and goes.
        let mut p = BundlePlace::new(false, t0);
        assert!(!p.leave_ssd(&l, at(240)));
        p.ssd(true, at(240));
        for s in [1000, 2000, 3000] {
            p.ssd(false, at(s));
            p.ssd(false, at(s + 100));
            assert!(!p.leave_ssd(&l, at(s + 299)));
            p.ssd(true, at(s + 299));
        }
        p.ssd(false, at(4000));
        assert!(p.leave_ssd(&l, at(4300)) && p.internal());
        assert!(!p.leave_ssd(&l, at(9000)), "once");
        for s in [10_000, 11_000] {
            p.ssd(true, at(s));
            assert!(!p.back_due(&l, at(s + 599)));
            p.ssd(false, at(s + 599));
            assert!(!p.back_due(&l, at(s + 900)));
        }
        p.ssd(true, at(12_000));
        assert!(
            p.back_due(&l, at(12_600)) && p.internal(),
            "until the files are there"
        );
        p.back_on_ssd();
        assert!(!p.internal());
    }

    #[test]
    fn writes_leave_room_and_stay_within_the_day() {
        let l = Limits::default();
        let t0 = Instant::now(); // flaky-ok: only an origin the times are measured from
        let mut p = BundlePlace::new(true, t0);
        let room = |free: u64| (free, 9 * GIB);
        assert_eq!(p.admit(GIB, room(3 * GIB - 1), &l, t0), Err("no_room"));
        // A tenth of a large file system.
        assert_eq!(p.admit(1, (9 * GIB, 100 * GIB), &l, t0), Err("no_room"));
        let big = room(8 * GIB);
        assert_eq!(p.admit(GIB, room(3 * GIB), &l, t0), Ok(()));
        assert_eq!(p.admit(GIB / 2, big, &l, t0 + DAY / 2), Ok(()));
        let late = t0 + DAY - Duration::from_secs(1);
        assert_eq!(p.admit(GIB / 2 + 1, big, &l, late), Err("write_limit"));
        // The first gigabyte is a day old, and what was refused doesn't count.
        assert_eq!(p.admit(GIB + GIB / 2 + 1, big, &l, t0 + DAY), Err("write_limit"));
        assert_eq!(p.admit(GIB + GIB / 2, big, &l, t0 + DAY), Ok(()));
    }
}
