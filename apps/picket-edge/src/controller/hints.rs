//! Pacing of the reads that hints ask for (#729). A new IPv6 address for a known client asks for
//! a read at most every [`PACED_EVERY`]: temporary addresses come and go. So do a redirect that the
//! helper no longer finds, which may flap ([`MissingRedirects`]), and a redirected network that has moved to
//! another firewall zone ([`Zones`]). The DNS path's refusals
//! that a newer read may lift (an unknown network, an adoption pending or unreported) ask first
//! after [`REFUSAL_EVERY`], then back off to the periodic refresh while the same sources stay
//! refused ([`Refusals`]); the query path only notes which source and reason
//! ([`super::Controller::note_unresolved`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use tokio::time::Instant;

/// Least time between reads that only new IPv6 addresses, or only missing redirects and moved networks, ask
/// for.
pub const PACED_EVERY: Duration = Duration::from_secs(60);
/// Least time between reads that DNS refusals ask for.
pub const REFUSAL_EVERY: Duration = Duration::from_secs(60);

/// Pacing of reads triggered by one kind of hint: new IPv6 addresses, or missing redirects and moved networks.
///
/// Multiple hints arriving before a read runs share one pending deadline, and the
/// cooldown ([`PACED_EVERY`]) is measured from when that read actually runs rather than when it was
/// scheduled, so a delayed worker never runs two reads for them back-to-back.
#[derive(Debug, Default)]
pub(super) struct Paced {
    pending: Option<Instant>,
    last_read: Option<Instant>,
}

impl Paced {
    pub(super) fn schedule(&mut self, earliest: Instant) -> Instant {
        if let Some(at) = self.pending {
            return at;
        }
        let at = self
            .last_read
            .map_or(earliest, |last| earliest.max(last + PACED_EVERY));
        self.pending = Some(at);
        at
    }

    pub(super) fn on_read(&mut self, now: Instant) {
        if self.pending.take().is_some() {
            self.last_read = Some(now);
        }
    }

    pub(super) fn clear_pending(&mut self) {
        self.pending = None;
    }
}

/// The redirected networks whose redirect the helper doesn't find.
#[derive(Debug, Default)]
pub(super) struct MissingRedirects(BTreeSet<String>);

impl MissingRedirects {
    /// Takes the networks missing now. Whether one has joined them for which Picket has a rule in
    /// UniFi (`has_rule`): then the rule may have been changed there. One that stays missing says
    /// nothing new, as another program's rule can hide the redirect for good.
    pub(super) fn note(&mut self, now: BTreeSet<String>, has_rule: impl Fn(&str) -> bool) -> bool {
        let new = now.iter().any(|n| !self.0.contains(n) && has_rule(n));
        self.0 = now;
        new
    }
}

/// The firewall zone of each redirected network, as the helper last saw it.
#[derive(Debug, Default)]
pub(super) struct Zones(BTreeMap<String, String>);

impl Zones {
    /// Takes what the helper sees now. Whether a network is in another zone than before. One without a
    /// zone keeps the last: while UniFi rewrites its rules there may be none.
    pub(super) fn note(&mut self, now: BTreeMap<String, String>) -> bool {
        let mut moved = false;
        for (network, zone) in now {
            let before = self.0.insert(network, zone.clone());
            moved |= before.is_some_and(|b| b != zone);
        }
        moved
    }
}

/// Most refused sources remembered between resets of [`Refusals`].
const MAX_REFUSED: usize = 1024;

/// Pacing of reads that DNS refusals ask for.
///
/// A device can stay unadopted for days and keep asking, so the time between these reads
/// doubles from [`REFUSAL_EVERY`] up to the periodic refresh (`refresh_s`) while the same
/// sources stay refused. It starts again from [`REFUSAL_EVERY`] when:
///
/// - no refusal was noted for strictly longer than the periodic refresh: whatever was refused
///   stopped asking. Measured against the gap in force instead, a device asking every two to
///   five minutes would reset it on each query and ask as often as it queries (432 reads a day
///   at 200 s against 288); against the refresh, it can never delay a read past the next
///   periodic one;
/// - a source and reason not refused since the last quiet period is noted, so one persistently
///   refused device doesn't delay the read a newly refused one asks for. The DNS path keeps one
///   key for the worker to collect: when several sources are refused between two collections,
///   the others wait for their next query or the periodic read;
/// - the assignment in force changes content ([`Self::assignment`]), which also forgets the
///   sources refused so far; a lease renewal keeps its id and is no change;
/// - or the controller changes (the worker starts a new `Refusals`).
///
/// Reads with another cause (the periodic one, core's refresh request, a webhook, a neighbour,
/// a write's verification) are never delayed here, but a refusal waits the gap in force after
/// them too ([`Self::on_read`]): such a read is as new as one the refusal would ask for, and
/// the periodic read and a refusal read must not alternate.
#[derive(Debug)]
pub struct Refusals {
    /// When a refusal last asked for a read, or a later read started.
    last: Option<Instant>,
    /// The least time after `last` before the next.
    gap: Duration,
    /// The gap after the next read a refusal asks for.
    every: Duration,
    /// When a refusal was last noted.
    noted: Option<Instant>,
    /// The sources and reasons refused since the last quiet period.
    seen: HashSet<u64>,
    /// The id (content hash) of the assignment in force when last checked.
    assignment: Option<String>,
}

impl Default for Refusals {
    fn default() -> Self {
        Self {
            last: None,
            gap: REFUSAL_EVERY,
            every: REFUSAL_EVERY,
            noted: None,
            seen: HashSet::new(),
            assignment: None,
        }
    }
}

impl Refusals {
    /// A refusal of `key` (a source and reason) was noted at `now`: whether it may ask for a read
    /// now. `cap` is the periodic refresh; the backoff never grows past it (nor below
    /// [`REFUSAL_EVERY`]).
    pub fn refusal(&mut self, now: Instant, key: u64, cap: Duration) -> bool {
        let cap = cap.max(REFUSAL_EVERY);
        if self.noted.is_some_and(|n| now.saturating_duration_since(n) > cap) {
            self.reset();
            self.seen.clear();
        }
        self.noted = Some(now);
        if !self.seen.contains(&key) {
            if self.seen.len() >= MAX_REFUSED {
                self.seen.clear();
            }
            self.seen.insert(key);
            self.reset();
        }
        if self
            .last
            .is_some_and(|l| now.saturating_duration_since(l) < self.gap)
        {
            return false;
        }
        self.last = Some(now);
        self.gap = self.every.min(cap);
        self.every = self.every.saturating_mul(2).min(cap);
        true
    }

    /// A read started at `now`, whatever asked for it: once a refusal has asked for one, the next
    /// waits the gap in force after this one. The first refusal still asks at once.
    pub fn on_read(&mut self, now: Instant) {
        if let Some(l) = self.last {
            self.last = Some(l.max(now));
        }
    }

    /// The assignment in force (its lease's id, a hash of its content): a change starts the
    /// backoff again, since it may place what was refused or refuse something else.
    pub fn assignment(&mut self, id: Option<&str>) {
        if self.assignment.as_deref() != id {
            self.assignment = id.map(str::to_owned);
            self.seen.clear();
            self.reset();
        }
    }

    fn reset(&mut self) {
        self.gap = REFUSAL_EVERY;
        self.every = REFUSAL_EVERY;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_address_bursts_share_one_deadline_and_pace_from_actual_read() {
        let t = Instant::now();
        let c = Duration::from_secs(2);
        let mut v6 = Paced::default();
        let first = v6.schedule(t + c);
        assert_eq!(first, t + c);
        assert_eq!(v6.schedule(t + c), first, "a pending read is shared");
        // Another hint arriving after the scheduled deadline but before the delayed worker reads
        // still shares the pending read rather than advancing the cooldown early.
        assert_eq!(
            v6.schedule(first + Duration::from_secs(10)),
            first,
            "an overdue pending read is still shared"
        );
        // The delayed worker finally reads 55 s later; the next IPv6 hint waits a full PACED_EVERY
        // from the actual read time, not from the original scheduled deadline.
        let read_at = t + Duration::from_secs(55);
        v6.on_read(read_at);
        let next = v6.schedule(t + Duration::from_secs(65));
        assert_eq!(next, read_at + PACED_EVERY);
    }

    #[test]
    fn a_missing_redirect_is_news_once() {
        let mut m = MissingRedirects::default();
        let mut note = |now: &[&str]| m.note(now.iter().map(ToString::to_string).collect(), |n| n != "new");
        assert!(note(&["lan"]));
        assert!(!note(&["lan"]), "it stays");
        assert!(note(&["iot", "lan"]), "another joins");
        assert!(!note(&["iot"]), "one is back");
        assert!(note(&["iot", "lan"]), "and gone again");
        assert!(!note(&["iot", "lan", "new"]), "its rule isn't made yet");
        assert!(!note(&[]));
    }

    #[test]
    fn a_network_in_another_zone_has_moved() {
        let mut z = Zones::default();
        let mut note =
            |now: &[(&str, &str)]| z.note(now.iter().map(|(n, c)| ((*n).into(), (*c).into())).collect());
        assert!(!note(&[("lan", "LAN"), ("iot", "LAN")]), "first seen");
        assert!(!note(&[("lan", "LAN"), ("iot", "LAN")]));
        assert!(!note(&[("lan", "LAN")]), "no zone while the rules are rewritten");
        assert!(note(&[("lan", "LAN"), ("iot", "DMZ")]));
        assert!(!note(&[("lan", "LAN"), ("iot", "DMZ")]), "news once");
    }

    const REFRESH: Duration = Duration::from_secs(300);
    const A: u64 = 1;
    const B: u64 = 2;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The times (seconds after `t0`) at which refusals of `key` noted every `period` seconds
    /// from `from` to `to` ask for a read.
    fn asks(
        r: &mut Refusals,
        t0: Instant,
        key: u64,
        period: u64,
        from: u64,
        to: u64,
        cap: Duration,
    ) -> Vec<u64> {
        (from..to)
            .step_by(usize::try_from(period).unwrap())
            .filter(|&s| r.refusal(t0 + secs(s), key, cap))
            .collect()
    }

    #[test]
    fn refusals_back_off_from_a_minute_to_the_refresh() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        let at = asks(&mut r, t0, A, 1, 0, 1_800, REFRESH);
        assert_eq!(at, [0, 60, 180, 420, 720, 1_020, 1_320, 1_620]);
    }

    #[test]
    fn a_short_refresh_keeps_the_minute() {
        let t0 = Instant::now();
        for cap in [Duration::ZERO, secs(30), REFUSAL_EVERY] {
            let mut r = Refusals::default();
            let at = asks(&mut r, t0, A, 10, 0, 300, cap);
            assert_eq!(at, [0, 60, 120, 180, 240], "cap {cap:?}");
        }
        let mut r = Refusals::default();
        assert_eq!(
            asks(&mut r, t0, A, 10, 0, 600, secs(90)),
            [0, 60, 150, 240, 330, 420, 510]
        );
    }

    /// A day of one device refused every ten seconds: the reads it asks for, against one a
    /// minute before.
    #[test]
    fn a_persistently_refused_device_asks_about_as_often_as_the_refresh() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        let day = 86_400;
        let n = asks(&mut r, t0, A, 10, 0, day, REFRESH).len();
        // At 0, 60, 180 and 420 s while backing off, then every 300 s: 290 against 1,440.
        assert_eq!(n, 290);
        assert!(n <= usize::try_from(day / REFRESH.as_secs()).unwrap() + 3);
    }

    /// The worker's reads over a day with one device refused every `period` seconds: a refusal
    /// read where one is allowed, the periodic one `refresh` after the last read of any kind.
    fn day_of_reads(period: u64) -> usize {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        let mut next = 0;
        let mut reads = 0;
        for s in 0..86_400 {
            let asked = s % period == 0 && r.refusal(t0 + secs(s), A, REFRESH);
            if asked || s >= next {
                r.on_read(t0 + secs(s));
                next = s + REFRESH.as_secs();
                reads += 1;
            }
        }
        reads
    }

    #[test]
    fn refusal_reads_and_periodic_reads_do_not_alternate() {
        // 288 periodic reads a day; before, 1,440 for a device asking at least every minute.
        for period in [1, 10, 45, 70, 90, 120, 200, 299, 301, 600] {
            let n = day_of_reads(period);
            assert!((288..=292).contains(&n), "every {period} s: {n} reads");
        }
    }

    #[test]
    fn another_read_moves_the_next_refusal_read() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        r.on_read(t0);
        assert!(
            r.refusal(t0 + secs(1), A, REFRESH),
            "the first refusal asks at once"
        );
        r.on_read(t0 + secs(30));
        assert!(!r.refusal(t0 + secs(61), A, REFRESH));
        assert!(r.refusal(t0 + secs(90), A, REFRESH));
    }

    #[test]
    fn queries_more_often_than_the_backoff_never_reset_it() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        // Every 90 s: never quiet for longer than the refresh.
        let at = asks(&mut r, t0, A, 90, 0, 1_500, REFRESH);
        assert_eq!(at, [0, 90, 270, 540, 900, 1_260]);
        // Every 250 s, longer than any gap before the refresh's: no reset either.
        let at = asks(&mut r, t0, A, 250, 1_510, 3_000, REFRESH);
        assert_eq!(at, [1_760, 2_260, 2_760]);
    }

    #[test]
    fn a_quiet_period_longer_than_the_refresh_starts_again() {
        let t0 = Instant::now();
        // Quiet for 200 s after the first read, longer than the 60 s gap in force: the backoff
        // goes on (120 s after the read it asks for).
        let mut r = Refusals::default();
        assert!(r.refusal(t0, A, REFRESH));
        assert!(r.refusal(t0 + secs(200), A, REFRESH));
        assert!(!r.refusal(t0 + secs(319), A, REFRESH));
        assert!(r.refusal(t0 + secs(320), A, REFRESH));
        // Quiet for exactly the refresh is not longer …
        let mut r = Refusals::default();
        assert_eq!(asks(&mut r, t0, A, 1, 0, 1_000, REFRESH), [0, 60, 180, 420, 720]);
        assert!(r.refusal(t0 + secs(1_299), A, REFRESH));
        assert!(!r.refusal(t0 + secs(1_359), A, REFRESH));
        // … quiet for 301 s is: it asks at once, then backs off again from a minute.
        let mut r = Refusals::default();
        assert_eq!(asks(&mut r, t0, A, 1, 0, 1_000, REFRESH), [0, 60, 180, 420, 720]);
        assert!(r.refusal(t0 + secs(1_300), A, REFRESH));
        assert_eq!(asks(&mut r, t0, A, 1, 1_301, 1_500, REFRESH), [1_360, 1_480]);
        // With a short refresh the quiet period is a minute.
        let mut r = Refusals::default();
        assert!(r.refusal(t0, A, secs(10)));
        assert!(r.refusal(t0 + secs(61), A, secs(10)));
    }

    #[test]
    fn a_newly_refused_source_starts_again_and_a_persistent_one_does_not() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        assert_eq!(asks(&mut r, t0, A, 5, 0, 800, REFRESH), [0, 60, 180, 420, 720]);
        // B is new at 800 s, more than a minute after the last read (720 s): it asks at once,
        // where A alone would wait until 1,020 s.
        assert!(r.refusal(t0 + secs(800), B, REFRESH));
        // A and B both stay refused: they back off together, neither is new again.
        let mut at = Vec::new();
        for s in (805..2_000).step_by(5) {
            let key = if s % 10 == 0 { A } else { B };
            if r.refusal(t0 + secs(s), key, REFRESH) {
                at.push(s);
            }
        }
        assert_eq!(at, [860, 980, 1_220, 1_520, 1_820]);
        // Another reason for A counts as new: the gap goes back to a minute.
        assert!(!r.refusal(t0 + secs(1_830), 3, REFRESH));
        assert!(r.refusal(t0 + secs(1_880), A, REFRESH));
    }

    #[test]
    fn an_assignment_change_starts_again_and_a_renewal_does_not() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        r.assignment(Some("x"));
        assert_eq!(asks(&mut r, t0, A, 5, 0, 800, REFRESH), [0, 60, 180, 420, 720]);
        // A renewal keeps the id (a hash of the content).
        r.assignment(Some("x"));
        assert!(!r.refusal(t0 + secs(800), A, REFRESH));
        r.assignment(Some("y"));
        assert!(
            r.refusal(t0 + secs(805), A, REFRESH),
            "a minute after the last read"
        );
        assert_eq!(asks(&mut r, t0, A, 5, 810, 1_100, REFRESH), [865, 985]);
        r.assignment(None);
        assert!(r.refusal(t0 + secs(1_045), A, REFRESH));
        // The change forgot B: refused again, it is new and starts the backoff again. Then B
        // persists alongside A, and another change forgets both, so B refused again later is
        // new again however long A keeps asking.
        assert!(!r.refusal(t0 + secs(1_050), B, REFRESH));
        assert_eq!(
            asks(&mut r, t0, A, 5, 1_055, 2_000, REFRESH),
            [1_105, 1_165, 1_285, 1_525, 1_825]
        );
        r.assignment(Some("z"));
        assert_eq!(asks(&mut r, t0, A, 5, 2_000, 2_060, REFRESH), [2_000]);
        assert!(r.refusal(t0 + secs(2_065), B, REFRESH), "B is new again");
    }

    #[test]
    fn a_new_controller_starts_again() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        assert_eq!(asks(&mut r, t0, A, 5, 0, 800, REFRESH), [0, 60, 180, 420, 720]);
        // The worker starts a new `Refusals` for a new controller.
        r = Refusals::default();
        assert!(r.refusal(t0 + secs(800), A, REFRESH));
        assert_eq!(asks(&mut r, t0, A, 5, 805, 1_000, REFRESH), [860, 980]);
    }
}
