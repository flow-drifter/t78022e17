//! Wall-clock synchronisation (docs/clocks-and-lan-ca.md): decisions that need wall-clock time wait
//! until it is synchronised; durations use the monotonic clock.
//!
//! Core's time decisions wait for [`Clock::synced`]: those that discard by age (retention
//! cutoffs, storage.md §4; feed entry expiry; verdict-set rebuilds) and those that stamp or
//! schedule by the wall clock (async lookups, re-checks and self-tests, core.md §7; DNSSEC
//! validations and cross-checks, §8). Without `unsafe` there is no `adjtimex`, so core asks the
//! system, as the edge does: systemd-timesyncd's `/run/systemd/timesync/synchronized`, then
//! `timedatectl show -p NTPSynchronized`, which reports the kernel's sync state whatever NTP
//! client sets it. Unknown counts as not synchronised: data is kept longer and that work waits
//! (nothing is lost, only delayed). `PICKET_CLOCK_SYNCED=1` states
//! that the host keeps the clock synchronised where neither can be read (the container image,
//! pipelines.md §10: "the host must be NTP-synced").
//!
//! Two exceptions are created whatever the clock says, on every path that creates or recovers
//! them (docs/clocks-and-lan-ca.md): the LAN CA's first root, whose dates are constants as
//! every root's ([`crate::lanca::ROOT_NOT_BEFORE`]), and the managed web certificate when no usable pair
//! exists, re-issued once the clock is synchronised if a wrong clock dated it. Roots are
//! rotated and edge listener certificates dated only on a synchronised clock.
//!
//! **Controlled time (tests).** [`Clock`] is also where code reads the time it may need to
//! control in a test: [`Clock::now`] (wall), [`Clock::instant`] (monotonic) and
//! [`Clock::sleep_until`]. A core started with a [`ManualTime`] (`StartOptions::time`) reads
//! both clocks from it. Both stand still until the test moves them: [`ManualTime::advance`]
//! moves both, and [`ManualTime::step_wall`] moves only the wall clock, as an NTP step does.
//! Code that reads the time this way gets retries, expiries and timestamps a test can drive
//! without waiting. Every wall-clock read in core goes through it: `clippy.toml` bans
//! `jiff::Timestamp::now`, and what no [`Clock`] reaches uses [`host_now`]. Durations don't have
//! to: I/O timeouts and many periodic tasks stay on tokio's clock, which keeps running in real
//! time (a `ManualTime` stands still, so a network timeout on it would never fire), and only
//! those that read their deadline from [`Clock::instant`] can be driven.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use picket_api::host::{TIMESYNCD_FLAG, clock_synced};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const SYNCED_POLL: Duration = Duration::from_secs(600);
const UNSYNCED_FLAG_POLL: Duration = Duration::from_secs(2);
const UNSYNCED_FULL_POLL_TICKS: u32 = 30;
/// The environment override (`1`: synchronised).
pub const ENV_SYNCED: &str = "PICKET_CLOCK_SYNCED";

/// The synchronisation flag, refreshed by [`Clock::spawn`], and the time source.
#[derive(Debug, Default)]
pub struct Clock {
    synced: AtomicBool,
    pub(crate) sync_changed: tokio::sync::Notify,
    /// Pinned by the environment or a test: never probed.
    pinned: AtomicBool,
    /// Where the time comes from when not the system (tests).
    manual: Option<ManualTime>,
    step: std::sync::Mutex<Option<Step>>,
}

/// The wall clock was last seen to step, or was first looked at.
#[derive(Clone, Copy, Debug)]
struct Step {
    wall: Timestamp,
    mono: Instant,
    /// The first of the steps that followed one another within twice [`STEADY`]; none if it was only looked at.
    first: Option<Instant>,
}

/// A wall clock that hasn't stepped for this long is taken to be right.
const STEADY: Duration = Duration::from_secs(3600);

/// The longest that steps hold off what goes for its age ([`Clock::just_stepped`]): on a host whose clock
/// steps every hour, the disk would else fill up.
const LONGEST_HOLD: Duration = Duration::from_secs(86_400);

impl Clock {
    /// Not synchronised until probed, unless `PICKET_CLOCK_SYNCED=1`.
    pub fn new() -> Self {
        let c = Self::default();
        if std::env::var(ENV_SYNCED).is_ok_and(|v| v == "1") {
            c.pin(true);
        }
        c
    }

    /// [`Clock::new`], reading the time from `time` instead of the system when given (tests).
    pub fn with_time(time: Option<ManualTime>) -> Self {
        Self {
            manual: time,
            ..Self::new()
        }
    }

    /// The wall-clock time now.
    pub fn now(&self) -> Timestamp {
        match &self.manual {
            Some(m) => m.now(),
            None => host_now(),
        }
    }

    /// [`Clock::now`] to date a request with that waits. It notes a step of the clock before it, so that
    /// the next one is noticed too, however soon the clock is put right ([`Clock::last_step`]).
    pub fn now_noted(&self) -> Timestamp {
        self.last_step();
        self.now()
    }

    /// [`Clock::now`] in the storage form ([`crate::util::ts`]).
    pub fn now_ts(&self) -> String {
        crate::util::ts(&self.now())
    }

    /// The monotonic time now: deadlines that [`Clock::sleep_until`] waits for are built from it.
    pub fn instant(&self) -> Instant {
        match &self.manual {
            Some(m) => m.instant(),
            None => Instant::now(),
        }
    }

    /// Reads the wall-clock and monotonic times from one sample, so deadlines computed from a
    /// wall-clock target stay consistent even if [`ManualTime::advance`] runs immediately after.
    pub fn sample(&self) -> (Timestamp, Instant) {
        match &self.manual {
            Some(m) => m.sample(),
            None => (host_now(), Instant::now()),
        }
    }

    /// The time after which a stored one can't be right: it was dated while the clock ran ahead, and is put
    /// right, or the moment of wrong time would last until then. Before the clock has gone an hour without
    /// a step, or while it isn't synchronised, no time is, as with a clock that is behind all the good ones look
    /// so.
    pub fn wrong_after(&self) -> Timestamp {
        let (step, steady) = self.last_step();
        if steady < STEADY || !self.synced() {
            return Timestamp::MAX;
        }
        latest(SignedDuration::try_from(steady).map_or(step, |s| picket_api::time::saturating_add(step, s)))
    }

    /// Whether the wall clock stepped within the last hour. It may be ahead for a moment, or have been behind:
    /// good things look too old then, and nothing is deleted or dropped for its age. A clock that keeps
    /// stepping holds that off for a day ([`LONGEST_HOLD`]).
    pub fn just_stepped(&self) -> bool {
        let (step, steady) = self.step();
        step.first.is_some_and(|first| {
            steady < STEADY && step.mono.saturating_duration_since(first) + steady < LONGEST_HOLD
        })
    }

    /// Until when the clock's last step held things off ([`Clock::just_stepped`]); none without a step, or
    /// if it held nothing off any more.
    pub fn held_until(&self) -> Option<Timestamp> {
        let (step, _) = self.step();
        let since = step.mono.saturating_duration_since(step.first?);
        let left = LONGEST_HOLD.checked_sub(since).filter(|l| !l.is_zero())?;
        let hold = SignedDuration::try_from(left.min(STEADY)).unwrap_or(SignedDuration::MAX);
        Some(picket_api::time::saturating_add(step.wall, hold))
    }

    /// The start of `window` up to now, for what goes when it is older. Right after a step, nothing is
    /// ([`Clock::just_stepped`]).
    pub fn window_start(&self, window: Duration) -> Timestamp {
        if self.just_stepped() {
            Timestamp::UNIX_EPOCH
        } else {
            crate::util::window_start(self.now(), window)
        }
    }

    /// The time by which something that is said to have ended when it has counts as over without that: now, or
    /// none right after a step ([`Clock::just_stepped`]), as the clock may be ahead for a moment.
    pub fn over_by(&self) -> String {
        if self.just_stepped() {
            crate::util::ts(&Timestamp::UNIX_EPOCH)
        } else {
            self.now_ts()
        }
    }

    /// Since when something has gone on that a stored time says began at `began`. If that is ahead of now it
    /// was stored before the wall clock's last step, and has gone on at least since then.
    pub fn began(&self, began: Timestamp) -> Timestamp {
        if began > latest(self.now()) {
            self.last_step().0
        } else {
            began
        }
    }

    /// When the wall clock last stepped, on the clock as it is since, or when it was first looked at, and the
    /// time since. What is dated ahead of now ([`latest`]) was stored before that: what lasts for some time
    /// from its date is over that time after this.
    pub fn last_step(&self) -> (Timestamp, Duration) {
        let (step, steady) = self.step();
        (step.wall, steady)
    }

    fn step(&self) -> (Step, Duration) {
        let (wall, mono) = self.sample();
        let mut last = self
            .step
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was = *last.get_or_insert(Step {
            wall,
            mono,
            first: None,
        });
        let run = mono.saturating_duration_since(was.mono);
        let due =
            SignedDuration::try_from(run).map_or(wall, |run| picket_api::time::saturating_add(was.wall, run));
        if wall.duration_since(due).abs() > SignedDuration::from_mins(1) {
            let first = was.first.filter(|_| run < 2 * STEADY).or(Some(mono));
            let step = Step { wall, mono, first };
            *last = Some(step);
            return (step, Duration::ZERO);
        }
        (was, run)
    }

    /// Waits until [`Clock::instant`] reaches `deadline`.
    pub async fn sleep_until(&self, deadline: Instant) {
        match &self.manual {
            Some(m) => m.sleep_until(deadline).await,
            None => tokio::time::sleep_until(deadline).await,
        }
    }

    pub fn synced(&self) -> bool {
        self.synced.load(Relaxed)
    }

    /// Fixes the answer (tests, and the environment override).
    pub fn pin(&self, synced: bool) {
        self.pinned.store(true, Relaxed);
        self.set_synced(synced);
    }

    fn set_synced(&self, value: bool) {
        if self.synced.swap(value, Relaxed) != value {
            self.sync_changed.notify_waiters();
        }
    }

    /// Probes now (blocking: may run `timedatectl`).
    pub fn probe_now(&self) -> bool {
        if self.pinned.load(Relaxed) {
            return self.synced();
        }
        let s = clock_synced();
        if !self.pinned.load(Relaxed) {
            self.set_synced(s);
        }
        s
    }

    /// Probes at once, then checks the timesyncd flag every 2 s (running the full `timedatectl`
    /// probe every 60 s) until synchronised, and every 10 minutes after.
    pub fn spawn(self: Arc<Self>, shutdown: CancellationToken) {
        tokio::spawn(async move {
            loop {
                let me = self.clone();
                let s = tokio::task::spawn_blocking(move || me.probe_now())
                    .await
                    .unwrap_or(false);
                if s {
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(SYNCED_POLL) => continue,
                    }
                }
                match wait_for_flag(
                    std::path::Path::new(TIMESYNCD_FLAG),
                    UNSYNCED_FLAG_POLL,
                    UNSYNCED_FULL_POLL_TICKS,
                    &shutdown,
                )
                .await
                {
                    None => return,
                    Some(true) => {
                        if !self.pinned.load(Relaxed) {
                            self.set_synced(true);
                        }
                    }
                    Some(false) => {}
                }
            }
        });
    }
}

/// For the provider contexts, which stamp and wait on the clock of the core or runner they run in.
impl picket_provider_sdk::Clock for Clock {
    fn now(&self) -> Timestamp {
        self.now()
    }

    fn synced(&self) -> bool {
        self.synced()
    }
}

/// Polls `path` up to `ticks` times, sleeping `interval` before each check. Returns `None` if
/// `shutdown` cancels during the wait, `Some(true)` as soon as the flag appears, or `Some(false)`
/// once the full wait expires without it.
async fn wait_for_flag(
    path: &std::path::Path,
    interval: Duration,
    ticks: u32,
    shutdown: &CancellationToken,
) -> Option<bool> {
    for _ in 0..ticks {
        tokio::select! {
            _ = shutdown.cancelled() => return None,
            _ = tokio::time::sleep(interval) => {}
        }
        if matches!(tokio::fs::try_exists(path).await, Ok(true)) {
            return Some(true);
        }
    }
    Some(false)
}

/// The host's wall clock, for code no [`Clock`] reaches: what runs outside a started core (the
/// `passwd` and `recover` commands, `init`, offline recovery), and callbacks that can't be given
/// one. Everything else reads core's [`Clock`], so a test that moves the time moves it too.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place core reads the host's wall clock"
)]
pub fn host_now() -> Timestamp {
    Timestamp::now()
}

/// [`host_now`] in the storage form ([`crate::util::ts`]).
pub fn host_now_ts() -> String {
    crate::util::ts(&host_now())
}

/// A cron schedule for tests in which nothing is due by itself: once a year, about half a year from now. A fixed
/// date comes near once a year, and then such tests fail.
pub fn far_away_schedule() -> String {
    let month = (host_now().to_zoned_datetime(jiff::tz::TimeZone::UTC).month() + 5) % 12 + 1;
    format!("0 0 1 {month} *")
}

/// Where [`ManualTime::instant`] stops when an advance went past what an `Instant` holds (about
/// 30 years, as tokio's own far-future deadline).
const FAR_FUTURE: Duration = Duration::from_secs(86_400 * 365 * 30);

/// A time source that moves only when told to (tests; the module docs say what reads it). Clones
/// share one time. Both clocks start when it is made: the monotonic one at
/// [`tokio::time::Instant::now`] and the wall one at the given time.
#[derive(Clone, Debug)]
pub struct ManualTime(Arc<Manual>);

#[derive(Debug)]
struct Manual {
    mono_origin: Instant,
    wall_origin: Timestamp,
    /// Monotonic time since the origin, and the wall clock's steps on top of it.
    now: watch::Sender<(Duration, SignedDuration)>,
}

impl Default for ManualTime {
    fn default() -> Self {
        Self::starting_at(host_now())
    }
}

impl ManualTime {
    /// Starts at the system's wall-clock time now.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts at `wall`.
    pub fn starting_at(wall: Timestamp) -> Self {
        Self(Arc::new(Manual {
            mono_origin: Instant::now(),
            wall_origin: wall,
            now: watch::Sender::new((Duration::ZERO, SignedDuration::ZERO)),
        }))
    }

    /// Moves both clocks forward by `by`, waking what waits for a deadline it reaches.
    pub fn advance(&self, by: Duration) {
        self.0
            .now
            .send_modify(|(mono, _)| *mono = mono.saturating_add(by));
    }

    /// Steps only the wall clock (either way), as a time service correcting it does: durations
    /// and deadlines don't move.
    pub fn step_wall(&self, by: SignedDuration) {
        self.0
            .now
            .send_modify(|(_, wall)| *wall = wall.saturating_add(by));
    }

    /// How far [`ManualTime::advance`] has moved it in all.
    pub fn elapsed(&self) -> Duration {
        self.0.now.borrow().0
    }

    pub fn instant(&self) -> Instant {
        self.at(self.elapsed())
    }

    /// The instant `mono` after the origin. Past what an `Instant` holds (an advance that
    /// saturated), a far-future instant instead of an overflow panic.
    fn at(&self, mono: Duration) -> Instant {
        let origin = self.0.mono_origin;
        origin
            .checked_add(mono)
            .or_else(|| origin.checked_add(FAR_FUTURE))
            .unwrap_or(origin)
    }

    pub fn now(&self) -> Timestamp {
        self.sample().0
    }

    /// Reads the wall-clock and monotonic times under one borrow of the manual clock.
    pub fn sample(&self) -> (Timestamp, Instant) {
        let (mono, wall) = *self.0.now.borrow();
        let by = SignedDuration::try_from(mono)
            .unwrap_or(SignedDuration::MAX)
            .saturating_add(wall);
        (
            picket_api::time::saturating_add(self.0.wall_origin, by),
            self.at(mono),
        )
    }

    /// Waits until the time is advanced to `deadline` (at once when it is there already).
    pub async fn sleep_until(&self, deadline: Instant) {
        let mut rx = self.0.now.subscribe();
        // The sender lives as long as `self`, so this never ends in an error.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "watch sender lives for self; wait exits on drop"
        )]
        let _ = rx.wait_for(|(mono, _)| self.at(*mono) >= deadline).await;
    }
}

/// When conditions started holding, by key, on the monotonic clock (README §2 Clocks), for the
/// delayed alerts core watches itself: a start is kept while its condition holds, however often it
/// is evaluated, so the kind's delay counts from when it began, never from the latest evaluation;
/// it is forgotten when the condition stops holding. Bounded by the keys the caller keeps
/// ([`Starts::retain`]).
#[derive(Debug)]
pub struct Starts<K: Ord> {
    starts: std::collections::BTreeMap<K, tokio::time::Instant>,
}

impl<K: Ord> Default for Starts<K> {
    fn default() -> Self {
        Self {
            starts: std::collections::BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone> Starts<K> {
    /// The start of `key`'s condition as of `mono`: an earlier evaluation's while it holds,
    /// `mono` when it starts holding now, `None` (and forgotten) when it doesn't hold.
    pub fn note(&mut self, key: &K, holds: bool, mono: tokio::time::Instant) -> Option<tokio::time::Instant> {
        if !holds {
            self.starts.remove(key);
            return None;
        }
        Some(*self.starts.entry(key.clone()).or_insert(mono))
    }

    /// Keeps only the keys `keep` accepts (a deleted subject's start goes).
    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.starts.retain(|k, _| keep(k));
    }
}

/// The latest time something stored until `now` can have, a minute more as `now` may have been read before
/// a wait. A later one was dated while core's clock ran ahead, and isn't a recent one, or the moment of
/// wrong time would last until then. What changes or drops stored things for it goes by
/// [`Clock::wrong_after`].
pub fn latest(now: Timestamp) -> Timestamp {
    picket_api::time::saturating_add(now, SignedDuration::from_mins(1))
}

/// [`latest`] of a time in the storage form ([`crate::util::ts`]), as SQL compares them.
pub fn latest_ts(now: &str) -> String {
    crate::util::parse_ts(now).map_or_else(|| now.to_owned(), |t| crate::util::ts(&latest(t)))
}

/// When a condition started holding, as a wall-clock time for the alert engine, measured with
/// the monotonic clock: `now_wall` minus the monotonic time since `start` (README §2 Clocks: a
/// wall-clock step doesn't change how long the condition has held).
pub fn held_since(
    start: Option<tokio::time::Instant>,
    now_mono: tokio::time::Instant,
    now_wall: jiff::Timestamp,
) -> Option<jiff::Timestamp> {
    let held = now_mono.saturating_duration_since(start?);
    Some(now_wall - jiff::SignedDuration::try_from(held).unwrap_or(jiff::SignedDuration::ZERO))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A step holds off what goes for its age for an hour, and steps that go on for a day at the most.
    #[test]
    fn steps_hold_off_what_goes_for_its_age_for_a_day_at_the_most() {
        let time = ManualTime::starting_at("2026-06-01T12:00:00Z".parse().unwrap());
        let clock = Clock::with_time(Some(time.clone()));
        let held = |minutes: u64| {
            time.advance(Duration::from_secs(minutes * 60));
            clock.just_stepped()
        };
        assert!(!held(0) && !held(1), "looked at, no step");
        time.step_wall(SignedDuration::from_hours(-5));
        assert!(held(0) && held(59) && !held(1));
        // Every half hour, or every hour: over after a day, and a new one counts after two hours without.
        for minutes in [30, 60] {
            time.advance(Duration::from_secs(2 * 3600));
            for step in 0..60 * 48 / minutes {
                time.step_wall(SignedDuration::from_mins(2));
                assert_eq!(held(0), step * minutes < 24 * 60, "{minutes}: step {step}");
                assert_eq!(clock.held_until().is_some(), held(0), "{minutes}: step {step}");
                let half = minutes / 2;
                assert_eq!(
                    held(half),
                    step * minutes + half < 24 * 60,
                    "{minutes}: step {step}"
                );
                held(half);
            }
            time.advance(Duration::from_secs(2 * 3600));
            time.step_wall(SignedDuration::from_hours(1));
            assert!(held(0), "{minutes}");
        }
    }

    /// Stored times can be told to be wrong only while the wall clock goes on without a step, whichever
    /// way it stepped.
    #[test]
    fn no_time_is_wrong_until_the_clock_is_steady() {
        let time = ManualTime::starting_at("2026-06-01T12:00:00Z".parse().unwrap());
        let clock = Clock::with_time(Some(time.clone()));
        clock.pin(true);
        let steady = |after: u64| {
            time.advance(Duration::from_secs(after));
            clock.wrong_after() < Timestamp::MAX
        };
        assert_eq!([0, 3599, 1, 86_400].map(steady), [false, false, true, true]);
        for hours in [-24, 24] {
            time.step_wall(SignedDuration::from_hours(hours));
            assert_eq!([0, 3599, 1].map(steady), [false, false, true], "{hours}");
        }
        time.step_wall(SignedDuration::from_secs(5));
        assert!(steady(0), "an ordinary correction");
    }

    /// Clippy reads core's `clippy.toml` instead of the workspace's, so core's holds every
    /// setting of the workspace's, and the ban on reading the host's clock beside [`Clock`].
    #[test]
    fn clippy_settings_follow_the_workspace() {
        fn settings(s: &str) -> std::collections::BTreeSet<&str> {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        }
        let core = settings(include_str!("../clippy.toml"));
        let workspace = settings(include_str!("../../../clippy.toml"));
        let missing: Vec<_> = workspace.difference(&core).collect();
        assert!(
            missing.is_empty(),
            "apps/picket-core/clippy.toml lacks {missing:#?}"
        );
        assert!(core.iter().any(|l| l.contains("\"jiff::Timestamp::now\"")));
    }

    /// Re-evaluating a condition that still holds keeps its start, so the delay elapses: a start
    /// reset on every evaluation would never reach it. It restarts after it stopped holding.
    #[test]
    fn a_held_condition_keeps_its_start_across_evaluations() {
        let mut s: Starts<String> = Starts::default();
        let t0 = tokio::time::Instant::now();
        let wall = jiff::Timestamp::from_second(1_800_000_000).unwrap();
        let key = "e1".to_string();
        assert_eq!(s.note(&key, true, t0), Some(t0));
        for i in 1..=10 {
            let mono = t0 + Duration::from_secs(60 * i);
            assert_eq!(
                s.note(&key, true, mono),
                Some(t0),
                "evaluation {i} keeps the start"
            );
        }
        let at = t0 + Duration::from_secs(600);
        let since = held_since(s.note(&key, true, at), at, wall).unwrap();
        assert_eq!(
            wall - since,
            jiff::SignedDuration::from_secs(600),
            "held for 10 min"
        );
        assert_eq!(s.note(&key, false, at), None);
        let later = at + Duration::from_secs(1);
        assert_eq!(s.note(&key, true, later), Some(later), "a new start");
        s.retain(|k| k != "e1");
        assert_eq!(
            s.note(&key, true, later + Duration::from_secs(1)),
            Some(later + Duration::from_secs(1))
        );
    }

    #[tokio::test]
    async fn a_saturating_advance_does_not_panic() {
        let m = ManualTime::new();
        let before = m.instant();
        m.advance(Duration::MAX);
        assert!(m.instant() > before);
        // A deadline it passed is reached at once.
        m.sleep_until(before + Duration::from_secs(1)).await;
    }

    #[test]
    fn pinned_never_probes() {
        let c = Clock::default();
        assert!(!c.synced());
        c.pin(true);
        assert!(c.probe_now());
        c.pin(false);
        assert!(!c.probe_now());
    }

    #[test]
    fn held_time_follows_the_monotonic_clock() {
        let start = tokio::time::Instant::now();
        let later = start + Duration::from_secs(90);
        let wall = jiff::Timestamp::now();
        // However the wall clock stepped, the condition has held for 90 s.
        for jump in [-3600i64, 0, 7200] {
            let now_wall = wall + jiff::SignedDuration::from_secs(jump);
            let since = held_since(Some(start), later, now_wall).unwrap();
            assert_eq!((now_wall - since).as_secs(), 90);
        }
        assert!(held_since(None, later, wall).is_none());
    }

    #[tokio::test]
    async fn manual_time_moves_only_when_advanced() {
        let wall = Timestamp::from_second(1_800_000_000).unwrap();
        let m = ManualTime::starting_at(wall);
        let c = Clock::with_time(Some(m.clone()));
        let t0 = c.instant();
        assert_eq!(c.now(), wall);
        tokio::task::yield_now().await;
        assert_eq!(c.instant(), t0, "still until advanced");
        let deadline = t0 + Duration::from_secs(300);
        let sleeper = {
            let m = m.clone();
            tokio::spawn(async move { m.sleep_until(deadline).await })
        };
        m.advance(Duration::from_secs(299));
        tokio::task::yield_now().await;
        assert!(!sleeper.is_finished(), "a second short of its deadline");
        m.advance(Duration::from_secs(1));
        sleeper.await.unwrap();
        assert_eq!(c.instant(), deadline);
        assert_eq!(c.now(), wall + SignedDuration::from_secs(300));
        // A wall step moves the wall clock only.
        m.step_wall(SignedDuration::from_secs(-3600));
        assert_eq!(c.instant(), deadline);
        assert_eq!(c.now(), wall + SignedDuration::from_secs(300 - 3600));
        // A deadline already passed doesn't wait.
        c.sleep_until(t0).await;
    }

    #[tokio::test]
    async fn wait_for_flag_detects_flag_timeout_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("synchronized");
        let shutdown = CancellationToken::new();

        assert_eq!(
            wait_for_flag(&flag, Duration::from_millis(5), 3, &shutdown).await,
            Some(false)
        );

        let cancel_me = shutdown.clone();
        let canceller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            cancel_me.cancel();
        });
        assert_eq!(
            wait_for_flag(&flag, Duration::from_millis(10), 200, &shutdown).await,
            None
        );
        canceller.await.unwrap();

        let fresh = CancellationToken::new();
        let writer_path = flag.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            tokio::fs::write(&writer_path, b"").await.unwrap();
        });
        let started = tokio::time::Instant::now();
        assert_eq!(
            wait_for_flag(&flag, Duration::from_millis(10), 200, &fresh).await,
            Some(true)
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        writer.await.unwrap();
    }
}
