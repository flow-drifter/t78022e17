//! Pacing of the reads that hints ask for (#729). A new IPv6 address for a known client asks for
//! a read at most every [`V6_EVERY`]: temporary addresses come and go. The DNS path's refusals
//! that a newer read may lift (an unknown network, an adoption pending or unreported) ask at
//! most every [`REFUSAL_EVERY`]; the query path only sets a flag
//! ([`super::Controller::note_unresolved`]).

use std::time::Duration;

use tokio::time::Instant;

/// Least time between reads that only new IPv6 addresses ask for.
pub const V6_EVERY: Duration = Duration::from_secs(60);
/// Least time between reads that DNS refusals ask for.
pub const REFUSAL_EVERY: Duration = Duration::from_secs(60);

/// Pacing of reads triggered by new IPv6 addresses.
///
/// Multiple temporary addresses arriving before a read runs share one pending deadline, and the
/// cooldown (`V6_EVERY`) is measured from when that read actually runs rather than when it was
/// scheduled, so a delayed worker never runs two IPv6-hint reads back-to-back.
#[derive(Debug, Default)]
pub(super) struct V6 {
    pending: Option<Instant>,
    last_read: Option<Instant>,
}

impl V6 {
    pub(super) fn schedule(&mut self, earliest: Instant) -> Instant {
        if let Some(at) = self.pending {
            return at;
        }
        let at = self
            .last_read
            .map_or(earliest, |last| earliest.max(last + V6_EVERY));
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

/// When DNS refusals last asked for a read.
#[derive(Debug, Default)]
pub struct Refusals {
    last: Option<Instant>,
}

impl Refusals {
    /// Whether a DNS refusal may ask for a read now (at most every [`REFUSAL_EVERY`]).
    pub fn refusal(&mut self, now: Instant) -> bool {
        if self.last.is_some_and(|l| now < l + REFUSAL_EVERY) {
            return false;
        }
        self.last = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_address_bursts_share_one_deadline_and_pace_from_actual_read() {
        let t = Instant::now();
        let c = Duration::from_secs(2);
        let mut v6 = V6::default();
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
        // The delayed worker finally reads 55 s later; the next IPv6 hint waits a full V6_EVERY
        // from the actual read time, not from the original scheduled deadline.
        let read_at = t + Duration::from_secs(55);
        v6.on_read(read_at);
        let next = v6.schedule(t + Duration::from_secs(65));
        assert_eq!(next, read_at + V6_EVERY);
    }

    #[test]
    fn refusals_ask_at_most_every_minute() {
        let t0 = Instant::now();
        let mut r = Refusals::default();
        assert!(r.refusal(t0));
        assert!(!r.refusal(t0 + Duration::from_secs(59)));
        assert!(r.refusal(t0 + REFUSAL_EVERY));
    }
}
