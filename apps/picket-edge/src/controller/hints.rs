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

/// Multiple temporary addresses can arrive before a read. They share one deadline,
/// so the next device never has to wait a minute for each address in a burst.
pub(super) fn v6_deadline(previous: Option<Instant>, now: Instant, earliest: Instant) -> Instant {
    match previous {
        Some(at) if at > now => at,
        Some(at) => earliest.max(at + V6_EVERY),
        None => earliest,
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
    fn ipv6_address_bursts_share_one_deadline() {
        let t = Instant::now();
        let c = Duration::from_secs(2);
        let first = v6_deadline(None, t, t + c);
        assert_eq!(first, t + c);
        assert_eq!(
            v6_deadline(Some(first), t, t + c),
            first,
            "a pending read is shared"
        );
        assert_eq!(v6_deadline(Some(first), first, first + c), first + V6_EVERY);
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
