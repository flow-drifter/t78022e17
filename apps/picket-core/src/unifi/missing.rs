//! When a network that UniFi no longer lists counts as deleted. A read may lack one by mistake, and its profile and
//! destination access would be gone for good.
//!
//! Since when a network is missing is kept in memory only: a restart of Core starts the time anew.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::time::Instant;

/// How long every complete read has to lack a network. Measured on Core's monotonic clock, as a read's own time may
/// be wrong.
pub const DELETED_AFTER: Duration = Duration::from_secs(3600);

/// What a stored read says of the networks.
pub struct Read {
    pub listed: BTreeSet<String>,
    /// Those it lacks that have settings. `None` if it can't tell.
    pub missing: Option<BTreeSet<String>>,
    /// Whether one may count as deleted by it.
    pub deletes: bool,
}

/// Since when each network is missing.
type Since = BTreeMap<String, Instant>;

/// Per edge, its controller's generation and the networks missing there.
#[derive(Default)]
pub struct Missing(std::sync::Mutex<BTreeMap<String, (String, Since)>>);

impl Missing {
    /// Notes a read stored at `now` and returns the networks that count as deleted.
    pub fn note(&self, edge: &str, generation: &str, read: Read, now: Instant) -> BTreeSet<String> {
        let mut all = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (of, since) = all.entry(edge.to_owned()).or_default();
        if of != generation {
            generation.clone_into(of);
            since.clear();
        }
        since.retain(|id, _| !read.listed.contains(id));
        if let Some(missing) = read.missing {
            since.retain(|id, _| missing.contains(id));
            for id in missing {
                since.entry(id).or_insert(now);
            }
        }
        let over = |at: &Instant| read.deletes && now.saturating_duration_since(*at) >= DELETED_AFTER;
        let deleted = since.iter().filter(|(_, at)| over(at));
        deleted.map(|(id, _)| id.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_network_is_deleted_after_an_hour_of_reads_without_it() {
        let (all, start) = (Missing::default(), Instant::now());
        let note =
            |generation: &str, after_s: u64, listed: &[&str], missing: Option<&[&str]>, deletes: bool| {
                let read = Read {
                    listed: set(listed),
                    missing: missing.map(set),
                    deletes,
                };
                all.note("e1", generation, read, start + Duration::from_secs(after_s))
            };
        assert_eq!(note("g1", 0, &["b"], Some(&["a"]), true), set(&[]));
        assert_eq!(note("g1", 3599, &["b"], Some(&["a"]), true), set(&[]));
        // Held back, as after new ids, and a read that can't tell.
        assert_eq!(note("g1", 3600, &["b"], Some(&["a"]), false), set(&[]));
        assert_eq!(note("g1", 3600, &["b"], None, false), set(&[]));
        // Until its settings are gone, each read tries again.
        assert_eq!(note("g1", 3601, &["b"], Some(&["a"]), true), set(&["a"]));
        assert_eq!(note("g1", 3602, &["b"], Some(&["a"]), true), set(&["a"]));
        assert_eq!(note("g1", 3603, &["b"], Some(&[]), true), set(&[]));
        // Listed in between, or another controller: anew.
        note("g1", 4000, &["a"], Some(&["b"]), true);
        note("g1", 7000, &["a", "b"], Some(&[]), true);
        assert_eq!(note("g1", 7700, &["a"], Some(&["b"]), true), set(&[]));
        assert_eq!(note("g2", 20_000, &["a"], Some(&["b"]), true), set(&[]));
        assert_eq!(note("g2", 23_600, &["a"], Some(&["b"]), true), set(&["b"]));
    }
}
