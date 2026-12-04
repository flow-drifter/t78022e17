//! What a query calls out to, as one publication holds it (#153 §3.6 "Snapshots"): each sync
//! lookup provider's settings and verdict set ([`picket_lookup::ClientSnapshot`]) and the upstream
//! groups with their generations. [`crate::edge::ActiveState`] carries it, captured whenever the
//! edge publishes, so a query that took one snapshot at its start reads the providers and
//! upstreams of that publication throughout: a staged provider unit's settings, set and scope
//! bundles change together, and a cache miss held across a config swap is resolved by the
//! upstreams it started with.
//!
//! Shared across snapshots: the providers' RAM tiers, admission and breakers, the cache, and the
//! upstreams' connections and breakers. An old snapshot's clients, sets and groups are freed with
//! the last query holding it.

use std::collections::HashMap;
use std::sync::Arc;

use picket_lookup::ClientSnapshot;

use super::Dns;
use super::upstream::Group;

/// The lookup providers and upstream groups of one publication.
#[derive(Clone, Default)]
pub struct Services {
    lookups: HashMap<String, ClientSnapshot>,
    upstreams: Arc<HashMap<String, Arc<Group>>>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut lookups: Vec<&String> = self.lookups.keys().collect();
        lookups.sort();
        let mut upstreams: Vec<(&String, u64)> =
            self.upstreams.iter().map(|(k, g)| (k, g.generation)).collect();
        upstreams.sort();
        f.debug_struct("Services")
            .field("lookups", &lookups)
            .field("upstreams", &upstreams)
            .finish()
    }
}

impl Services {
    /// The lookup clients' and the upstream pool's state now.
    pub fn capture(dns: &Dns) -> Services {
        Services {
            lookups: dns.lookups.snapshots(),
            upstreams: dns.pool.groups(),
        }
    }

    /// Provider `id`'s client as this snapshot holds it.
    pub fn lookup(&self, id: &str) -> Option<&ClientSnapshot> {
        self.lookups.get(id)
    }

    /// Upstream group `id` as this snapshot holds it.
    pub fn group(&self, id: &str) -> Option<&Arc<Group>> {
        self.upstreams.get(id)
    }
}
