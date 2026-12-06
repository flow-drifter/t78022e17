//! What a committed build sets off outside the compiler (#18): its capability for publishing.
//!
//! A build's commit (`commit`) writes the version, the materialised state and the alerts in one
//! transaction. What follows outside the compiler, the UI's `bundle_version` event, the edges'
//! config objects naming a new head, the browser lists and the bundle's open warnings, goes
//! through one [`Publication`], given to the compiler at start: core's own is in `run`, so this
//! module names neither `AppState` nor the UI's events. The commit names its effects
//! ([`Committed`]) instead of reaching into the rest of core, and a test can watch them, or run a
//! build without the edges, lists and warnings. What stays the compiler's own (the builds a
//! commit asks for: compaction, a re-rank, a definition saved meanwhile) stays in `commit`.
//!
//! The same boundary carries the two other things the compiler sets off elsewhere: a deleted
//! bundle's retirement ([`Publication::retired`]: edges get configs without it) and an overlay
//! budget's request to compact a verdict set
//! ([`Publication::compact_verdict_set`]). What the compiler reads of the edges, the heads each
//! edge is served, it reads through [`Served`].

use crate::scheduler::BoxFuture;

/// One committed build, as the rest of core sees it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Committed {
    pub bundle: String,
    /// The head it built, if any.
    pub head: Option<String>,
    /// A new head was published: edges get config objects naming it.
    pub published: bool,
    /// The build's statistics (`GET bundles/{id}/versions`).
    pub stats: serde_json::Value,
    /// The build read changed `browser` entries.
    pub browser_changed: bool,
    /// The keys it changed, when few enough to list (`Some(empty)`: none).
    pub changed_keys: Option<Vec<String>>,
    /// The head's segments changed (a new `patterns.bin` or `rich.json`).
    pub segments_changed: bool,
    /// The build may have taken away what an open warning stood for (a definition change, or
    /// changed IP rules): the bundle's warnings are checked again.
    pub recheck_warnings: bool,
}

/// What publishes a committed build (module docs).
pub trait Publication: Send + Sync + 'static {
    fn committed<'a>(&'a self, c: &'a Committed) -> BoxFuture<'a, ()>;

    /// `bundle` was deleted and its compiled state retired: edges get configs without it (its
    /// warnings are the compiler's own, resolved by `retire`).
    fn retired<'a>(&'a self, bundle: &'a str) -> BoxFuture<'a, ()>;

    /// A build's overlay budget wants verdict set `provider` compacted: its publisher rebuilds the
    /// base (as another bundle's parts are rebuilt).
    fn compact_verdict_set(&self, provider: &str);
}

/// What edges are served now, as a build reads it (#18): the bundle heads each edge's current
/// config names, for the overlay budgets (`budget::overlay_edges`).
pub trait Served: Send + Sync + 'static {
    /// The (bundle, head) pairs edge `edge`'s current config names; `None` before it has one.
    fn bundles(&self, edge: &str) -> Option<Vec<(String, String)>>;
}

impl Served for crate::edges::publish::Publisher {
    fn bundles(&self, edge: &str) -> Option<Vec<(String, String)>> {
        self.current(edge).map(|p| {
            p.manifest
                .bundles
                .iter()
                .map(|(b, h)| (b.clone(), h.clone()))
                .collect()
        })
    }
}
