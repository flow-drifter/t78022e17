//! What a committed build sets off outside the compiler (#18): its capability for publishing.
//!
//! A build's commit (`commit`) writes the version, the materialised state and the alerts in one
//! transaction. What follows outside the compiler, the UI's `bundle_version` event, the edges'
//! config objects naming a new head, the browser lists and the bundle's open warnings, goes
//! through one [`Publication`], given to the compiler at start. The commit names its effects
//! ([`Committed`]) instead of reaching into the rest of core, and a test can watch them, or run a
//! build without the edges, lists and warnings. What stays the compiler's own (the builds a
//! commit asks for: compaction, a re-rank, a definition saved meanwhile) stays in `commit`.

use std::sync::{Arc, Weak};

use crate::scheduler::BoxFuture;
use crate::state::AppState;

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
}

/// Core's publication: the UI event, the edges, the browser lists, the warnings.
pub struct CorePublication(Weak<AppState>);

impl CorePublication {
    pub fn new(state: &Arc<AppState>) -> Self {
        Self(Arc::downgrade(state))
    }
}

impl Publication for CorePublication {
    fn committed<'a>(&'a self, c: &'a Committed) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(state) = self.0.upgrade() else { return };
            if let Ok(data) = serde_json::to_value(crate::web::events::BundleVersionEvent {
                bundle: c.bundle.clone(),
                head: c.head.clone(),
                published: c.published,
                stats: c.stats.clone(),
            }) {
                state.events.send("bundle_version", data);
            }
            if c.published {
                state.edges.publisher.trigger(None);
            }
            state
                .lists
                .bundle_built(
                    &state,
                    &c.bundle,
                    c.browser_changed,
                    c.changed_keys.as_deref(),
                    c.segments_changed,
                )
                .await;
            super::warn::bundle_built(&state, &c.bundle, c.recheck_warnings).await;
        })
    }
}
