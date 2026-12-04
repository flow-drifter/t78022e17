//! Evaluate each snapshot on the publisher's thread. Only the results enter the channel, so
//! collecting observations cannot extend the lifetime of a replaced shard.

use std::sync::Arc;

use picket_bundle::matcher::Cold;
use picket_bundle::page::MemPages;
use picket_edge::bundles::PublicationObserver;
use picket_edge::edge::{ActiveState, Edge};
use picket_rules::matcher::Outcome;
use tokio::sync::mpsc;

#[allow(dead_code, reason = "shared parity helpers")]
#[path = "../../../../crates/picket-bundle/tests/common/query.rs"]
pub mod query;
#[path = "../../../../crates/picket-bundle/tests/common/transition.rs"]
pub mod transition;
use transition::Queries;

pub struct Publication {
    pub object: Option<String>,
    pub outcomes: Vec<Outcome>,
    pub settling: bool,
    /// The parts of the bundle's activation layer (#153 §3.2).
    pub layer: usize,
    /// The bundle's `versions` entry.
    pub versions: Option<picket_api::logs::BundleVersion>,
}

#[derive(Debug)]
pub struct Observer {
    pub bundle: String,
    pub queries: Arc<Queries>,
    pub send: mpsc::UnboundedSender<Publication>,
}

impl PublicationObserver for Observer {
    fn published(&self, _: &Edge, state: &ActiveState) {
        let bundle = state.bundles.get(&self.bundle).map(AsRef::as_ref);
        let empty = MemPages::default();
        let pages = state.bundles.pages.as_deref().unwrap_or(&empty);
        let settling = bundle.is_some_and(|b| matches!(b.cold(), Cold::Loaded(c) if c.previous().is_some()));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test synchronization channel where peer may already have exited"
        )]
        let _ = self.send.send(Publication {
            object: state.object_id.clone(),
            outcomes: self.queries.published(bundle, pages),
            settling,
            layer: bundle.map_or(0, |b| b.layer().len()),
            versions: bundle.map(|b| b.versions()),
        });
    }
}

/// Everything through the config store belongs to this transition, even if activation already
/// completed before the receiver was polled.
pub async fn until_config(
    recv: &mut mpsc::UnboundedReceiver<Publication>,
    queries: &Queries,
    id: &str,
    revisions: &[&[Outcome]],
    expected: &[Outcome],
    phase: &str,
) -> bool {
    tokio::time::timeout(crate::T, async {
        let mut settling = false;
        loop {
            let p = recv.recv().await.expect("observer installed");
            queries.check_block_transition(revisions, &p.outcomes, phase);
            settling |= p.settling;
            if p.object.as_deref() == Some(id) {
                queries.check_complete(expected, &p.outcomes, phase);
                return settling;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{phase}: timed out waiting for {id}"))
}

/// What [`until_layered`] saw of an activation.
#[derive(Debug, Default, Clone)]
pub struct Seen {
    /// The most layer parts at any publication.
    pub layer: usize,
    pub publications: usize,
    /// Queries every revision holds in the bundle's scope that some publication left out of it
    /// ([`Queries::left_scope`]), each once.
    pub left_scope: std::collections::BTreeSet<String>,
}

/// As [`until_config`], held to the intermediate assertion of a transition whose exceptions
/// change (#153 §3.11): a publication never blocks what every revision leaves unblocked, and
/// answers only as some revision does; it may allow what every revision blocks (a layer's
/// transient false allow, §3.10). `intermediate: false` checks only the completing publication
/// (a case step 5 leaves without a layer). The completing publication, the config swap, holds no
/// layer.
#[allow(clippy::too_many_arguments, reason = "one transition's checks")]
pub async fn until_layered(
    recv: &mut mpsc::UnboundedReceiver<Publication>,
    queries: &Queries,
    id: &str,
    revisions: &[&[Outcome]],
    expected: &[Outcome],
    phase: &str,
    intermediate: bool,
) -> Seen {
    tokio::time::timeout(crate::T, async {
        let mut seen = Seen::default();
        loop {
            let p = recv.recv().await.expect("observer installed");
            seen.publications += 1;
            seen.layer = seen.layer.max(p.layer);
            seen.left_scope.extend(queries.left_scope(revisions, &p.outcomes));
            if intermediate {
                queries.check_unblocked(revisions, &p.outcomes, phase);
                queries.check_answers(revisions, &p.outcomes, phase);
            }
            if p.object.as_deref() == Some(id) {
                queries.check_complete(expected, &p.outcomes, phase);
                assert_eq!(p.layer, 0, "{phase}: the config swap drops the layer");
                return seen;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{phase}: timed out waiting for {id}"))
}
