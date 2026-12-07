//! What a configuration change sets in motion (UI need A-3): the builds it needs and the edges
//! whose configuration object it changes, so the UI's status chain follows exactly this change.
//!
//! Worked out from the model on both sides of the change, read in the change's own transaction
//! ([`crate::config::Outcome::models`]): a bundle is built again when the compiler's view of it
//! ([`crate::compiler::spec::Spec`]) differs; an edge's object changes when it renders
//! differently from the two models with the same live inputs (heads, secrets, release, requests:
//! read once, now, so only the configuration differs), or when it names a bundle that is built
//! again. A change that differs in nothing an edge or a build reads has `none`.

use std::collections::{BTreeMap, HashSet};

use crate::compiler::spec::{self, Spec};
use crate::config::Model;
use crate::config::change::{BuildDelta, Effects, Outcome};
use crate::error::CoreResult;
use crate::state::SharedState;

/// The bundles whose compiler view differs between `before` and `after` (a new bundle among
/// them; a deleted one builds nothing), together with each changed bundle's new definition hash.
///
/// Uses zero-hash structural comparisons (`Spec::same_bundle_def` / `spec::same_feed_meta`) to
/// skip unchanged bundles without serializing JSON or computing BLAKE3 hashes.
pub fn builds_with_definitions(before: &Model, after: &Model) -> (Vec<String>, BTreeMap<String, String>) {
    let mut meta_changed_feeds: HashSet<&str> = HashSet::new();
    for id in after.feeds.keys().chain(before.feeds.keys()) {
        if !meta_changed_feeds.contains(id.as_str()) && !spec::same_feed_meta(before, after, id) {
            meta_changed_feeds.insert(id.as_str());
        }
    }
    let mut builds = Vec::new();
    let mut definitions = BTreeMap::new();
    for (id, def) in &after.bundles {
        let unchanged = before.bundles.get(id).is_some_and(|old| {
            Spec::same_bundle_def(old, def)
                && (meta_changed_feeds.is_empty()
                    || !def
                        .feeds
                        .iter()
                        .any(|f| meta_changed_feeds.contains(f.feed.as_str())))
        });
        if !unchanged {
            let now = Spec::of(def, after);
            builds.push(id.clone());
            definitions.insert(id.clone(), now.def_hash);
        }
    }
    (builds, definitions)
}

/// The bundles whose compiler view differs between `before` and `after` (a new bundle among
/// them; a deleted one builds nothing).
pub fn builds(before: &Model, after: &Model) -> Vec<String> {
    builds_with_definitions(before, after).0
}

/// The effects of a change from `before` to `after`.
pub async fn of(state: &SharedState, before: &Model, after: &Model) -> CoreResult<Effects> {
    of_with_builds(state, before, after, None).await
}

/// [`of`] reusing a precomputed [`BuildDelta`] from `config::change` when available so bundle
/// specs and definition hashes are never computed a second time.
pub async fn of_with_builds(
    state: &SharedState,
    before: &Model,
    after: &Model,
    delta: Option<BuildDelta>,
) -> CoreResult<Effects> {
    let (builds, build_definitions) = match delta {
        Some(d) => (d.builds, d.build_definitions),
        None => builds_with_definitions(before, after),
    };
    // Writes nothing: `after` may be a preview's model that is never committed (the publisher
    // ends the holds it no longer needs when it renders the committed one).
    let shared = crate::edges::publish::SharedInputs::peek(state, after).await?;
    let mut edges = Vec::new();
    let mut edge_configs = BTreeMap::new();
    for (id, def) in &after.edges {
        let st = state.edges.publisher.edge_state(state, def, &shared).await?;
        let Ok(new) = crate::edges::render(after, id, &st) else {
            continue;
        };
        let old = before
            .edges
            .contains_key(id)
            .then(|| crate::edges::render(before, id, &st).ok())
            .flatten();
        let names_built = builds
            .iter()
            .any(|b| new.manifest.bundles.contains_key(b) || new.missing_heads.contains(b));
        let config_changed = old.as_ref().is_none_or(|o| o.config_id != new.config_id);
        // The manifest names the config, its targets and requests; the secrets it needs too.
        if old
            .as_ref()
            .is_none_or(|o| (&o.manifest, &o.secrets) != (&new.manifest, &new.secrets))
            || names_built
        {
            edges.push(id.clone());
        }
        if config_changed {
            edge_configs.insert(id.clone(), new.config_id);
        }
    }
    let none = builds.is_empty() && edges.is_empty();
    Ok(Effects {
        builds,
        build_definitions,
        build_revisions: BTreeMap::new(),
        config_committed_at: None,
        config_epoch: None,
        config_generation: None,
        edge_configs,
        edges,
        none,
    })
}

/// Fills `out.effects` from the models its change recorded; left null when it recorded none or
/// they can't be worked out (the change itself is committed either way).
pub async fn fill(state: &SharedState, mut out: Outcome) -> Outcome {
    let delta = out.build_delta.take();
    let build_revisions = std::mem::take(&mut out.build_revisions);
    let config_committed_at = out.config_committed_at.take();
    let config_epoch = out.config_epoch.take();
    let config_generation = out.config_generation.take();
    if let Some(m) = out.models.take() {
        match of_with_builds(state, &m.0, &m.1, delta).await {
            Ok(mut e) => {
                for id in &e.builds {
                    if let Some(rev) = build_revisions.get(id) {
                        e.build_revisions.insert(id.clone(), rev.clone());
                    }
                }
                e.config_committed_at = config_committed_at;
                e.config_epoch = config_epoch;
                e.config_generation = config_generation;
                out.effects = Some(e);
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot work out what a configuration change sets in motion")
            }
        }
    }
    out
}
