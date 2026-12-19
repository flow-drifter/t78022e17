//! What a configuration change sets in motion (UI need A-3): the builds it needs and the edges
//! whose configuration object it changes, so the UI's status chain follows exactly this change.
//!
//! Worked out from the model on both sides of the change, read in the change's own transaction
//! ([`crate::config::Outcome::models`]): a bundle is built again when the compiler's view of it
//! ([`crate::compiler::spec::Spec`]) differs; an edge's object changes when it renders
//! differently from the two models with the same live inputs (heads, secrets, release, requests:
//! read once, now, so only the configuration differs), or when it names a bundle that is built
//! again. An edge the changed model can't be rendered for is blocked. A change that differs in
//! nothing an edge or a build reads, and blocks no edge, has `none`.

use std::collections::BTreeMap;

use crate::compiler::spec::Spec;
use crate::config::Model;
use crate::config::store::{Committed, Effects, Outcome};
use crate::error::CoreResult;
use crate::state::SharedState;

/// The bundles whose compiler view differs between `before` and `after` (a new bundle among
/// them; a deleted one builds nothing).
pub fn builds(before: &Model, after: &Model) -> Vec<String> {
    after
        .bundles
        .iter()
        .filter(|(id, def)| {
            let now = Spec::of(def, after);
            before
                .bundles
                .get(*id)
                .is_none_or(|old| Spec::of(old, before) != now)
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// The effects of a change from `before` to `after`.
pub async fn of(state: &SharedState, before: &Model, after: &Model) -> CoreResult<Effects> {
    let builds = builds(before, after);
    // Writes nothing: `after` may be a preview's model that is never committed (the publisher
    // ends the holds it no longer needs when it renders the committed one).
    let shared = crate::edges::publish::SharedInputs::peek(state, after).await?;
    let mut edges = Vec::new();
    let mut edge_configs = BTreeMap::new();
    let mut blocked = BTreeMap::new();
    for (id, def) in &after.edges {
        let st = state.edges.publisher.edge_state(state, def, &shared).await?;
        let new = match crate::edges::render(after, id, &st) {
            Ok(new) => new,
            Err(e) => {
                blocked.insert(id.clone(), e.to_string());
                continue;
            }
        };
        // The networks come from the model too: the old one's policies and profiles.
        let old = before.edges.get(id).and_then(|def| {
            let st = crate::edges::render::EdgeState {
                unifi_networks: crate::unifi::nat::applied(&shared.unifi, before, def),
                dns_cleanup_pending: crate::unifi::nat::cleanup_pending(&shared.unifi, before, def),
                ..st.clone()
            };
            crate::edges::render(before, id, &st).ok()
        });
        let names_built = builds
            .iter()
            .any(|b| new.manifest.bundles.contains_key(b) || new.missing_heads.contains(b));
        // The manifest names the config, its targets and requests; the secrets it needs too.
        if old
            .as_ref()
            .is_none_or(|o| (&o.manifest, &o.secrets) != (&new.manifest, &new.secrets))
            || names_built
        {
            edges.push(id.clone());
            if old.as_ref().is_none_or(|o| o.config_id != new.config_id) {
                edge_configs.insert(id.clone(), new.config_id);
            }
        }
    }
    let none = builds.is_empty() && edges.is_empty() && blocked.is_empty();
    Ok(Effects {
        builds,
        edges,
        edge_configs,
        blocked,
        revision: None,
        none,
    })
}

/// Fills `out.effects` from the models its change recorded; left null when it recorded none or
/// they can't be worked out (the change itself is committed either way).
pub async fn fill(state: &SharedState, mut out: Outcome) -> Outcome {
    if let Some(m) = out.models.take() {
        if !out.grant_edges.is_empty() {
            crate::edges::grants::notify_rechecked(state, &out.grant_edges).await;
        } else if m.0.profiles != m.1.profiles {
            crate::edges::grants::link_refusal_alerts(state).await;
        }
        out.effects = worked_out(state, &m, out.revision).await;
    }
    out
}

/// The effects of a [`Committed`] change; null when they can't be worked out (the change itself
/// is committed either way).
pub async fn committed(state: &SharedState, c: &Committed) -> Option<Effects> {
    worked_out(state, &c.models, Some(c.revision)).await
}

async fn worked_out(state: &SharedState, models: &(Model, Model), revision: Option<i64>) -> Option<Effects> {
    match of(state, &models.0, &models.1).await {
        Ok(e) => Some(Effects { revision, ..e }),
        Err(e) => {
            tracing::warn!(error = %e, "cannot work out what a configuration change sets in motion");
            None
        }
    }
}
