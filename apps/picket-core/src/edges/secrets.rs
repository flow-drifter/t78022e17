//! Where each secret stands on each edge (#122, #169; decision record 0131): for the Secrets page.
//!
//! An edge's config names the secrets it needs (`${secret:name}` references); core sends their
//! values sealed in the edge's envelope (`edges::publish`). For each secret and each edge whose
//! config needs it, the view puts three revisions side by side:
//!
//! - the one its source holds now (its listing, [`SecretView::revision`]);
//! - the one in the envelope core serves the edge now;
//! - the one in the envelope the edge reports using (`have.secrets`, active first), read from
//!   `edge_envelopes` by id.
//!
//! A rotation is `applied` on an edge only once core serves it and the edge reports using an
//! envelope that holds the revision the source holds now: until then it is `pending`, whatever
//! core has sent (#169). That includes the time before the next render reads the new revision,
//! and a hold that keeps the edge on its manifest (`missing_module`, `too_large`, `cannot_seal`):
//! the edge still uses the old value, so the old credential must not be revoked yet. Nothing here
//! holds or reads a value.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::Serialize;

use crate::config::sources::SecretEntry;
use crate::error::{CoreError, CoreResult};
use crate::state::SharedState;

/// Where one secret stands on one edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    /// Core serves, and the edge reports using, the revision the secret's source holds now.
    Applied,
    /// The edge doesn't report using the revision the source holds now: core sends it, is about
    /// to, or holds it back while the edge keeps its manifest.
    Pending,
    /// The edge hasn't reported the key core seals its secrets to: none are sent yet.
    WaitingForKey,
    /// The secret's source can't answer now: the edge keeps the value it has.
    SourceUnavailable,
    /// The secret has no value: lookups that need it fail on this edge.
    NoValue,
}

/// One edge whose config needs a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SecretOnEdge {
    pub edge: String,
    /// The edge's name.
    pub name: String,
    pub state: DeliveryState,
    /// The revision in the envelope core serves the edge now.
    pub sent_revision: Option<String>,
    /// The revision in the envelope the edge last reported using; `None` when it reports none,
    /// or core no longer keeps that envelope.
    pub applied_revision: Option<String>,
    /// Core heard from the edge within the offline threshold.
    pub online: bool,
}

/// A secret for the Secrets page: never its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SecretView {
    pub name: String,
    /// Optional human-readable label: editable on local secrets without changing `${secret:name}`
    /// references; source-defined on external read-only sources.
    pub display_name: Option<String>,
    pub has_value: bool,
    /// The source that provides it (`local`: core's own store); empty for a referenced name that
    /// no source lists now (its source can't be reached, or nothing provides it).
    pub source: String,
    /// True when no listed source returned this name and at least one secret source could not be
    /// read, so absence is not confirmed and creating a local shadow is unsafe.
    #[serde(default)]
    pub source_unavailable: bool,
    /// Values can be stored and deleted here; a read-only source is managed where it lives.
    pub writable: bool,
    /// Which version of the value its source holds: a new one each time it is set.
    pub revision: Option<String>,
    /// When the value was last set, where the source knows it.
    pub updated_at: Option<String>,
    /// What a provider's settings write to use it.
    pub reference: String,
    /// Each edge whose config needs it, by edge name. Empty when no edge does (a provider that
    /// runs on core only, or nothing uses it).
    pub edges: Vec<SecretOnEdge>,
}

/// Every secret the sources provide (plus referenced names no source currently lists), with where
/// each stands on each edge that needs it.
pub async fn views(state: &SharedState) -> CoreResult<Vec<SecretView>> {
    let (entries, external_unavailable) = state.config.secret_sources().list_with_status().await?;
    let model = state.config.model().await?;
    let controllers = state
        .db
        .read(|c| crate::unifi::store::controllers(c).map_err(CoreError::from))
        .await?;
    let mut published = Vec::new();
    for (id, def) in &model.edges {
        if let Some(p) = state.edges.publisher.current(id) {
            let live = state.edges.hub.live(id);
            let online = crate::edges::interfaces::current(&live);
            published.push((def.name.clone(), p, live.have.secrets.first().cloned(), online));
        }
    }
    // The revisions of the envelopes the edges report using.
    let wanted_ids: BTreeSet<String> = published.iter().filter_map(|(_, _, a, _)| a.clone()).collect();
    let applied: BTreeMap<String, BTreeMap<String, String>> = state
        .db
        .read(move |c| {
            let mut st =
                c.prepare_cached("SELECT revisions_json FROM edge_envelopes WHERE envelope_id = ?1")?;
            let mut out = BTreeMap::new();
            for id in &wanted_ids {
                use rusqlite::OptionalExtension;
                let row: Option<String> = st.query_row([id], |r| r.get(0)).optional()?;
                if let Some(revs) = row.and_then(|j| serde_json::from_str(&j).ok()) {
                    out.insert(id.clone(), revs);
                }
            }
            Ok::<_, CoreError>(out)
        })
        .await?;
    let mut out: Vec<SecretView> = entries.into_iter().map(|e| view(e, false)).collect();
    // Referenced names (from published edges, Core resources, or UniFi controllers) that no source
    // lists now: either a source could not be read or nothing provides them.
    let listed: BTreeSet<String> = out.iter().map(|v| v.name.clone()).collect();
    let edge_unavailable: BTreeSet<&str> = published
        .iter()
        .flat_map(|(_, p, _, _)| p.unavailable_secrets.iter().map(String::as_str))
        .collect();
    let mut unlisted: BTreeSet<String> = published
        .iter()
        .flat_map(|(_, p, _, _)| p.missing_secrets.iter().chain(&p.unavailable_secrets))
        .filter(|n| !listed.contains(*n))
        .cloned()
        .collect();
    for edge in crate::config::refs::edges(&model) {
        if edge.to.0 == crate::config::EntityKind::Secret && !listed.contains(&edge.to.1) {
            unlisted.insert(edge.to.1);
        }
    }
    for ctrl in &controllers {
        if !listed.contains(&ctrl.api_key_secret) {
            unlisted.insert(ctrl.api_key_secret.clone());
        }
    }
    out.extend(unlisted.into_iter().map(|name| {
        let unavailable = external_unavailable || edge_unavailable.contains(name.as_str());
        view(
            SecretEntry {
                name,
                display_name: None,
                source: String::new(),
                writable: false,
                has_value: false,
                revision: None,
                updated_at: None,
            },
            unavailable,
        )
    }));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    for v in &mut out {
        for (edge_name, p, applied_id, online) in &published {
            let needed = p.wanted_secrets.contains_key(&v.name)
                || p.missing_secrets.contains(&v.name)
                || p.unavailable_secrets.contains(&v.name);
            if !needed {
                continue;
            }
            let sent = p
                .envelope
                .as_ref()
                .and_then(|e| e.revisions.get(&v.name).cloned());
            let applied_rev = applied_id
                .as_ref()
                .and_then(|a| applied.get(a))
                .and_then(|r| r.get(&v.name).cloned());
            // The revision the source holds now, not the one the last render read: a rotation
            // no render has seen yet, or one a hold keeps from the edge, is not applied (#169).
            let current = v.revision.as_ref();
            let state = if p.missing_secrets.contains(&v.name) {
                DeliveryState::NoValue
            } else if p.unavailable_secrets.contains(&v.name) {
                DeliveryState::SourceUnavailable
            } else if p.waiting_for_key {
                DeliveryState::WaitingForKey
            } else if current.is_some() && sent.as_ref() == current && applied_rev.as_ref() == current {
                DeliveryState::Applied
            } else {
                DeliveryState::Pending
            };
            v.edges.push(SecretOnEdge {
                edge: p.edge.clone(),
                name: edge_name.clone(),
                state,
                sent_revision: sent,
                applied_revision: applied_rev,
                online: *online,
            });
        }
        v.edges
            .sort_by(|a, b| (&a.name, &a.edge).cmp(&(&b.name, &b.edge)));
    }
    Ok(out)
}

fn view(e: SecretEntry, source_unavailable: bool) -> SecretView {
    SecretView {
        reference: format!("${{secret:{}}}", e.name),
        name: e.name,
        display_name: e.display_name,
        has_value: e.has_value,
        source: e.source,
        source_unavailable,
        writable: e.writable,
        revision: e.revision,
        updated_at: e.updated_at,
        edges: Vec::new(),
    }
}
