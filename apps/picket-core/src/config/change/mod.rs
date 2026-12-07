//! Entity changes, typed per kind (#124): each kind's create, replace and delete.
//!
//! A change body arrives as JSON, the UI API's contract. The kind's [`Handler::decode`] turns it
//! into the kind's definition; everything after works on typed definitions in the [`Model`].
//! Each kind's module names, in one place:
//!
//! - **Validation.** What [`Handler::decode`] refuses and normalizes, what [`Handler::store`]
//!   keeps from the stored entity, the delete refusals ([`Handler::guard_delete`],
//!   [`Handler::refuse_delete`]) and the save checks the kind takes part in
//!   ([`Handler::EDGE_MODULES`], [`Handler::PRESETS`]). The model-wide rules are
//!   [`validate`]'s, run on the whole model after the change.
//! - **Storage.** The rows a save writes ([`Handler::write`], [`Handler::persist`]) and a delete
//!   removes ([`Handler::delete_rows`]); the SQL of each row is [`super::store`]'s.
//! - **What it sets off in core.db**, in the change's own transaction: [`SetOff`], returned in
//!   [`Outcome::set_off`]. What it sets off on edges and in the compiler (edge configs, bundle
//!   builds) is worked out from the models on both sides ([`crate::edges::effects`]).
//!
//! [`apply_selected`] runs one change in a writer transaction: admission, the kind's change in
//! memory, validation of the whole model, the kind's storage, the journal.

mod bundle;
mod client;
mod edge;
mod feed;
mod feed_provider;
mod forward_zone;
mod listener;
mod lookup_provider;
mod network;
mod profile;
mod proxy;
mod trust_store;
mod upstream;
mod upstream_group;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Result;
use rusqlite::Transaction;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::journal;
use super::model::{EntityKind, Model};
use super::store::{edge_module_issues, for_ui, load_selected};
use super::system;
use super::validate::{self, Issue, Severity};
use crate::error::{CoreError, CoreResult};

use feed_provider::invalidate_provider_route;

/// Who made a change (for the journal).
#[derive(Clone, Debug, Default)]
pub struct Actor {
    /// `ui`, `cli`, `system`, …
    pub source: String,
    pub ip: Option<String>,
}

impl Actor {
    pub fn ui(ip: Option<String>) -> Self {
        Self {
            source: "ui".into(),
            ip,
        }
    }
    pub fn cli() -> Self {
        Self {
            source: "cli".into(),
            ip: None,
        }
    }
}

/// A change to one entity, with the body as the UI API takes it.
#[derive(Clone, Debug)]
pub enum Op {
    Create(Value),
    /// Replace the entity with this id by the body (read-only fields are kept).
    Update(String, Value),
    Delete(String),
}

/// What a save may do beyond the change itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaveOpts {
    /// Lookup providers: **Clear cached verdicts on save** (providers.md §4); only `Some(true)`
    /// clears them (#189).
    pub clear_cached_verdicts: Option<bool>,
    /// Feed providers: the admin confirmed deleting the feeds an edit to `files` or `exclude`
    /// stops selecting (feeds.md §1 "asks first, then deletes them").
    pub delete_unselected: bool,
    /// Profiles and edges (#71): the intent revision a read-modify-write was composed from
    /// (`View.revision`); the save is refused (`409 intent_changed`) unless the entity still has
    /// it, so nothing written between that read and this save is lost.
    pub base_revision: Option<[u8; 16]>,
}

/// What a change produced.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct Outcome {
    pub id: String,
    /// The entity as stored (null after a delete).
    pub entity: Option<Value>,
    /// Warnings about the configuration after the change.
    pub warnings: Vec<Issue>,
    /// Feed provider saves: the feeds core created for files its `files` now selects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds_added: Vec<String>,
    /// Feed provider saves: the feeds deleted because `files` or `exclude` stopped selecting
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feeds_deleted: Vec<String>,
    /// What must now happen for the change to take effect (UI need A-3): null where core did
    /// not work it out (a change that never reached the configuration).
    pub effects: Option<Effects>,
    /// The configuration before and after the change, from its own transaction, for
    /// [`crate::edges::effects`].
    #[serde(skip)]
    #[schemars(skip)]
    pub models: Option<std::sync::Arc<(Model, Model)>>,
    /// What the change set off in core.db, in its own transaction.
    #[serde(skip)]
    #[schemars(skip)]
    pub set_off: Vec<SetOff>,
    /// Per-bundle durable causal revisions (`<incarnation>:<config_seq>`) stamped atomically in
    /// this change's own transaction for [`crate::edges::effects::fill`].
    #[serde(skip)]
    #[schemars(skip)]
    pub build_revisions: BTreeMap<String, String>,
    /// Precomputed changed bundles and their definition hashes from this change's exact delta,
    /// reused by [`crate::edges::effects::fill`] and [`crate::web::impact`] without recomputing
    /// specs over every bundle.
    #[serde(skip)]
    #[schemars(skip)]
    pub build_delta: Option<BuildDelta>,
    /// Core timestamp when this configuration write committed, scoping cross-restart comparisons
    /// against persisted configuration publication times.
    #[serde(skip)]
    #[schemars(skip)]
    pub config_committed_at: Option<String>,
    /// Process-unique epoch scoping `config_generation` across Core restarts.
    #[serde(skip)]
    #[schemars(skip)]
    pub config_epoch: Option<String>,
    /// Monotonic configuration generation published by this write for [`crate::edges::effects::fill`].
    #[serde(skip)]
    #[schemars(skip)]
    pub config_generation: Option<u64>,
}

/// Changed bundles and their new compiler definition hashes computed once from a configuration
/// change's exact entity delta.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildDelta {
    pub builds: Vec<String>,
    pub build_definitions: BTreeMap<String, String>,
}

/// What a configuration change sets in motion (UI need A-3), so a page can follow exactly this
/// change and stop when it is done.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Effects {
    /// Bundles whose definition as the compiler reads it changed (members, their rule types
    /// and tiers, the action, the limits): each is built again before its edges get it.
    pub builds: Vec<String>,
    /// For each bundle in `builds`, the definition hash produced by this write so callers can
    /// bind follow tracking to this write's definition rather than a later superseding edit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub build_definitions: BTreeMap<String, String>,
    /// For each bundle in `builds`, a restart-safe causal revision (`<incarnation>:<config_seq>`)
    /// bumped atomically in this write's SQLite transaction so callers can verify a build outcome
    /// observed this save rather than a prior attempt of a reusable definition hash.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub build_revisions: BTreeMap<String, String>,
    /// RFC 3339 timestamp when Core committed this configuration write, so rollout tracking after
    /// a Core restart rejects predecessor configurations published before this write committed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_committed_at: Option<String>,
    /// Process-unique epoch scoping `config_generation`; generations from different epochs (across
    /// a Core restart) are not directly ordered against each other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_epoch: Option<String>,
    /// Monotonic configuration generation committed by this write within `config_epoch`, allowing
    /// rollout tracking to settle when a causally newer published configuration supersedes
    /// `edge_configs` before publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_generation: Option<u64>,
    /// For each edge whose rendered configuration object (`config_id`) changes in this write, the
    /// target `config_id` produced by this write so callers can wait for this exact configuration
    /// rather than any configuration newer than a cached baseline (empty on bundle-only saves).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub edge_configs: BTreeMap<String, String>,
    /// Edges whose configuration object changes: now, or once one of `builds` has a new head
    /// (the edge's config names that bundle).
    pub edges: Vec<String>,
    /// Nothing to deliver: no build and no edge.
    pub none: bool,
}

/// Run state a change resets in core.db, in its own transaction, so work started under the
/// old configuration stores nothing and the new one starts as the change asks. Each names the
/// entity whose state it reset.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetOff {
    /// A new edge key is registered: its pending entry is gone (core.md §4).
    EdgeKeyRegistered(String),
    /// A feed provider checks its source again: a new source generation, its last check
    /// forgotten, due at once.
    ProviderSource(String),
    /// A feed provider's connection route changed (its proxy, the proxy's settings or trust,
    /// or its own trust store): connections in flight stop and pooled clients are rebuilt.
    ProviderRoute(String),
    /// A feed provider lists its files again: a listing in flight stores nothing.
    ProviderListing(String),
    /// A feed provider's trigger or enablement changed: a poller drops its receipts, and a
    /// changed trigger re-derives the schedule.
    ProviderTrigger(String),
    /// A feed gets a new source generation. A change to an existing source also clears its last check.
    FeedSource(String),
    /// A feed starts a new model epoch (feed-scheduling.md §4): a new feed, or its provider
    /// points elsewhere.
    FeedEpoch(String),
    /// A lookup provider's cached verdicts and blocks are deleted under a new cache generation;
    /// the publisher rebuilds its set if a profile attaches it before the answer (core.md §7).
    VerdictsCleared(String),
}

/// What a create or replace body is decoded with.
pub(crate) struct Decode {
    /// The replaced entity's id (the path's); none for a create.
    pub path_id: Option<String>,
    pub opts: SaveOpts,
    /// What the save converted on the way in, reported to the UI as warnings.
    pub notes: Vec<String>,
}

impl Decode {
    pub fn path_id(&self) -> Option<&str> {
        self.path_id.as_deref()
    }
}

/// Other entities a change edits beside its own.
#[derive(Default)]
pub(crate) struct Cascade {
    /// Entities the change edited in the model, in order: written and journaled with it.
    pub rewritten: Vec<(EntityKind, String)>,
    /// Feeds deleted because their provider's `files` or `exclude` no longer select them.
    pub unselected: Vec<String>,
}

/// The feeds a feed provider's save selected ([`Handler::after_journal`]).
#[derive(Default)]
pub(crate) struct Selected {
    pub added: Vec<String>,
    /// Existing or newly created feeds attached to a bundle during `after_journal`
    /// (e.g. preset completion via `feeds::presets::complete_in`). Kept separate from `added`
    /// so existing feeds do not trigger source/epoch resets.
    pub bundled: Vec<String>,
    /// Files with no feed: the provider's `feeds.max_per_provider` was reached.
    pub skipped: Vec<String>,
    /// Files with no feed: the configuration's feed limit was reached.
    pub over_limit: Vec<String>,
}

/// One entity kind's change. The default methods are what a kind with nothing special does.
pub(crate) trait Handler {
    const KIND: EntityKind;
    /// The definition a save decodes to and the model holds.
    type Def;
    /// Saves and deletes are checked against the edges' reported lookup modules
    /// ([`edge_module_issues`]).
    const EDGE_MODULES: bool = false;
    /// Saves are checked against the preset they name ([`validate::preset_issues`]).
    const PRESETS: bool = false;

    /// The revision of the entity's stored intent and definition, for a save conditional on it
    /// ([`SaveOpts::base_revision`]); none for a kind that doesn't keep an intent this way.
    fn revision(_m: &Model, _id: &str) -> Option<[u8; 16]> {
        None
    }

    /// The definition a create or replace body asks for: the wire shape, live-default
    /// resolution and normalization that doesn't depend on the stored entity. `m` is the model
    /// before the change.
    fn decode(m: &Model, body: Value, cx: &mut Decode) -> CoreResult<Self::Def>;

    /// The definition's id field.
    fn id(def: &mut Self::Def) -> &mut String;

    /// Puts the definition into the model under `id`, keeping what a save never sets (read-only
    /// and derived fields) from the stored entity.
    fn store(m: &mut Model, id: &str, def: Self::Def, cx: &mut Decode) -> CoreResult<()>;

    /// Refusals that hold whether or not the entity exists (built-in objects).
    fn guard_delete(_before: &Model, _id: &str) -> CoreResult<()> {
        Ok(())
    }

    /// A system object: it can be edited but not deleted.
    fn system(_before: &Model, id: &str) -> bool {
        system::is_system(Self::KIND, id)
    }

    /// Refusals of deleting an existing entity (what still uses it).
    fn refuse_delete(_before: &Model, _id: &str) -> CoreResult<()> {
        Ok(())
    }

    /// Removes the entity from the model, with what goes with it.
    fn remove(m: &mut Model, id: &str, cascade: &mut Cascade);

    /// Runs after a create or replace is in the model, before validation.
    fn after_save(_m: &mut Model, _id: &str, _opts: SaveOpts, _cascade: &mut Cascade) -> CoreResult<()> {
        Ok(())
    }

    /// Writes the entity's rows.
    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()>;

    /// Writes a saved entity's rows and resets the run state the save changes.
    fn persist(
        tx: &Transaction<'_>,
        _before: &Model,
        after: &Model,
        id: &str,
        _set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        Self::write(tx, after, id)
    }

    /// Deletes the entity's rows and the state kept for it.
    fn delete_rows(tx: &Transaction<'_>, id: &str) -> Result<()>;

    /// Runs on a save after it is journaled: a feed provider's selected feeds.
    fn after_journal(_tx: &Transaction<'_>, _m: &mut Model, _id: &str) -> CoreResult<Selected> {
        Ok(Selected::default())
    }
}

/// Runs `$body` with `$h` as the handler of `$kind`; `$other` for kinds with no entity changes.
macro_rules! by_kind {
    ($kind:expr, $h:ident => $body:expr, $other:expr) => {
        match $kind {
            EntityKind::Edge => {
                type $h = edge::Edge;
                $body
            }
            EntityKind::Listener => {
                type $h = listener::Listener;
                $body
            }
            EntityKind::Client => {
                type $h = client::Client;
                $body
            }
            EntityKind::Profile => {
                type $h = profile::Profile;
                $body
            }
            EntityKind::Upstream => {
                type $h = upstream::Upstream;
                $body
            }
            EntityKind::UpstreamGroup => {
                type $h = upstream_group::UpstreamGroup;
                $body
            }
            EntityKind::Proxy => {
                type $h = proxy::Proxy;
                $body
            }
            EntityKind::TrustStore => {
                type $h = trust_store::TrustStore;
                $body
            }
            EntityKind::Network => {
                type $h = network::Network;
                $body
            }
            EntityKind::ForwardZone => {
                type $h = forward_zone::ForwardZone;
                $body
            }
            EntityKind::FeedProvider => {
                type $h = feed_provider::FeedProvider;
                $body
            }
            EntityKind::Feed => {
                type $h = feed::Feed;
                $body
            }
            EntityKind::Bundle => {
                type $h = bundle::Bundle;
                $body
            }
            EntityKind::LookupProvider => {
                type $h = lookup_provider::LookupProvider;
                $body
            }
            EntityKind::Secret | EntityKind::Settings => $other,
        }
    };
}

/// Deletes the rows of an entity of `kind` and the state kept for it (secrets included).
pub(crate) fn delete_rows(tx: &Transaction<'_>, kind: EntityKind, id: &str) -> Result<()> {
    by_kind!(kind, H => H::delete_rows(tx, id), {
        if kind == EntityKind::Secret {
            tx.execute("DELETE FROM secrets WHERE name = ?1", [id])?;
        }
        Ok(())
    })
}

/// Writes a feed provider whose definition changed outside a save (new module defaults), with
/// what a save of it resets ([`feed_provider::FeedProvider::persist`]).
pub(crate) fn persist_feed_provider(
    tx: &Transaction<'_>,
    before: &Model,
    after: &Model,
    id: &str,
) -> Result<Vec<SetOff>> {
    let mut set_off = Vec::new();
    feed_provider::FeedProvider::persist(tx, before, after, id, &mut set_off)?;
    Ok(set_off)
}

/// Writes the rows of an entity another change edited ([`Cascade::rewritten`]).
fn write(tx: &Transaction<'_>, kind: EntityKind, m: &Model, id: &str) -> Result<()> {
    by_kind!(kind, H => H::write(tx, m, id), Ok(()))
}

pub(crate) fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::Invalid(msg.into())
}

/// A body as the kind's definition.
pub(crate) fn parse<T: DeserializeOwned>(kind: EntityKind, v: Value) -> CoreResult<T> {
    object(kind, &v)?;
    serde_json::from_value(v).map_err(|e| invalid(format!("invalid {}: {e}", kind.as_str())))
}

/// Refuses a body that is not a JSON object.
pub(crate) fn object(kind: EntityKind, v: &Value) -> CoreResult<()> {
    if v.is_object() {
        Ok(())
    } else {
        Err(invalid(format!("a {} must be a JSON object", kind.as_str())))
    }
}

/// A body with the path's id where it names none (kinds whose id is required to parse).
pub(crate) fn with_path_id(mut body: Value, path_id: Option<&str>) -> Value {
    if let (Some(id), Some(fields)) = (path_id, body.as_object_mut()) {
        fields.entry("id").or_insert_with(|| Value::String(id.into()));
    }
    body
}

/// The live-default resolution's error, as a refusal.
pub(crate) fn unresolved(e: &impl std::fmt::Display) -> CoreError {
    invalid(crate::util::sanitize_for_message(&e.to_string(), 400))
}

/// The id a save stores under: the path's for a replace (the body may not name another), the
/// body's for a create (required, and new).
fn resolve_id<H: Handler>(m: &Model, def: &mut H::Def, path_id: Option<&str>) -> CoreResult<String> {
    let kind = H::KIND;
    let id = H::id(def);
    match path_id {
        Some(p) => {
            if !id.is_empty() && id.as_str() != p {
                return Err(invalid(format!(
                    "a {} id never changes ({p:?} can't become {id:?}); create a new one instead",
                    kind.as_str()
                )));
            }
            p.clone_into(id);
        }
        None => {
            if id.is_empty() {
                return Err(invalid(format!("a new {} needs an id", kind.as_str())));
            }
            if m.entity_value(kind, id).is_some() {
                return Err(CoreError::Conflict(format!(
                    "{} {id:?} already exists",
                    kind.as_str()
                )));
            }
        }
    }
    Ok(id.clone())
}

/// Creates (`path_id` none) or replaces an entity in the model; returns its id.
fn save<H: Handler>(m: &mut Model, body: Value, cx: &mut Decode) -> CoreResult<String> {
    let mut def = H::decode(m, body, cx)?;
    let id = resolve_id::<H>(m, &mut def, cx.path_id())?;
    H::store(m, &id, def, cx)?;
    Ok(id)
}

/// Checks a delete is allowed, in the order the refusals take precedence.
fn check_delete<H: Handler>(before: &Model, id: &str) -> CoreResult<()> {
    let kind = H::KIND;
    H::guard_delete(before, id)?;
    if H::system(before, id) {
        return Err(CoreError::Forbidden(format!(
            "{} {id:?} is a system object: it can be edited but not deleted",
            kind.as_str()
        )));
    }
    if before.entity_value(kind, id).is_none() {
        return Err(CoreError::NotFound(format!("no {} {id:?}", kind.as_str())));
    }
    H::refuse_delete(before, id)
}

/// Applies a change in `tx` and returns its outcome; the caller commits.
pub fn apply(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    clear_cached_verdicts: Option<bool>,
) -> CoreResult<Outcome> {
    apply_with(
        tx,
        kind,
        op,
        actor,
        SaveOpts {
            clear_cached_verdicts,
            ..SaveOpts::default()
        },
    )
}

/// [`apply`] with every save option.
pub fn apply_with(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
) -> CoreResult<Outcome> {
    apply_selected(tx, kind, op, actor, opts, &Default::default())
}

/// [`apply_with`] with the module catalogues core runs.
pub fn apply_selected(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
) -> CoreResult<Outcome> {
    by_kind!(
        kind,
        H => apply_kind::<H>(tx, op, actor, opts, modules, true),
        Err(invalid("use the secrets or settings endpoints"))
    )
}

/// [`apply_selected`] for rolled-back impact previews (`POST /config/impact`): computes the exact
/// [`BuildDelta`] without writing `bundle_builds` revisions that would only be rolled back.
pub(crate) fn apply_preview(
    tx: &Transaction<'_>,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
) -> CoreResult<Outcome> {
    by_kind!(
        kind,
        H => apply_kind::<H>(tx, op, actor, opts, modules, false),
        Err(invalid("use the secrets or settings endpoints"))
    )
}

fn journal(tx: &Transaction<'_>, actor: &Actor, kind: EntityKind, id: &str, diff: &Value) -> Result<()> {
    journal::record(tx, actor.ip.as_deref(), &actor.source, kind, id, diff)
}

fn journal_diff(
    tx: &Transaction<'_>,
    actor: &Actor,
    before: &Model,
    after: &Model,
    kind: EntityKind,
    id: &str,
) -> Result<()> {
    let diff = journal::diff(
        journal_value(before, kind, id).as_ref(),
        journal_value(after, kind, id).as_ref(),
    );
    journal(tx, actor, kind, id, &diff)
}

/// What the change journal records of one entity: its serialised form and, for a kind that
/// keeps an intent (decision record 0220), that intent as `intent`, so pinning a setting to its
/// current default, or unpinning it, is recorded although nothing that runs changes.
fn journal_value(m: &Model, kind: EntityKind, id: &str) -> Option<Value> {
    let mut v = m.entity_value(kind, id)?;
    let intent = match kind {
        EntityKind::Profile => m.profiles.get(id).map(super::profile_live::stored_of),
        EntityKind::Edge => m.edges.get(id).map(super::edge_live::stored_of),
        _ => None,
    };
    if let (Some(intent), Some(o)) = (intent, v.as_object_mut()) {
        o.insert("intent".into(), intent);
    }
    Some(v)
}

/// Checks model-wide errors and any additional validation required by this kind of change.
fn validate_change<H: Handler>(
    tx: &Transaction<'_>,
    before: &Model,
    after: &Model,
    id: &str,
    saves: bool,
) -> CoreResult<()> {
    let mut errors = validate::change_errors(before, after);
    if H::EDGE_MODULES {
        errors.extend(validate::new_errors(
            &edge_module_issues(tx, before)?,
            &edge_module_issues(tx, after)?,
        ));
    }
    if saves {
        // A save of a provider that still holds a credential in clear is refused even when an
        // older release stored it (README §2 Secrets): it can't keep it or swap it for another.
        for i in validate::credential_issues(after, H::KIND, id) {
            if !errors.contains(&i) {
                errors.push(i);
            }
        }
        if H::PRESETS {
            for i in validate::preset_issues(after, H::KIND, id) {
                if !errors.iter().any(|e| e.code == i.code && e.id == i.id) {
                    errors.push(i);
                }
            }
        }
    }
    if !errors.is_empty() {
        return Err(CoreError::Validation(errors));
    }
    Ok(())
}

fn apply_kind<H: Handler>(
    tx: &Transaction<'_>,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
    stamp_revisions: bool,
) -> CoreResult<Outcome> {
    let kind = H::KIND;
    let before = load_selected(tx, None, modules)?;
    // Admission: a create past its kind's cap is refused before any work (README §2, Bounded).
    if matches!(op, Op::Create(_)) && before.count(kind) >= validate::max_entities(kind) {
        return Err(CoreError::Validation(vec![validate::too_many(kind)]));
    }
    let mut after = before.clone();
    let saves = !matches!(op, Op::Delete(_));
    let mut cascade = Cascade::default();
    let mut cx = Decode {
        path_id: None,
        opts,
        notes: Vec::new(),
    };
    let id = match op {
        Op::Delete(id) => {
            check_delete::<H>(&before, &id)?;
            H::remove(&mut after, &id, &mut cascade);
            id
        }
        Op::Create(body) => save::<H>(&mut after, body, &mut cx)?,
        Op::Update(id, body) => {
            if before.entity_value(kind, &id).is_none() {
                return Err(CoreError::NotFound(format!("no {} {id:?}", kind.as_str())));
            }
            if let Some(base) = opts.base_revision
                && H::revision(&before, &id) != Some(base)
            {
                return Err(CoreError::ConflictCode(
                    "intent_changed",
                    format!(
                        "this {} changed since its settings were read: read it again and save on what it holds now",
                        kind.as_str().replace('_', " ")
                    ),
                ));
            }
            cx.path_id = Some(id);
            save::<H>(&mut after, body, &mut cx)?
        }
    };
    if saves {
        H::after_save(&mut after, &id, opts, &mut cascade)?;
    }

    validate_change::<H>(tx, &before, &after, &id, saves)?;

    // Storage, and what it sets off.
    let mut set_off = Vec::new();
    if after.entity_value(kind, &id).is_none() {
        H::delete_rows(tx, &id)?;
    } else {
        H::persist(tx, &before, &after, &id, &mut set_off)?;
    }
    for (k, other) in &cascade.rewritten {
        write(tx, *k, &after, other)?;
        journal_diff(tx, actor, &before, &after, *k, other)?;
    }
    for f in &cascade.unselected {
        delete_rows(tx, EntityKind::Feed, f)?;
        journal(
            tx,
            actor,
            EntityKind::Feed,
            f,
            &serde_json::json!({"op": "delete", "by": "provider files no longer select it", "provider": id}),
        )?;
    }
    journal_diff(tx, actor, &before, &after, kind, &id)?;
    let entity = after.entity_value(kind, &id);
    let selected = if saves {
        H::after_journal(tx, &mut after, &id)?
    } else {
        Selected::default()
    };
    // A change that left fewer feeds makes room for files skipped for lack of it (feeds.md §1).
    let retried = crate::feeds::select::retry_capacity_in(tx, &mut after, before.count(EntityKind::Feed))
        .map_err(CoreError::Other)?;
    for feed in selected.added.iter().chain(&retried) {
        set_off.push(SetOff::FeedSource(feed.clone()));
        set_off.push(SetOff::FeedEpoch(feed.clone()));
    }
    let (build_delta, build_revisions) = compute_build_delta(
        tx,
        BuildDeltaInput {
            kind,
            id: &id,
            before: &before,
            after: &after,
            cascade: &cascade,
            selected: &selected,
            retried: &retried,
            stamp_revisions,
        },
    )?;

    let mut warnings = warnings_for(&after, kind, &id);
    warnings.extend(cx.notes.into_iter().map(|n| Issue {
        severity: Severity::Warning,
        entity: kind.as_str().into(),
        id: id.clone(),
        field: Some("config".into()),
        code: "converted".into(),
        message: n,
    }));
    if !selected.skipped.is_empty() {
        warnings.push(Issue {
            severity: Severity::Warning,
            entity: kind.as_str().into(),
            id: id.clone(),
            field: Some("files".into()),
            code: "feed_cap".into(),
            message: format!(
                "the provider reached feeds.max_per_provider ({}); {} selected files got no feed",
                after.settings.feeds.max_per_provider,
                selected.skipped.len()
            ),
        });
    }
    if !selected.over_limit.is_empty() {
        warnings.push(Issue {
            severity: Severity::Warning,
            entity: kind.as_str().into(),
            id: id.clone(),
            field: Some("files".into()),
            code: "feed_limit".into(),
            message: format!(
                "the configuration holds as many feeds as it may ({}); {} selected files got no feed: delete feeds you don't use or select fewer files",
                validate::max_entities(EntityKind::Feed),
                selected.over_limit.len()
            ),
        });
    }
    Ok(Outcome {
        warnings,
        entity: entity.map(|v| for_ui(kind, v)),
        id,
        feeds_added: selected.added,
        feeds_deleted: cascade.unselected,
        effects: None,
        models: None,
        set_off,
        build_revisions,
        build_delta,
        config_committed_at: None,
        config_epoch: None,
        config_generation: None,
    })
}

struct BuildDeltaInput<'a> {
    kind: EntityKind,
    id: &'a str,
    before: &'a Model,
    after: &'a Model,
    cascade: &'a Cascade,
    selected: &'a Selected,
    retried: &'a [String],
    stamp_revisions: bool,
}

fn collect_candidate_bundles<'a>(inp: &BuildDeltaInput<'a>) -> (BTreeSet<&'a str>, HashSet<&'a str>) {
    let mut candidate_bundles: BTreeSet<&'a str> = BTreeSet::new();
    let mut touched_feeds: HashSet<&'a str> = HashSet::new();
    if inp.kind == EntityKind::Bundle {
        if inp.after.bundles.contains_key(inp.id) {
            candidate_bundles.insert(inp.id);
        }
    } else if inp.kind == EntityKind::Feed {
        touched_feeds.insert(inp.id);
    }
    for (k, other) in &inp.cascade.rewritten {
        if *k == EntityKind::Bundle && inp.after.bundles.contains_key(other) {
            candidate_bundles.insert(other.as_str());
        } else if *k == EntityKind::Feed {
            touched_feeds.insert(other.as_str());
        }
    }
    let freshly_created: HashSet<&'a str> = inp
        .selected
        .added
        .iter()
        .chain(inp.retried)
        .map(String::as_str)
        .collect();
    for f in inp
        .cascade
        .unselected
        .iter()
        .chain(&inp.selected.added)
        .chain(inp.retried)
    {
        touched_feeds.insert(f.as_str());
    }
    let meta_changed_feeds: HashSet<&'a str> = touched_feeds
        .into_iter()
        .filter(|fid| {
            freshly_created.contains(fid)
                || !crate::compiler::spec::same_feed_meta(inp.before, inp.after, fid)
        })
        .collect();
    if !meta_changed_feeds.is_empty() {
        for (bid, def) in &inp.after.bundles {
            if def
                .feeds
                .iter()
                .any(|f| meta_changed_feeds.contains(f.feed.as_str()))
            {
                candidate_bundles.insert(bid.as_str());
            }
        }
    }
    if !inp.selected.bundled.is_empty() {
        let bundled: HashSet<&str> = inp.selected.bundled.iter().map(String::as_str).collect();
        for (bid, def) in &inp.after.bundles {
            if def.feeds.iter().any(|f| bundled.contains(f.feed.as_str())) {
                candidate_bundles.insert(bid.as_str());
            }
        }
    }
    (candidate_bundles, meta_changed_feeds)
}

fn compute_build_delta(
    tx: &Transaction<'_>,
    inp: BuildDeltaInput<'_>,
) -> CoreResult<(Option<BuildDelta>, BTreeMap<String, String>)> {
    let (candidate_bundles, meta_changed_feeds) = collect_candidate_bundles(&inp);
    let mut builds = Vec::new();
    let mut build_definitions = BTreeMap::new();
    let mut build_revisions = BTreeMap::new();
    for bundle_id in candidate_bundles {
        let def = &inp.after.bundles[bundle_id];
        let unchanged = inp.before.bundles.get(bundle_id).is_some_and(|old| {
            crate::compiler::spec::Spec::same_bundle_def(old, def)
                && (meta_changed_feeds.is_empty()
                    || !def
                        .feeds
                        .iter()
                        .any(|f| meta_changed_feeds.contains(f.feed.as_str())))
        });
        if unchanged {
            continue;
        }
        let spec = crate::compiler::spec::Spec::of(def, inp.after);
        builds.push(bundle_id.to_string());
        build_definitions.insert(bundle_id.to_string(), spec.def_hash);
        if inp.stamp_revisions {
            let tier_changed = def.purpose == crate::config::model::BundlePurpose::Block
                && inp
                    .before
                    .bundles
                    .get(bundle_id)
                    .is_none_or(|old| !crate::compiler::tier::same_proposal(old, def));
            if let Some((inc, seq)) =
                crate::compiler::store::record_config_change_with_tier(tx, bundle_id, tier_changed)
                    .map_err(|e| CoreError::Other(e.into()))?
            {
                build_revisions.insert(
                    bundle_id.to_string(),
                    crate::compiler::store::format_request_id(inc, seq),
                );
            }
        }
    }
    Ok((
        Some(BuildDelta {
            builds,
            build_definitions,
        }),
        build_revisions,
    ))
}

fn warnings_for(m: &Model, kind: EntityKind, id: &str) -> Vec<Issue> {
    validate::model_issues(m)
        .into_iter()
        .filter(|i| i.severity == Severity::Warning && i.entity == kind.as_str() && i.id == id)
        .collect()
}
