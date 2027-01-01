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
mod edge;
mod feed;
mod feed_provider;
mod forward_zone;
mod lookup_provider;
mod profile;
mod proxy;
mod sqs_queue;
mod trust_store;
mod upstream;
mod upstream_group;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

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

pub(crate) use bundle::revision as bundle_revision;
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
    /// Core itself.
    pub fn system() -> Self {
        Self {
            source: "system".into(),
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
    /// Lookup providers: **Clear cached verdicts on save**; only `Some(true)` clears them.
    pub clear_cached_verdicts: Option<bool>,
    /// The revision a read-modify-write was composed from (`View.revision`, or the entity's own
    /// `revision` for a kind without live defaults; [`Handler::revision`]). The save is
    /// refused (`409 intent_changed`) unless the entity still has it, so nothing written between
    /// that read and this save is lost.
    pub base_revision: Option<[u8; 16]>,
    /// Bundles (`web::trials`): take `trial_profile` from the body instead of keeping the stored
    /// value, so trial start persists and journals ownership together. Public bundle routes leave
    /// this `false`.
    pub set_trial_profile: bool,
    /// Profiles: the specific bundle revision an explicit trial action is ending. Direct
    /// profile changes can only retire the original generated definition.
    pub trial_end_revision: Option<[u8; 16]>,
    /// Multi-step atomic batch edits (`feeds::api::apply_provider_files`): what an intermediate
    /// feed deletion leaves to the caller, which does each once.
    /// - `retry_capacity_in`, so another provider cannot take a freed global slot before the
    ///   batch's own additions run.
    /// - Journaling the provider and the bundles it rewrites (`journal_batch`): each deletion
    ///   changes one name in a list, and the journal records the whole list.
    pub batch: bool,
    /// Feeds that read names with their subdomains may let those through where the change puts
    /// them ([`crate::feeds::attach`]); refused unless this names those feeds and places.
    pub accept_subdomains: crate::feeds::attach::Accept,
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
    /// What must now happen for the change to take effect: null where core did
    /// not work it out (a change that never reached the configuration).
    pub effects: Option<Effects>,
    /// The configuration revision the change was saved at ([`bump_revision`]), for its effects.
    #[serde(skip)]
    #[schemars(skip)]
    pub revision: Option<i64>,
    /// The configuration before and after the change, from its own transaction, for
    /// [`crate::edges::effects`].
    #[serde(skip)]
    #[schemars(skip)]
    pub models: Option<std::sync::Arc<(Model, Model)>>,
    /// What the change set off in core.db, in its own transaction.
    #[serde(skip)]
    #[schemars(skip)]
    pub set_off: Vec<SetOff>,
    /// Edges whose pending temporary-allow grants were refused or shortened by this change.
    #[serde(skip)]
    #[schemars(skip)]
    pub grant_edges: Vec<String>,
}

/// What a configuration change sets in motion (UI need A-3), so a page can follow exactly this
/// change and stop when it is done.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Effects {
    /// Bundles whose definition as the compiler reads it changed (members, their rule types
    /// and tiers, the action, the limits): each is built again before its edges get it.
    pub builds: Vec<String>,
    /// Edges whose configuration object changes: now, or once one of `builds` has a new head
    /// (the edge's config names that bundle).
    pub edges: Vec<String>,
    /// For each of `edges` whose configuration gets another id now, that id: the configuration
    /// that carries exactly this change.
    pub edge_configs: BTreeMap<String, String>,
    /// Edges core can't render a configuration for from the changed model, with the render
    /// failure (a synchronous lookup provider's module the edge doesn't report, say): the change
    /// doesn't reach them until that is fixed. Not among `edges`.
    pub blocked: BTreeMap<String, String>,
    /// The configuration revision the change was saved at (null for a preview): a configuration
    /// core rendered for an edge at this revision or later (`EdgeStatusView.config_revision`)
    /// holds the change, the id in `edge_configs` or a newer one.
    pub revision: Option<i64>,
    /// Nothing to deliver: no build, no edge and no blocked edge.
    pub none: bool,
}

/// A committed change without an [`Outcome`] (a settings write): the revision it was
/// saved at ([`bump_revision`]) and the configuration on both sides of it, for its effects ([`crate::edges::effects::committed`]).
#[derive(Clone, Debug)]
pub struct Committed {
    pub revision: i64,
    pub models: std::sync::Arc<(Model, Model)>,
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
    /// When the change is made.
    pub now: jiff::Timestamp,
    /// Whether the body of a bundle says which of Picket's entries are off.
    pub picket_off_given: bool,
    /// Picket's entries that the save of a bundle left out without switching them off.
    pub kept_entries: Vec<String>,
    /// What the save converted on the way in, reported to the UI as warnings.
    pub notes: Vec<String>,
}

impl Decode {
    pub fn path_id(&self) -> Option<&str> {
        self.path_id.as_deref()
    }
}

/// Other entities a change edits or deletes beside its own.
#[derive(Default)]
pub(crate) struct Cascade {
    /// Entities the change edited in the model, in order: written and journaled with it.
    pub rewritten: Vec<(EntityKind, String)>,
    /// Entities the change removed from the model, in order: deleted and journaled with it.
    pub deleted: Vec<(EntityKind, String)>,
}

/// The feeds a feed provider's save selected ([`Handler::after_journal`]).
#[derive(Default)]
pub(crate) struct Selected {
    pub added: Vec<String>,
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

    /// The revision of the entity as last read, for a save conditional on it
    /// ([`SaveOpts::base_revision`]): its definition's, which a read returns with it
    /// ([`EntityKind::returns_revision`]). A kind with live defaults has its intent in it too.
    fn revision(m: &Model, id: &str) -> Option<[u8; 16]> {
        m.entity_value(Self::KIND, id).map(|v| super::layers::digest(&v))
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

    /// Updates or retires other entities in `after` whose ownership depends on `id`. Runs after
    /// [`Self::store`] or [`Self::remove`] and before validation.
    fn cascade(_after: &mut Model, _id: &str, _opts: SaveOpts, _cascade: &mut Cascade) {}

    /// Writes the entity's rows.
    fn write(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()>;

    /// Writes a saved entity's rows and resets the run state the save changes.
    fn persist(
        tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        _before: &Model,
        after: &Model,
        id: &str,
        _set_off: &mut Vec<SetOff>,
    ) -> Result<()> {
        Self::write(tx, after, id)
    }

    /// Deletes the entity's rows and the state kept for it.
    fn delete_rows(tx: &Transaction<'_>, now: jiff::Timestamp, id: &str) -> Result<()>;

    /// Runs on a save after it is journaled: a feed provider's selected feeds.
    fn after_journal(
        _tx: &Transaction<'_>,
        _now: jiff::Timestamp,
        _m: &mut Model,
        _id: &str,
    ) -> CoreResult<Selected> {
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
            EntityKind::SqsQueue => {
                type $h = sqs_queue::SqsQueue;
                $body
            }
            EntityKind::TrustStore => {
                type $h = trust_store::TrustStore;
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
pub(crate) fn delete_rows(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    kind: EntityKind,
    id: &str,
) -> Result<()> {
    by_kind!(kind, H => H::delete_rows(tx, now, id), {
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
    now: jiff::Timestamp,
    before: &Model,
    after: &Model,
    id: &str,
) -> Result<Vec<SetOff>> {
    let mut set_off = Vec::new();
    feed_provider::FeedProvider::persist(tx, now, before, after, id, &mut set_off)?;
    Ok(set_off)
}

/// Forgets what the provider's module remembered of it and of its feeds: the next check is a full one.
pub(crate) fn check_in_full(tx: &Transaction<'_>, m: &Model, id: &str) -> Result<()> {
    feed_provider::check_in_full(tx, m, id)
}

/// Writes the rows of an entity another change edited ([`Cascade::rewritten`]).
fn write(tx: &Transaction<'_>, kind: EntityKind, m: &Model, id: &str) -> Result<()> {
    by_kind!(kind, H => H::write(tx, m, id), Ok(()))
}

pub(crate) fn invalid(msg: impl Into<String>) -> CoreError {
    CoreError::Invalid(msg.into())
}

/// A body as the kind's definition.
pub(crate) fn parse<T: DeserializeOwned>(kind: EntityKind, mut v: Value) -> CoreResult<T> {
    object(kind, &v)?;
    // Read-only: a body made from a read may carry it back.
    if kind.returns_revision()
        && let Some(o) = v.as_object_mut()
    {
        o.remove("revision");
    }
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
            validate::check_new_id(kind, "id", id)?;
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
    now: jiff::Timestamp,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    clear_cached_verdicts: Option<bool>,
) -> CoreResult<Outcome> {
    apply_with(
        tx,
        now,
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
    now: jiff::Timestamp,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
) -> CoreResult<Outcome> {
    apply_selected(tx, now, kind, op, actor, opts, &Default::default())
}

/// [`apply_with`] with the module catalogues core runs.
pub fn apply_selected(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    kind: EntityKind,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
) -> CoreResult<Outcome> {
    by_kind!(
        kind,
        H => apply_kind::<H>(tx, now, op, actor, opts, modules),
        Err(invalid("use the secrets or settings endpoints"))
    )
}

fn journal(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    kind: EntityKind,
    id: &str,
    diff: &Value,
) -> Result<()> {
    journal::record(tx, now, actor.ip.as_deref(), &actor.source, kind, id, diff)
}

pub(crate) fn journal_diff(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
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
    journal(tx, now, actor, kind, id, &diff)
}

/// Journals what a batch's feed deletions changed in their provider and in the bundles that held
/// the feeds ([`SaveOpts::batch`]).
pub(crate) fn journal_batch(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    actor: &Actor,
    before: &Model,
    after: &Model,
    provider: &str,
) -> Result<()> {
    for (id, bundle) in &after.bundles {
        if before.bundles.get(id) != Some(bundle) {
            journal_diff(tx, now, actor, before, after, EntityKind::Bundle, id)?;
        }
    }
    if before.feed_providers.get(provider) != after.feed_providers.get(provider) {
        journal_diff(tx, now, actor, before, after, EntityKind::FeedProvider, provider)?;
    }
    Ok(())
}

/// What the change journal records of one entity: its serialised form and, for a kind that
/// keeps an intent (decision record 0220), that intent as `intent`, so pinning a setting to its
/// current default, or unpinning it, is recorded although nothing that runs changes.
fn journal_value(m: &Model, kind: EntityKind, id: &str) -> Option<Value> {
    let mut v = m.entity_value(kind, id)?;
    let intent = match kind {
        EntityKind::Profile => m.profiles.get(id).map(super::profile_live::stored_of),
        EntityKind::Edge => m.edges.get(id).map(super::edge_live::stored_of),
        EntityKind::Feed => m.feeds.get(id).map(super::feed_live::stored_of_feed),
        EntityKind::FeedProvider => m.feed_providers.get(id).map(super::feed_live::stored_of_provider),
        EntityKind::LookupProvider => m.lookup_providers.get(id).map(super::live::stored_of),
        EntityKind::Upstream => m.upstreams.get(id).map(super::net_live::stored_of_upstream),
        EntityKind::UpstreamGroup => m.upstream_groups.get(id).map(super::net_live::stored_of_group),
        _ => None,
    };
    if let (Some(mut intent), Some(o)) = (intent, v.as_object_mut()) {
        // One that can't be read is kept as its text, where masking by field name (`journal`) finds
        // no field: a credential in it would show.
        if !intent.is_object() {
            intent = Value::String("<redacted>".into());
        }
        o.insert("intent".into(), intent);
    }
    Some(v)
}

/// Checks model-wide errors and any additional validation required by this kind of change.
fn validate_change<H: Handler>(
    tx: &Transaction<'_>,
    now: jiff::Timestamp,
    before: &Model,
    after: &Model,
    id: &str,
    saves: bool,
) -> CoreResult<()> {
    if saves && H::KIND == EntityKind::FeedProvider {
        crate::modules::plugins::check_save(tx, before, after, id)?;
    }
    if saves && H::KIND == EntityKind::LookupProvider {
        crate::modules::lookup_plugins::check_save(tx, before, after, id)?;
    }
    let mut errors = validate::change_errors(before, after, now);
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
    now: jiff::Timestamp,
    op: Op,
    actor: &Actor,
    opts: SaveOpts,
    modules: &crate::modules::Catalogues,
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
        now,
        picket_off_given: false,
        kept_entries: Vec::new(),
        notes: Vec::new(),
    };
    let id = match op {
        Op::Delete(id) => {
            check_delete::<H>(&before, &id)?;
            // What the UniFi integration names (#729): kept outside the model.
            crate::unifi::store::check_delete(tx, kind, &id, now)?;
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
    H::cascade(&mut after, &id, opts, &mut cascade);

    validate_change::<H>(tx, now, &before, &after, &id, saves)?;
    if saves {
        crate::feeds::attach::check(tx, &before, &after, opts.accept_subdomains)?;
    }

    // Storage, and what it sets off.
    let mut set_off = Vec::new();
    let mut grant_edges = Vec::new();
    if after.entity_value(kind, &id).is_none() {
        H::delete_rows(tx, now, &id)?;
    } else {
        H::persist(tx, now, &before, &after, &id, &mut set_off)?;
    }
    if kind == EntityKind::Profile {
        grant_edges = crate::edges::grants::recheck_pending_in(tx, &after, now)?;
    }
    for (k, other) in &cascade.rewritten {
        write(tx, *k, &after, other)?;
        if !opts.batch {
            journal_diff(tx, now, actor, &before, &after, *k, other)?;
        }
    }
    for (k, other) in &cascade.deleted {
        delete_rows(tx, now, *k, other)?;
        journal_diff(tx, now, actor, &before, &after, *k, other)?;
    }
    journal_diff(tx, now, actor, &before, &after, kind, &id)?;
    let entity = after.entity_value(kind, &id);
    let selected = if saves {
        H::after_journal(tx, now, &mut after, &id)?
    } else {
        Selected::default()
    };
    // A change that left fewer feeds makes room for files skipped for lack of it, unless an
    // atomic multi-step batch deferred the retry until after its own additions complete.
    let retried = if opts.batch {
        Vec::new()
    } else {
        crate::feeds::select::retry_capacity_in(tx, now, &mut after, before.count(EntityKind::Feed))
            .map_err(CoreError::Other)?
    };
    for feed in selected.added.iter().chain(&retried) {
        set_off.push(SetOff::FeedSource(feed.clone()));
        set_off.push(SetOff::FeedEpoch(feed.clone()));
    }

    let mut warnings = warnings_for(&after, kind, &id, now);
    warnings.extend(validate::moved_secrets(&before, &after, kind, &id));
    warnings.extend(cx.notes.into_iter().map(|n| Issue {
        severity: Severity::Warning,
        entity: kind.as_str().into(),
        id: id.clone(),
        field: Some("config".into()),
        code: "converted".into(),
        message: n,
    }));
    warnings.extend(cx.kept_entries.into_iter().map(|f| Issue {
        severity: Severity::Warning,
        entity: kind.as_str().into(),
        id: id.clone(),
        field: Some("feeds".into()),
        code: "picket_entry_kept".into(),
        message: format!(
            "\u{201c}{f}\u{201d} stays: it is one of Picket's defaults, which is switched off, not left out (picket_off)"
        ),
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
        effects: None,
        revision: Some(bump_revision(tx)?),
        models: None,
        set_off,
        grant_edges,
    })
}

/// Moves the configuration revision on (`config_revision`), in the change's transaction; returns
/// the new one.
pub(crate) fn bump_revision(tx: &Transaction<'_>) -> Result<i64> {
    Ok(tx.query_row(
        "INSERT INTO config_revision(id, revision) VALUES (1, 1)
         ON CONFLICT(id) DO UPDATE SET revision = revision + 1 RETURNING revision",
        [],
        |r| r.get(0),
    )?)
}

/// The configuration revision (0 before the first saved change).
pub fn revision(c: &rusqlite::Connection) -> rusqlite::Result<i64> {
    c.query_row(
        "SELECT coalesce((SELECT revision FROM config_revision WHERE id = 1), 0)",
        [],
        |r| r.get(0),
    )
}

fn warnings_for(m: &Model, kind: EntityKind, id: &str, now: jiff::Timestamp) -> Vec<Issue> {
    validate::model_issues(m, now)
        .into_iter()
        .filter(|i| i.severity == Severity::Warning && i.entity == kind.as_str() && i.id == id)
        .collect()
}
