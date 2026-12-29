//! Publishing what core asks each edge to run (core.md §4, api.md §2, §4; edge.md §13;
//! storage.md §4; decision record 0131).
//!
//! An edge is served a **manifest** (`configs/<fp>.json`) naming what travels in separate
//! channels: its config (its policy, `configs/<fp>/<id>.json`), its secrets envelope
//! (`secrets/<fp>/<id>.json`), its targets (bundle and verdict-set heads, the release offer) and
//! its requests. Each changes on its own: a rotated secret is a new envelope under the same
//! config, a flush a new manifest naming the same config, so an edge applies each apart (#154).
//!
//! - **Rendering:** [`Publisher::render`] renders every edge's config and manifest from the
//!   model, the settings, the release offer, the bundle and verdict-set heads core names, the
//!   edge's requests, what each secret's source says and core's addresses
//!   ([`crate::edges::render()`]). It runs, debounced, after every trigger
//!   ([`Publisher::trigger`]: a configuration commit, a secret set, a request, a release
//!   registration, a hello that changes the release offer or the edge's key, a new head) and
//!   every minute as a safety net (core's addresses, heads published by other modules, a secret
//!   source outside core). Renders are serialised. An edge's unexpected input or render failure
//!   does not discard other edges' publications; the pass still reports an error for retry.
//! - **Sealing:** the envelope holds the values of the secrets the config references, sealed to
//!   the key the edge reported over its authenticated session ([`picket_api::envelope`]). It is
//!   sealed again only when what it must hold changes (a revision, a name, the edge's key); while
//!   a source can't answer for a secret the envelope holds, the envelope stays as it is, so the
//!   edge keeps a value that still works. No key reported yet: no envelope, never a value in the
//!   clear (the edge shows the secrets as waiting).
//! - **Publishing:** a manifest whose id (the BLAKE3 of its canonical bytes) changed is stored
//!   in `edge_manifests`, with the config (`edge_configs`) and envelope (`edge_envelopes`) it
//!   names stored as served, and the versions it names in `edge_named` (when core first named
//!   each there, for `convergence_lag_s`), all in one writer transaction; right after that
//!   commit, inside the writer, the in-memory copy the edge port serves is swapped and the edge's
//!   session is told `changed {etag}`. So what is served, what is stored and what is announced
//!   follow one another in commit order, and a restart serves the same bytes
//!   ([`Publisher::restore`]).
//! - **Holding back:** an edge keeps the config it has when a bundle in the scope of a lookup before
//!   answering has no build yet, or when the newer config doesn't fit its memory
//!   budgets (its secrets, release offer and requests still go out, under the config it keeps),
//!   and the last working policy when a module is missing, an object is too large or sealing
//!   fails. A [`Decision`] records why and carries any separate update. The decision is kept with
//!   the manifest served, under the same lock: a publication swaps both in one step, after its
//!   commit. A hold can change just the decision. The UI's configuration view reads both
//!   together ([`Publisher::served`]), so it shows what is served with the reason that goes with
//!   it (#177; decision record 0130).
//! - **Requests that stopped applying** (a flush of a provider the edge no longer runs, an
//!   update to a release no longer offered) are retired in the same render, whether or not the
//!   manifest changed, so none stays pending for ever (#154).
//! - **Pins:** when the edge port serves an edge its manifest, core pins the config, the heads,
//!   the verdict sets, envelope and release it names before sending the bytes. A release-only
//!   response can supersede earlier offers without lifting any policy pins ([`end_pins`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use picket_api::EdgeConfig;
use picket_api::edge_config::{InstallNow, Manifest, ReleaseOffer, RevokedAllows, SecretsRef};
use picket_api::reason::Reason;
use picket_api::session::Have;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::Notify;

use crate::alerts::names;
use crate::compiler::budget::Hold;
use crate::config::sources::Read;
use crate::edges::render::{
    EdgeRunning, EdgeState, RenderError, Rendered, Targets, keep, manifest_bytes, render,
};
use crate::error::{CoreError, CoreResult};
use crate::state::{AppState, SharedState};

/// How long renders wait for more triggers before they run.
pub const DEBOUNCE: Duration = Duration::from_millis(300);
/// Every edge is re-rendered at least this often.
pub const RENDER_EVERY: Duration = Duration::from_secs(60);
/// How long after a failed render before retrying (background loop and on-demand fetch).
pub const RETRY_AFTER: Duration = Duration::from_secs(5);
/// Edges named in the dirty set before it becomes "all" (README §2, Bounded).
const MAX_DIRTY: usize = 4096;
/// Keep policy pins for this many recent serves per edge, even without a `have` report.
pub const MAX_PINNED_SERVES: i64 = 64;

/// A sealed secrets envelope (`secrets/<fp>/<id>.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// BLAKE3 of `bytes`: the envelope's version.
    pub id: String,
    /// The id of the edge key it is sealed to.
    pub key: String,
    /// Name → revision of each value it holds (readable without the key).
    pub revisions: BTreeMap<String, String>,
    pub bytes: Bytes,
}

/// What core serves an edge now: its manifest, the config it names and its secrets envelope.
#[derive(Clone, Debug)]
pub struct Published {
    pub edge: String,
    /// BLAKE3 of `bytes`: the manifest's id and the ETag of `configs/<fp>.json`.
    pub id: String,
    /// The manifest's canonical bytes.
    pub bytes: Bytes,
    /// When core published this manifest (`edge_manifests.published_at`).
    pub published_at: String,
    pub manifest: Manifest,
    /// The config's id: the BLAKE3 of `config_bytes`, what the edge reports in `versions.config`.
    pub config_id: String,
    /// The config's canonical bytes, served as `configs/<fp>/<id>.json` and stored as they are.
    pub config_bytes: Bytes,
    /// When core first published the config (`edge_configs.published_at`).
    pub config_published_at: String,
    /// The configuration revision ([`crate::config::store::revision`]) core last rendered the
    /// config at: it holds every change saved at that revision or before. `None` until core
    /// rendered it since it started; it doesn't move while a newer config is held back.
    pub config_revision: Option<i64>,
    pub config: Arc<EdgeConfig>,
    /// The envelope the manifest names: `None` when the config needs no secret, or the edge
    /// hasn't reported its key yet.
    pub envelope: Option<Arc<Sealed>>,
    /// Name → revision of each secret the config references that has a value now: what the
    /// envelope holds once it is current.
    pub wanted_secrets: BTreeMap<String, String>,
    /// The config needs secrets but no envelope can be sealed: the edge hasn't reported its key.
    pub waiting_for_key: bool,
    pub missing_heads: Vec<String>,
    pub missing_verdict_sets: Vec<String>,
    pub missing_secrets: Vec<String>,
    pub unavailable_secrets: Vec<String>,
    /// Trial bundles that were built but omitted from this edge because they exceeded its
    /// remaining bundle memory or overlay budget.
    pub omitted_trials: Vec<String>,
}

impl Published {
    /// What it names, as `(kind, target, id)`: the config, each bundle head, each verdict set
    /// and the envelope (the pins and `edge_named` rows).
    pub fn named(&self) -> Vec<(&'static str, String, String)> {
        let mut v = vec![("config", String::new(), self.config_id.clone())];
        v.extend(
            self.manifest
                .bundles
                .iter()
                .map(|(b, h)| ("bundle", b.clone(), h.clone())),
        );
        v.extend(
            self.manifest
                .verdict_sets
                .iter()
                .map(|(p, h)| ("verdict_set", p.clone(), h.clone())),
        );
        if let Some(e) = &self.envelope {
            v.push(("secrets", String::new(), e.id.clone()));
        }
        v
    }

    /// The targets it names (a held config keeps them).
    pub fn targets(&self) -> Targets {
        Targets {
            bundles: self.manifest.bundles.clone(),
            verdict_sets: self.manifest.verdict_sets.clone(),
            missing_heads: self.missing_heads.clone(),
            missing_verdict_sets: self.missing_verdict_sets.clone(),
        }
    }

    fn compatible(&self, reported: Option<&[String]>) -> bool {
        self.config
            .lookup_providers
            .values()
            .all(|p| super::render::supports_lookup(reported, &p.module))
    }

    /// A replacement edge may need to fetch the previous policy from scratch.
    /// Keep its exact targets and sealed envelope when updating the manifest, dropping the
    /// envelope when `config` no longer references any secret (e.g. after removing a replaced
    /// UniFi controller).
    fn with_manifest(
        &self,
        mut manifest: Manifest,
        decision: Decision,
        config: EdgeConfig,
    ) -> Option<Candidate> {
        let keep_secrets = super::render::config_has_secrets(&config);
        if !keep_secrets {
            manifest.secrets = None;
        }
        let config_bytes = picket_api::ids::canonical_json(&serde_json::to_value(&config).ok()?);
        picket_api::edge_limits::check_object(&config_bytes).ok()?;
        manifest.config = picket_api::ids::object_id(&config_bytes);
        let (manifest_bytes, manifest_id) = manifest_bytes(&manifest).ok()?;
        picket_api::edge_limits::check_object(&manifest_bytes).ok()?;
        Some(Candidate {
            edge: self.edge.clone(),
            r: Rendered {
                config,
                config_bytes,
                config_id: manifest.config.clone(),
                manifest,
                secrets: if keep_secrets {
                    self.wanted_secrets.clone()
                } else {
                    BTreeMap::new()
                },
                missing_heads: self.missing_heads.clone(),
                missing_verdict_sets: self.missing_verdict_sets.clone(),
                missing_secrets: if keep_secrets {
                    self.missing_secrets.clone()
                } else {
                    Vec::new()
                },
                unavailable_secrets: if keep_secrets {
                    self.unavailable_secrets.clone()
                } else {
                    Vec::new()
                },
                retire: Vec::new(),
            },
            manifest_bytes,
            manifest_id,
            envelope: keep_secrets.then(|| self.envelope.clone()).flatten(),
            waiting_for_key: keep_secrets && self.waiting_for_key,
            config_revision: self.config_revision,
            omitted_trials: self.omitted_trials.clone(),
            decision,
        })
    }
}

/// An edge's secrets key as core stores it (`edge_keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeKey {
    pub id: String,
    pub public: picket_api::envelope::PublicKey,
}

/// What becomes of an edge's envelope in a render.
#[derive(Debug, PartialEq, Eq)]
enum EnvelopePlan {
    /// The config needs no secret (or none whose source answers and none the edge holds).
    None,
    /// The config needs secrets and the edge hasn't reported its key.
    WaitingForKey,
    /// The current envelope stays: it holds what is wanted, or a source can't answer for a
    /// secret it holds (the edge keeps the value it has).
    Keep,
    /// A new envelope with the wanted values.
    Seal,
}

/// Decides the envelope for `r` (module docs, Sealing).
fn plan_envelope(r: &Rendered, key: Option<&EdgeKey>, current: Option<&Sealed>) -> EnvelopePlan {
    if r.secrets.is_empty() && r.unavailable_secrets.is_empty() {
        return EnvelopePlan::None;
    }
    let Some(key) = key else {
        return EnvelopePlan::WaitingForKey;
    };
    if let Some(cur) = current {
        // A source can't answer for a value the edge holds: core can't seal that value again
        // (it has only the sealed copy), so the current envelope stays, even when the edge's
        // key changed since. The edge opens it with its previous key (`secrets.key.previous`)
        // until the source answers and core seals a new one.
        let holds_unanswered = r
            .unavailable_secrets
            .iter()
            .any(|n| cur.revisions.contains_key(n));
        if holds_unanswered || (cur.key == key.id && cur.revisions == r.secrets) {
            return EnvelopePlan::Keep;
        }
    }
    if r.secrets.is_empty() {
        EnvelopePlan::None
    } else {
        EnvelopePlan::Seal
    }
}

/// A render's outcome for one edge, ready to compare with what is served and to publish.
struct Candidate {
    edge: String,
    r: Rendered,
    manifest_bytes: Vec<u8>,
    manifest_id: String,
    envelope: Option<Arc<Sealed>>,
    waiting_for_key: bool,
    /// The configuration revision its config holds ([`Published::config_revision`]).
    config_revision: Option<i64>,
    /// Trial bundles omitted from this edge because they exceeded remaining memory or overlay budget.
    omitted_trials: Vec<String>,
    /// Swapped in with the manifest, after the commit ([`Served`]).
    decision: Decision,
}

/// Why core keeps serving an edge an older config (or manifest) than the one it would render now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(rename = "EdgeConfigHeld")]
pub struct Held {
    pub reason: HeldReason,
    /// The reason in words.
    pub message: Reason,
}

/// Most lists that a held message names.
pub(crate) const MAX_NAMED: usize = 5;

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "EdgeConfigHeldReason")]
pub enum HeldReason {
    /// A bundle new to the edge doesn't fit its memory budgets, the budgets were lowered below
    /// what it runs, or the verdict sets its lookup providers need are larger than its whole
    /// bundle budget on their own.
    OverBudget,
    /// The scope of a lookup that profiles make before they answer names a bundle with no published
    /// build yet. The edge couldn't tell which names the lookup's provider may see.
    UnbuiltBundle,
    /// The edge needs a supported release before core can send it new policy.
    UnsupportedRelease,
    /// A synchronous lookup provider needs a module the edge doesn't report.
    MissingModule,
    /// The config, its manifest or its secrets envelope would be larger than an edge accepts
    /// (`picket_api::edge_limits`, `picket_api::envelope`).
    TooLarge,
    /// Core can't encrypt the secrets the config needs to the key the edge reported.
    CannotSeal,
}

/// A bundle an edge's budgets keep on an older version, or out of its configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KeptBundle {
    pub bundle: String,
    /// The version the edge keeps; none while the bundle is kept out.
    pub kept: Option<String>,
    /// The version core would name if it fitted.
    pub wanted: String,
}

/// A held render can change the update without publishing a policy. An explicit
/// null config leaves the edge's current policy and its pins alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateOnly {
    pub release: Option<ReleaseOffer>,
    pub(crate) id: String,
    pub(crate) bytes: Bytes,
}

/// The manifest response selected for an edge, shared between delivery and preview.
pub(crate) enum SelectedResponse {
    /// Core serves the full manifest and policy.
    Policy(Arc<Published>),
    /// Core serves an update-only response (`config: null`), keeping any stored policy separate.
    UpdateOnly {
        update: Box<UpdateOnly>,
        retained: Option<Arc<Published>>,
    },
    /// Core has no response to serve yet for this registration.
    None,
}

/// Read-only preview of what core would serve an edge now, paired with its hold decision.
pub(crate) struct ResponsePreview {
    pub response: SelectedResponse,
    pub decision: Decision,
}

impl UpdateOnly {
    fn new(
        release: Option<ReleaseOffer>,
        install: Option<&InstallNow>,
        revokes: Option<&RevokedAllows>,
    ) -> Self {
        let mut requests = serde_json::json!({"install_now": install});
        if let Some(list) = revokes.filter(|r| !r.allows.is_empty()) {
            requests["revoked_allows"] = serde_json::json!(list);
        }
        let bytes = picket_api::ids::canonical_json(&serde_json::json!({
            "config": null,
            "release": release,
            "requests": requests,
        }));
        Self {
            id: picket_api::ids::object_id(&bytes),
            bytes: bytes.into(),
            release,
        }
    }
}

/// The publisher's last decision for one edge, from its latest render of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// The registration used to decide the offer and any policy hold.
    fingerprint: String,
    /// Set while core keeps serving the edge an older config.
    pub held: Option<Held>,
    /// Bundles its budgets keep on an older version or out (bundles.md §2 Budget).
    pub kept: Vec<KeptBundle>,
    pub(crate) update: Option<UpdateOnly>,
}

/// A held message with the names of its resources as they are now, or their IDs where they can't be read.
pub(crate) async fn named(db: &crate::db::Db, message: Reason) -> Reason {
    let r = message.clone();
    let read = db.read(move |c| Ok::<_, CoreError>(names::held(Some(c), &r)));
    let text = read.await.unwrap_or_else(|e| {
        tracing::warn!("reading the names for a held configuration: {e}");
        names::held(None, &message)
    });
    text.into()
}

impl Held {
    /// Why an edge keeps its policy when the new one failed to render with `e`. Returns none
    /// for an error that stops the render instead.
    fn of_render(e: &RenderError) -> Option<Self> {
        match e {
            RenderError::MissingModule { module, provider, .. } => Some(Held {
                reason: HeldReason::MissingModule,
                message: Reason::from(format!(
                    "The edge doesn't report lookup module {module}, which synchronous provider "
                ))
                .lookup_provider(provider)
                .text(" needs, so core holds the new configuration back"),
            }),
            // Validation leaves room for what is added at publish time; past it the edge would
            // refuse the whole object (#172).
            RenderError::TooLarge { reason, .. } => Some(Held {
                reason: HeldReason::TooLarge,
                message: format!(
                    "The new configuration is larger than an edge accepts ({reason}), so core holds it back"
                )
                .into(),
            }),
            RenderError::CannotSeal { reason, .. } => Some(Held {
                reason: HeldReason::CannotSeal,
                message: format!(
                    "Core can't encrypt the new configuration's secrets for this edge ({reason}), so it holds it back"
                )
                .into(),
            }),
            RenderError::UnknownEdge(_) | RenderError::Serialize(_) => None,
        }
    }
}

impl Decision {
    /// The decision for an edge by its bundles: its budgets', and else whether a lookup scope waits for a
    /// first build.
    fn of_bundles(
        model: &crate::config::Model,
        def: &crate::config::model::EdgeDef,
        current: Option<&Published>,
        resolved: &crate::compiler::budget::Resolved,
        heads: &BTreeMap<String, String>,
    ) -> Self {
        let mut decision = Self::of_budget(&def.key, current.is_some(), resolved);
        if decision.held.is_none() {
            decision.held = current.and_then(|p| unbuilt_held(model, heads, p));
        }
        decision
    }

    /// The budgets' decision for an edge. While it holds, an edge core serves keeps its config
    /// and targets, and its secrets, release offer and requests still go out (decision record
    /// 0131); an edge core serves nothing yet waits for its first manifest.
    fn of_budget(fingerprint: &str, has_current: bool, r: &crate::compiler::budget::Resolved) -> Self {
        let still = if has_current {
            " Secrets and requests still go out."
        } else {
            ""
        };
        let serving = if has_current {
            "Core keeps serving the current configuration, and other changes wait."
        } else {
            "The first configuration is waiting."
        };
        let message: Option<Reason> = match (r.verdict_directory_hold, r.hold.as_ref()) {
            (Some(bytes), _) => Some(format!(
                "The verdict sets this edge's lookup providers need take {} MiB of memory, more than its whole bundle budget of {} MiB. {} In the gateway's Settings, under Memory, raise Bundles (MiB) to at least {}.{still}",
                bytes.div_ceil(MIB),
                r.budget / MIB,
                serving,
                bytes.div_ceil(MIB)
            ).into()),
            (None, Some(Hold::VerdictSets)) => Some(format!(
                "The overlays of the verdict sets this edge's lookup providers need take {} of {} available bytes, more than its whole overlay budget. {serving} Core rebuilds the sets without overlays; if this stays, raise Changes since build (MiB) in the gateway's Settings, under Memory.{still}",
                r.sets_overlay, r.overlay_budget
            ).into()),
            (None, Some(Hold::Bundle(b))) if has_current => Some(Reason::from("Bundle ").bundle(b).text(format!(
                " doesn't fit the edge's memory budgets. Core keeps serving the current configuration while other changes to it wait. The bundles need {} of {} available bytes and the overlays need {} of {}.{still}",
                r.total, r.budget, r.overlay, r.overlay_budget
            ))),
            (None, Some(Hold::Bundle(b))) => Some(Reason::from("Bundle ").bundle(b).text(format!(
                " doesn't fit the edge's memory budgets. The first configuration is waiting. The bundles need {} of {} available bytes and the overlays need {} of {}.",
                r.total, r.budget, r.overlay, r.overlay_budget
            ))),
            _ => None,
        };
        let held = message.map(|message| Held {
            reason: HeldReason::OverBudget,
            message,
        });
        let kept = r
            .kept
            .iter()
            .map(|(bundle, kept, wanted)| KeptBundle {
                bundle: bundle.clone(),
                kept: (!kept.is_empty()).then(|| kept.clone()),
                wanted: wanted.clone(),
            })
            .collect();
        Decision {
            fingerprint: fingerprint.to_owned(),
            held,
            kept,
            update: None,
        }
    }
}

/// The manifest core serves each edge, and the publisher's [`Decision`] that explains it. Both
/// change under this one lock: a publication swaps an edge's manifest and its decision in the
/// same step, and a hold or an unchanged manifest records only the decision. So a reader
/// ([`Publisher::served`]) never pairs one render's manifest with another render's decision
/// (#177).
#[derive(Debug, Default)]
struct Served {
    objects: HashMap<String, Arc<Published>>,
    decisions: HashMap<String, Decision>,
    /// On-demand render backoff per edge after a failed refresh: `(fingerprint, retry_at)`.
    refresh_failures: HashMap<String, (String, tokio::time::Instant)>,
}

enum CachedDecision {
    Ready(Option<Arc<Published>>, Box<Decision>),
    Backoff,
    Miss,
}

#[derive(Debug, Default)]
enum Dirty {
    #[default]
    None,
    Some(BTreeSet<String>),
    All,
}

/// What waits for a render and whether one runs, under one lock so [`Publisher::idle`] never
/// pairs an empty dirty set with a render that is about to re-mark its edges for a retry.
#[derive(Debug, Default)]
struct RenderState {
    dirty: Dirty,
    /// Set when the loop takes the dirty set, cleared once that render ended (after a failed
    /// render re-marked its edges).
    rendering: bool,
}

impl RenderState {
    /// Marks `edge` (every edge with `None`) for the next render.
    fn mark(&mut self, edge: Option<&str>) {
        self.dirty = match (std::mem::take(&mut self.dirty), edge) {
            (Dirty::All, _) | (_, None) => Dirty::All,
            (Dirty::None, Some(e)) => Dirty::Some(BTreeSet::from([e.to_string()])),
            (Dirty::Some(mut s), Some(e)) => {
                s.insert(e.to_string());
                if s.len() > MAX_DIRTY {
                    Dirty::All
                } else {
                    Dirty::Some(s)
                }
            }
        };
    }
}

/// Renders, stores and announces what each edge runs.
pub struct Publisher {
    /// What each edge is served, and why ([`Served`]).
    current: Arc<Mutex<Served>>,
    state: Mutex<RenderState>,
    wake: Notify,
    render_lock: tokio::sync::Mutex<()>,
    served_seq: AtomicI64,
    last_pinned: Mutex<HashMap<String, (String, i64)>>,
    debounce: Duration,
    /// Bumped when edges are marked and when a render ends ([`Publisher::activity`]).
    activity: tokio::sync::watch::Sender<u64>,
}

impl Default for Publisher {
    fn default() -> Self {
        Self::new(DEBOUNCE)
    }
}

impl Publisher {
    pub fn new(debounce: Duration) -> Self {
        Self {
            current: Default::default(),
            state: Mutex::new(RenderState::default()),
            wake: Notify::new(),
            render_lock: tokio::sync::Mutex::new(()),
            served_seq: AtomicI64::new(0),
            last_pinned: Default::default(),
            debounce,
            activity: tokio::sync::watch::Sender::new(0),
        }
    }

    /// True when no edge waits for a render and none runs (tests: a manifest a build's
    /// publication asks for has been rendered and announced).
    pub fn idle(&self) -> bool {
        self.state
            .lock()
            .map(|s| matches!(s.dirty, Dirty::None) && !s.rendering)
            .unwrap_or(true)
    }

    /// Changes whenever what [`Publisher::idle`] reports may have changed.
    pub fn activity(&self) -> tokio::sync::watch::Receiver<u64> {
        self.activity.subscribe()
    }

    /// Asks for `edge`'s manifest (or every edge's, with `None`) to be re-rendered soon.
    pub fn trigger(&self, edge: Option<&str>) {
        self.mark(edge);
        self.wake.notify_one();
    }

    /// Marks `edge` (every edge with `None`) for the next render without waking the loop: for
    /// the loop itself, which renders next anyway. Waking itself would leave a stored permit, so
    /// its next wait would return at once for an empty turn (README §2 Bounded).
    fn mark(&self, edge: Option<&str>) {
        if let Ok(mut s) = self.state.lock() {
            s.mark(edge);
        }
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Takes the dirty set for a render, marking one as running when it isn't empty.
    fn take_dirty(&self) -> Dirty {
        self.state
            .lock()
            .map(|mut s| {
                let taken = std::mem::take(&mut s.dirty);
                s.rendering = !matches!(taken, Dirty::None);
                taken
            })
            .unwrap_or_default()
    }

    /// Ends the running render. A failed one (`retry`) re-marks its edges (every edge with
    /// `Some(None)`) under the lock that clears `rendering`, and wakes the loop.
    fn finish_render(&self, retry: Option<Option<BTreeSet<String>>>) {
        if let Ok(mut s) = self.state.lock() {
            match &retry {
                None => {}
                Some(None) => s.mark(None),
                Some(Some(edges)) => edges.iter().for_each(|e| s.mark(Some(e))),
            }
            s.rendering = false;
        }
        if retry.is_some() {
            self.wake.notify_one();
        }
        self.activity.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// What core serves `edge` now.
    pub fn current(&self, edge: &str) -> Option<Arc<Published>> {
        self.current.lock().ok()?.objects.get(edge).cloned()
    }

    /// The manifest core serves `edge` now ([`Publisher::current`]) and why, read together under
    /// one lock ([`Served`]): from the publisher's latest render of the edge, whether a newer
    /// config is held back, and the bundles its budgets keep back.
    pub fn served(&self, edge: &str) -> (Option<Arc<Published>>, Decision) {
        match self.current.lock() {
            Ok(s) => (
                s.objects.get(edge).cloned(),
                s.decisions.get(edge).cloned().unwrap_or_default(),
            ),
            Err(_) => (None, Decision::default()),
        }
    }

    /// A key replacement can precede the debounced render that clears the
    /// previous device's withdrawal or architecture-specific offer.
    pub(crate) fn served_for(
        &self,
        edge: &str,
        fingerprint: &str,
    ) -> Option<(Option<Arc<Published>>, Decision)> {
        let (policy, decision) = self.served(edge);
        (decision.fingerprint == fingerprint).then_some((policy, decision))
    }

    fn decision_for(&self, edge: &str, fingerprint: &str, now: tokio::time::Instant) -> CachedDecision {
        let Ok(s) = self.current.lock() else {
            return CachedDecision::Miss;
        };
        if let Some(decision) = s.decisions.get(edge)
            && decision.fingerprint == fingerprint
        {
            return CachedDecision::Ready(s.objects.get(edge).cloned(), Box::new(decision.clone()));
        }
        if let Some((fp, retry_at)) = s.refresh_failures.get(edge)
            && fp == fingerprint
            && now < *retry_at
        {
            return CachedDecision::Backoff;
        }
        CachedDecision::Miss
    }

    fn record_refresh_failure(&self, edge: &str, fingerprint: &str, now: tokio::time::Instant) {
        if let Ok(mut s) = self.current.lock() {
            s.refresh_failures
                .insert(edge.to_owned(), (fingerprint.to_owned(), now + RETRY_AFTER));
        }
    }

    /// Pair the update with the last usable policy when possible. Otherwise
    /// publish just the update and leave the stored policy intact.
    fn hold(
        &self,
        state: &AppState,
        target: (&crate::config::Model, &crate::config::model::EdgeDef, &EdgeState),
        current: Option<&Published>,
        mut decision: Decision,
        retire: &mut Vec<(String, super::render::Retire)>,
    ) -> Option<Candidate> {
        let (model, def, es) = target;
        let edge = &def.id;
        let (release, install, obsolete) = super::render::release_channel(def, es);
        retire.extend(obsolete.map(|r| (edge.clone(), r)));
        let revokes = es
            .requests
            .revoked_allows
            .as_ref()
            .filter(|r| !r.allows.is_empty());
        let mut current = current.filter(|p| p.compatible(es.lookup_modules.as_deref()));
        if let Some(p) = current {
            let mut manifest = p.manifest.clone();
            manifest.release.clone_from(&release);
            manifest.requests.install_now.clone_from(&install);
            manifest.requests.revoked_allows = revokes.cloned();
            manifest.requests.flush_dns.clone_from(&es.requests.flush_dns);
            // Only for the providers the held config runs: the edge has no cache of any other.
            manifest.requests.flush_lookups = es
                .requests
                .flush_lookups
                .iter()
                .filter(|(provider, _)| p.config.lookup_providers.contains_key(*provider))
                .map(|(provider, id)| (provider.clone(), id.clone()))
                .collect();
            // Core judged each new grant by this config too (`grants::HeldPolicy`).
            manifest
                .requests
                .granted_allows
                .clone_from(&es.requests.granted_allows);
            // The UniFi lease and writes don't wait for the held config (#729): a lease that
            // isn't renewed expires on the edge. The lease is the one `unifi::held_lease` chose.
            manifest.assignment.clone_from(&es.requests.assignment);
            manifest
                .requests
                .controller_writes
                .clone_from(&es.requests.controller_writes);
            manifest
                .requests
                .controller_refresh
                .clone_from(&es.requests.controller_refresh);
            manifest
                .requests
                .controller_authority
                .clone_from(&es.requests.controller_authority);
            manifest
                .requests
                .controller_nat
                .clone_from(&es.requests.controller_nat);
            manifest
                .requests
                .controller_nat_rules
                .clone_from(&es.requests.controller_nat_rules);
            manifest.guard_release.clone_from(&es.guard_release);
            manifest
                .requests
                .ap_guard_targets
                .clone_from(&es.requests.ap_guard_targets);
            let mut config = (*p.config).clone();
            let mut config_changed = super::render::withdraw_networks(&mut config, es);
            config_changed |= super::render::follow_core(&model.settings, &mut config, es);
            config_changed |= super::render::withdraw_ended_trials(model, &mut config, &mut manifest.bundles);
            config_changed |= super::render::clear_lookups(model, &mut config, &mut manifest.verdict_sets);
            // A held config cannot keep polling a replaced or removed controller while Core
            // rejects its uploads under the new generation. The same one follows its address.
            if let Some(held_c) = &mut config.unifi.controller {
                match es.unifi_controller.as_ref().filter(|now| {
                    held_c.generation == now.generation && super::render::same_credentials(held_c, now)
                }) {
                    Some(now) if held_c.url == now.url => {}
                    Some(now) => {
                        held_c.url.clone_from(&now.url);
                        config_changed = true;
                    }
                    None => {
                        config.unifi.controller = None;
                        config_changed = true;
                    }
                }
            }
            if config_changed || manifest != p.manifest {
                if let Some(c) = p.with_manifest(manifest, decision.clone(), config) {
                    return Some(c);
                }
                // The new requests no longer fit alongside the cached policy.
                current = None;
            }
        }
        if current.is_none() {
            decision.update = Some(UpdateOnly::new(release, install.as_ref(), revokes));
        }
        if let Ok(mut cur) = self.current.lock() {
            let old = cur.decisions.get(edge).and_then(|d| d.update.as_ref());
            let next = decision.update.as_ref();
            if old != next
                && let Some(id) = next.map(|u| &u.id).or_else(|| current.map(|p| &p.id))
            {
                state.edges.hub.notify_changed(edge, id);
            }
            cur.decisions.insert(edge.clone(), decision);
            cur.refresh_failures.remove(edge);
        }
        None
    }

    /// Loads what each edge was last given from durable storage (README §2 Restarts; bundles.md
    /// §2 Budget; core.md §4): its newest manifest (`edge_manifests`) with the config and
    /// envelope it names, exactly as served, never rebuilt from secret values. Call at start
    /// before the first render, so the budgets resolve against what each edge runs: an edge kept
    /// on a bundle's older head stays on it, a held config stays held, and an envelope whose
    /// secrets are unchanged is served again as it is. An edge whose stored objects are
    /// incomplete is left out and gets a new manifest from the first render. Returns how many
    /// edges were restored.
    pub async fn restore(&self, state: &SharedState) -> CoreResult<usize> {
        let model = state.config.model().await?;
        let edges: Vec<String> = model.edges.keys().cloned().collect();
        let restored: Vec<Published> = state
            .db
            .read(move |c| {
                let mut out = Vec::new();
                for e in &edges {
                    match load_published(c, e) {
                        Ok(Some(p)) => out.push(p),
                        Ok(None) => {}
                        Err(why) => {
                            tracing::warn!(edge = %e, why, "a stored edge manifest can't be served again; the edge gets a new one");
                        }
                    }
                }
                Ok::<_, CoreError>(out)
            })
            .await?;
        let n = restored.len();
        // The Chrome version core last published, until it reads the current one again, so a
        // restart serves the same configs.
        if let Some(major) = restored.iter().map(|p| p.config.chrome_major).max() {
            picket_provider_sdk::user_agent::set_chrome_major(major);
        }
        if let Ok(mut cur) = self.current.lock() {
            for p in restored {
                cur.objects.insert(p.edge.clone(), Arc::new(p));
            }
        }
        Ok(n)
    }

    /// Reads where `served_seq` continues from (at start).
    pub fn load_served_seq(&self, c: &Connection) -> rusqlite::Result<()> {
        let n: i64 = c.query_row(
            "SELECT max(coalesce((SELECT max(served_seq) FROM edge_manifests), 0),
                        coalesce((SELECT max(served_seq) FROM edge_pins), 0))",
            [],
            |r| r.get(0),
        )?;
        self.served_seq.store(n, Ordering::SeqCst);
        Ok(())
    }

    /// The debounced render loop, until shutdown.
    pub async fn run(self: Arc<Self>, state: SharedState) {
        let mut every = tokio::time::interval(RENDER_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        every.tick().await;
        loop {
            if !self.wait(&state.shutdown, &mut every).await {
                return;
            }
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.debounce) => {}
            }
            let only = match self.take_dirty() {
                Dirty::None => continue,
                Dirty::All => None,
                Dirty::Some(s) => Some(s),
            };
            let rendered = self.render(&state, only.clone()).await;
            if let Err(e) = &rendered {
                // Re-marked and woken: the loop retries after the pause below.
                tracing::warn!(error = %e, "rendering edge configs failed; retrying");
            }
            self.finish_render(rendered.is_err().then_some(only));
            if rendered.is_err() {
                tokio::select! {
                    _ = state.shutdown.cancelled() => return,
                    _ = state.clock.sleep_until(state.clock.instant() + RETRY_AFTER) => {}
                }
            }
        }
    }

    /// Waits for a trigger, or for the periodic render, which marks every edge. False at
    /// shutdown.
    async fn wait(
        &self,
        shutdown: &tokio_util::sync::CancellationToken,
        every: &mut tokio::time::Interval,
    ) -> bool {
        tokio::select! {
            _ = shutdown.cancelled() => false,
            _ = self.wake.notified() => true,
            _ = every.tick() => {
                self.mark(None);
                true
            }
        }
    }

    /// The per-edge render inputs besides the model, for `edge` (also the UI's preview).
    pub async fn edge_state(
        &self,
        state: &AppState,
        def: &crate::config::model::EdgeDef,
        shared: &SharedInputs,
    ) -> CoreResult<EdgeState> {
        let edge = &def.id;
        // An install requires a matching hello. Read requests first so a new
        // install cannot be judged against a hello sampled before it existed.
        // Retirement checks the request ID for writes after this read.
        let mut requests = super::requests(&state.db, &state.clock, edge).await?;
        let live = state.edges.hub.live_with_hello_for(edge, &def.key);
        let hello = live.hello.as_ref();
        let bundle_heads = shared.bundle_heads.clone();
        let (unifi_issued, unifi_controller) = crate::unifi::edge_inputs(&shared.unifi, &shared.model, def);
        requests.assignment = unifi_issued.as_ref().map(|i| i.lease.clone());
        requests.controller_authority = crate::unifi::authority(&shared.unifi, def);
        (requests.controller_nat, requests.controller_nat_rules) =
            crate::unifi::nat::requests(&shared.unifi, &shared.model, def);
        requests.ap_guard_targets = crate::unifi::ap_guard_targets(&shared.unifi, edge);
        Ok(EdgeState {
            lookup_modules: hello.map(|h| h.lookup_modules.clone()),
            bundle_heads,
            verdict_set_heads: shared.verdict_sets.clone(),
            release: shared.release.clone(),
            guard_release: shared.guard_release.clone(),
            running: EdgeRunning {
                version: hello.map(|h| h.edge_version.clone()),
                arch: hello.map(|h| h.arch.clone()),
            },
            requests,
            secrets: shared.secrets.clone(),
            lanca_root: Some(shared.lanca_root.clone()),
            web_listener: shared.web_listener,
            core_ips: shared.core_ips.clone(),
            unifi_controller,
            previous_unifi_controller: None,
            unifi_issued,
            unifi_networks: crate::unifi::nat::applied(&shared.unifi, &shared.model, def),
            dns_cleanup_pending: crate::unifi::nat::cleanup_pending(&shared.unifi, &shared.model, def),
            sensor_token: super::sensor::token_hash(state, edge).await?,
            name_reader: def.settings.name_reader,
            chrome_major: shared.chrome_major,
        })
    }

    fn admit_optional_trials(
        model: &crate::config::Model,
        shared: &SharedInputs,
        resolved: &crate::compiler::budget::Resolved,
        bundle_heads: &mut BTreeMap<String, String>,
    ) -> Vec<String> {
        // Optional trial bundles fit strictly within the remaining edge memory and overlay
        // budget after mandatory bundles so a trial never holds back or evicts ordinary policy.
        let mut rem_total = resolved.budget.saturating_sub(resolved.total);
        let mut rem_overlay = resolved.overlay_budget.saturating_sub(resolved.overlay);
        let mut omitted_trials = Vec::new();
        for b in crate::edges::render::edge_trial_bundles(model) {
            if bundle_heads.contains_key(&b) {
                continue;
            }
            let Some(head) = shared.bundle_heads.get(&b) else {
                continue;
            };
            let sz = shared.head_sizes.get(head).copied().unwrap_or_default();
            if sz.mem_bytes <= rem_total && sz.overlay_bytes <= rem_overlay {
                rem_total -= sz.mem_bytes;
                rem_overlay -= sz.overlay_bytes;
                bundle_heads.insert(b, head.clone());
            } else {
                omitted_trials.push(b);
            }
        }
        omitted_trials
    }

    fn held_omitted_trials(cand: &Candidate, current: Option<&Published>) -> Vec<String> {
        // A held edge keeps its previous config (including already-admitted trials),
        // so do not overwrite omitted_trials with speculative over-budget omissions.
        let kept_trials: BTreeSet<&str> = cand
            .r
            .config
            .trials
            .values()
            .flat_map(|v| v.iter().map(String::as_str))
            .collect();
        current
            .map(|p| {
                p.omitted_trials
                    .iter()
                    .filter(|b| !kept_trials.contains(b.as_str()))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Renders `only` these edges (every edge with `None`) and publishes those whose manifest
    /// changed. Per-edge failures leave the others publishable, then return an error for retry;
    /// failures loading shared inputs or committing the publication still fail the whole pass.
    pub async fn render(&self, state: &SharedState, only: Option<BTreeSet<String>>) -> CoreResult<()> {
        let _serial = self.render_lock.lock().await;
        self.render_locked(state, state.config.model_at_revision().await?, only)
            .await
    }

    async fn render_locked(
        &self,
        state: &SharedState,
        (model, revision): (crate::config::Model, i64),
        only: Option<BTreeSet<String>>,
    ) -> CoreResult<()> {
        let (shared, model, revision) = SharedInputs::load(state, model, revision).await?;
        let mut failed = None;
        let mut changed: Vec<Candidate> = Vec::new();
        let mut retire: Vec<(String, super::render::Retire)> = Vec::new();
        let mut budgets: Vec<(String, crate::compiler::budget::Resolved)> = Vec::new();
        // Compaction builds the overlay budgets ask for: bundle → (parts, edge names).
        let mut compact: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
        // Verdict sets whose new base the overlay budgets ask for (bundles.md §5).
        let mut rebase_sets: BTreeSet<String> = BTreeSet::new();
        for (edge, def) in model
            .edges
            .iter()
            .filter(|(edge, _)| only.as_ref().is_none_or(|o| o.contains(*edge)))
        {
            let mut es = match self.edge_state(state, def, &shared).await {
                Ok(es) => es,
                Err(e) => {
                    tracing::warn!(edge, error = %e, "loading edge render inputs failed");
                    self.record_refresh_failure(edge, &def.key, state.clock.instant());
                    failed = Some(e);
                    continue;
                }
            };
            if let Err(e) = store_assignment(state, edge, &mut es).await {
                let conflict = matches!(e, CoreError::Conflict(_));
                tracing::warn!(edge, error = %e, "storing the UniFi assignment failed");
                failed = Some(e);
                // On a storage error, skip publication for this edge so we never withdraw a valid
                // lease; on a controller-generation conflict, continue rendering to withdraw the
                // invalid lease.
                if !conflict {
                    self.record_refresh_failure(edge, &def.key, state.clock.instant());
                    continue;
                }
            }
            if let Some(decision) = unsupported_edge(&es, def) {
                self.hold(state, (&model, def, &es), None, decision, &mut retire);
                continue;
            }
            // Bundle heads within the edge's budget (bundles.md §2 Budget).
            let current = self.current(edge);
            // The assignment to send should the edge keep this config.
            let held_lease = crate::unifi::held_lease(state, &shared.unifi, &es, current.as_deref()).await;
            // Of a bundle that took a deleted one's id the edge runs no head yet.
            let named = current.as_ref().map(|p| -> BTreeMap<String, String> {
                let heads = p.manifest.bundles.iter().map(|(b, h)| (b.clone(), h.clone()));
                heads.filter(|x| shared.own_heads.contains(x)).collect()
            });
            // Both budgets, against what the edge would run (bundles.md §2 Budget, §5).
            let resolved = crate::compiler::budget::resolve(
                &crate::compiler::budget::Budgets {
                    sets: shared.verdict_overlays.clone(),
                    verdict_directories: shared.verdict_directories,
                    ..crate::compiler::budget::Budgets::of_mib(
                        def.settings.bundle_budget_mib,
                        def.settings.overlay_budget_mib,
                    )
                },
                &shared.needed,
                &shared.bundle_heads,
                named.as_ref(),
                &shared.head_sizes,
                &shared.overlay_parts,
            );
            for (b, parts) in &resolved.compact {
                let (requested, names) = compact.entry(b.clone()).or_default();
                requested.extend(parts.iter().cloned());
                names.insert(def.name.clone());
            }
            rebase_sets.extend(resolved.rebase_sets.iter().cloned());
            es.bundle_heads = resolved.heads.clone();
            let omitted_trials =
                Self::admit_optional_trials(&model, &shared, &resolved, &mut es.bundle_heads);
            let decision = Decision::of_bundles(&model, def, current.as_deref(), &resolved, &es.bundle_heads);
            budgets.push((edge.clone(), resolved));
            let mut cand = match self.build_edge_candidate(
                RenderCtx {
                    state,
                    model: &model,
                    shared: &shared,
                    def,
                    current: current.as_deref(),
                },
                decision,
                held_lease,
                &mut es,
                &mut retire,
            ) {
                Ok(EdgeBuild::Candidate(mut cand)) => {
                    cand.omitted_trials = if cand.decision.held.is_some() {
                        Self::held_omitted_trials(&cand, current.as_deref())
                    } else {
                        omitted_trials
                    };
                    cand
                }
                Ok(EdgeBuild::Held(cand)) => {
                    changed.extend(cand);
                    continue;
                }
                Err(e) => {
                    failed = Some(e);
                    continue;
                }
            };
            // A config held back keeps the revision it was rendered at.
            cand.config_revision = match &cand.decision.held {
                Some(_) => current.as_ref().and_then(|p| p.config_revision),
                None => Some(revision),
            };
            if let Some(p) = current.filter(|p| p.id == cand.manifest_id) {
                let changed_meta = metadata_changed(&p, &cand);
                self.refresh_unchanged(state, &p, cand, changed_meta);
                continue;
            }
            // Its decision is recorded when the manifest is swapped in, after the commit.
            changed.push(cand);
        }
        over_budget_alerts(state, budgets).await?;
        for p in &rebase_sets {
            crate::lookups::verdict_sets::request_base(state, p);
        }
        // The largest overlays first, as their bundles' compaction builds (bundles.md §5; core.md
        // §3 P2); a request for a bundle already waiting merges into it.
        for (bundle, (parts, edges)) in compact {
            state.compiler.request(
                &crate::compiler::BuildCx::of(state),
                &bundle,
                crate::compiler::Request {
                    reasons: edges
                        .iter()
                        .take(8)
                        .map(|e| format!("overlay budget of edge {e}"))
                        .collect(),
                    compact: parts,
                    ..crate::compiler::Request::default()
                },
                crate::scheduler::Priority::P2,
            );
        }
        if only.is_none()
            && let Ok(mut cur) = self.current.lock()
        {
            cur.objects.retain(|e, _| model.edges.contains_key(e));
            cur.decisions.retain(|e, _| model.edges.contains_key(e));
            cur.refresh_failures.retain(|e, _| model.edges.contains_key(e));
        }
        // A verified release can be temporarily unavailable while the store
        // recovers. Withdraw its offer but preserve the operator's request.
        if shared.release.is_none() && !state.edges.releases.confirmed_absent() {
            retire.retain(|(_, r)| r.kind != super::requests::kind::INSTALL_NOW);
        }
        // Requests retire in the transaction that stores the manifests leaving them out, so a
        // request reads as retired exactly when no manifest core serves carries it, and a
        // failure between the two can't leave a withdrawn request to come back later.
        if changed.is_empty() {
            retire_requests(state, retire).await?;
        } else {
            self.publish(state, changed, retire).await?;
        }
        failed.map_or(Ok(()), Err)
    }

    /// Renders or holds one edge's candidate manifest.
    fn build_edge_candidate(
        &self,
        ctx: RenderCtx<'_>,
        decision: Decision,
        held_lease: Option<picket_api::unifi::AssignmentLease>,
        es: &mut EdgeState,
        retire: &mut Vec<(String, super::render::Retire)>,
    ) -> CoreResult<EdgeBuild> {
        let edge = &ctx.def.id;
        let rendered = match (&decision.held, ctx.current) {
            // Over its budgets (a bundle new to the edge, or the verdict directories), or a lookup
            // scope has a bundle that isn't built: its config and targets stay as they are, and the decision says why; its secrets,
            // release offer and requests still go out (#154).
            (Some(_), Some(p)) => {
                es.requests.assignment.clone_from(&held_lease);
                keep(ctx.model, edge, (*p.config).clone(), p.targets(), es)
            }
            // Its first policy waits, but an update can still go out.
            (Some(_), None) => {
                return Ok(EdgeBuild::Held(self.hold(
                    ctx.state,
                    (ctx.model, ctx.def, es),
                    None,
                    decision,
                    retire,
                )));
            }
            (None, _) => {
                es.previous_unifi_controller = ctx.current.and_then(|p| p.config.unifi.controller.clone());
                render(ctx.model, edge, es)
            }
        };
        // A hold retires only obsolete installs. Other requests stay with their policy.
        let built = match rendered {
            Ok(r) => {
                let retiring: Vec<_> = r.retire.iter().map(|x| (edge.clone(), x.clone())).collect();
                candidate(edge, r, ctx.shared, ctx.current, decision.clone())
                    .inspect(|_| retire.extend(retiring))
            }
            Err(e) => Err(e),
        };
        match built {
            Ok(cand) => Ok(EdgeBuild::Candidate(cand)),
            Err(e) => match Held::of_render(&e) {
                // The edge keeps its policy, and the decision says why.
                Some(held) => {
                    tracing::warn!(edge, error = %e, "keeping the previous edge configuration");
                    es.requests.assignment = held_lease;
                    Ok(EdgeBuild::Held(self.hold(
                        ctx.state,
                        (ctx.model, ctx.def, es),
                        ctx.current,
                        Decision {
                            held: Some(held),
                            ..decision
                        },
                        retire,
                    )))
                }
                None => {
                    tracing::warn!(edge, error = %e, "rendering edge configuration failed");
                    self.record_refresh_failure(edge, &ctx.def.key, ctx.state.clock.instant());
                    Err(CoreError::Other(e.into()))
                }
            },
        }
    }

    /// A fresh decision can belong to a new device even when the bytes match.
    fn refresh_unchanged(&self, state: &AppState, p: &Published, cand: Candidate, metadata_changed: bool) {
        let Ok(mut cur) = self.current.lock() else { return };
        if metadata_changed {
            let refreshed = Published {
                missing_heads: cand.r.missing_heads,
                missing_verdict_sets: cand.r.missing_verdict_sets,
                missing_secrets: cand.r.missing_secrets,
                unavailable_secrets: cand.r.unavailable_secrets,
                wanted_secrets: cand.r.secrets,
                waiting_for_key: cand.waiting_for_key,
                config_revision: cand.config_revision,
                omitted_trials: cand.omitted_trials,
                ..p.clone()
            };
            cur.objects.insert(cand.edge.clone(), Arc::new(refreshed));
        }
        // Returning to the same policy still replaces an update-only response.
        if cur.decisions.get(&cand.edge).is_some_and(|d| d.update.is_some()) {
            state.edges.hub.notify_changed(&cand.edge, &p.id);
        }
        cur.refresh_failures.remove(&cand.edge);
        cur.decisions.insert(cand.edge, cand.decision);
    }

    /// Stores, swaps in and announces changed manifests, in one writer transaction (module
    /// docs). Each manifest's decision is swapped in with it. An edge deleted since the render
    /// read the model gets nothing stored and is no longer served.
    async fn publish(
        &self,
        state: &SharedState,
        changed: Vec<Candidate>,
        retire: Vec<(String, super::render::Retire)>,
    ) -> CoreResult<()> {
        let current = self.current.clone();
        let hub = state.edges.hub.clone();
        let clock = state.clock.clone();
        let published = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let now = clock.now_ts();
                let mut out = Vec::new();
                let mut deleted = Vec::new();
                for cand in changed {
                    // Deleted since the render read the model: what the deletion removed must not
                    // come back.
                    let exists: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM edges WHERE id = ?1)",
                        [&cand.edge],
                        |row| row.get(0),
                    )?;
                    if !exists {
                        deleted.push(cand.edge);
                        continue;
                    }
                    let Candidate {
                        edge,
                        r,
                        manifest_bytes,
                        manifest_id,
                        envelope,
                        waiting_for_key,
                        config_revision,
                        omitted_trials,
                        decision,
                    } = cand;
                    let body = String::from_utf8(r.config_bytes.clone())
                        .map_err(|e| CoreError::Other(anyhow::anyhow!("config bytes: {e}")))?;
                    tx.execute(
                        "INSERT INTO edge_configs(config_id, edge_id, published_at, body_json) VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(config_id) DO NOTHING",
                        params![r.config_id, edge, now, body],
                    )?;
                    let config_published_at: String = tx.query_row(
                        "SELECT published_at FROM edge_configs WHERE config_id = ?1",
                        [&r.config_id],
                        |row| row.get(0),
                    )?;
                    if let Some(e) = &envelope {
                        let revisions = serde_json::to_string(&e.revisions)
                            .map_err(|err| CoreError::Other(err.into()))?;
                        tx.execute(
                            "INSERT INTO edge_envelopes(envelope_id, edge_id, key_id, revisions_json, body, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(envelope_id) DO NOTHING",
                            params![e.id, edge, e.key, revisions, e.bytes.as_ref(), now],
                        )?;
                    }
                    let manifest_body = String::from_utf8(manifest_bytes.clone())
                        .map_err(|e| CoreError::Other(anyhow::anyhow!("manifest bytes: {e}")))?;
                    tx.execute(
                        "INSERT INTO edge_manifests(manifest_id, edge_id, pub_seq, published_at, body_json)
                         VALUES (?1, ?2, (SELECT coalesce(max(pub_seq), 0) + 1 FROM edge_manifests), ?3, ?4)
                         ON CONFLICT(manifest_id) DO UPDATE SET pub_seq = excluded.pub_seq, published_at = excluded.published_at",
                        params![manifest_id, edge, now, manifest_body],
                    )?;
                    let p = Published {
                        edge: edge.clone(),
                        id: manifest_id,
                        bytes: Bytes::from(manifest_bytes),
                        published_at: now.clone(),
                        manifest: r.manifest,
                        config_id: r.config_id,
                        config_bytes: Bytes::from(r.config_bytes),
                        config_published_at,
                        config_revision,
                        config: Arc::new(r.config),
                        envelope,
                        wanted_secrets: r.secrets,
                        waiting_for_key,
                        missing_heads: r.missing_heads,
                        missing_verdict_sets: r.missing_verdict_sets,
                        missing_secrets: r.missing_secrets,
                        unavailable_secrets: r.unavailable_secrets,
                        omitted_trials,
                    };
                    name_versions(&tx, &p, &now)?;
                    out.push((p, decision));
                }
                let retired = retire_in(&tx, &retire, &now)?;
                // The served map is held across the commit and the swap: no reader sees the old
                // manifest (with a request already retired in core.db) between the two.
                let mut cur = current.lock().ok();
                tx.commit()?;
                if retired > 0 {
                    tracing::info!(requests = retired, "edge requests that no longer apply were retired");
                }
                // Right after the commit, in commit order (module docs).
                let mut names = Vec::new();
                if let Some(cur) = cur.as_mut() {
                    for edge in &deleted {
                        cur.objects.remove(edge);
                        cur.decisions.remove(edge);
                        cur.refresh_failures.remove(edge);
                    }
                    for (p, decision) in out {
                        hub.notify_changed(&p.edge, &p.id);
                        names.push((
                            p.edge.clone(),
                            p.id.clone(),
                            p.config_id.clone(),
                            p.envelope.as_ref().map(|e| e.id.clone()),
                            p.manifest.assignment.as_ref().map(|a| a.id.clone()),
                        ));
                        cur.refresh_failures.remove(&p.edge);
                        cur.decisions.insert(p.edge.clone(), decision);
                        cur.objects.insert(p.edge.clone(), Arc::new(p));
                    }
                }
                Ok::<_, CoreError>(names)
            })
            .await?;
        for (edge, manifest, config, envelope, assignment) in published {
            tracing::info!(
                edge = %edge,
                manifest = %picket_api::ids::short_id(&manifest),
                config = %picket_api::ids::short_id(&config),
                secrets = %envelope.as_deref().map(picket_api::ids::short_id).unwrap_or_default(),
                assignment = %assignment.as_deref().map(picket_api::ids::short_id).unwrap_or_default(),
                "edge manifest published"
            );
        }
        Ok(())
    }

    /// Read-only response selection shared between delivery and config preview.
    async fn select_response(
        state: &AppState,
        edge: &str,
        fingerprint: &str,
        policy: Option<Arc<Published>>,
        decision: &Decision,
    ) -> CoreResult<(SelectedResponse, Option<Held>)> {
        // A new hello can arrive before the publisher has replaced its previous offer.
        let live = state.edges.hub.live_with_hello_for(edge, fingerprint);
        if let Some(why) = live
            .hello
            .as_ref()
            .and_then(|h| crate::instance::unsupported_release(&h.edge_version))
        {
            // A policy hold must still let the administrator end temporary allows.
            let requests = super::requests(&state.db, &state.clock, edge).await?;
            return Ok((
                SelectedResponse::UpdateOnly {
                    update: Box::new(UpdateOnly::new(None, None, requests.revoked_allows.as_ref())),
                    retained: policy,
                },
                Some(unsupported_held(&why)),
            ));
        }
        if let Some(update) = decision.update.clone() {
            return Ok((
                SelectedResponse::UpdateOnly {
                    update: Box::new(update),
                    retained: policy,
                },
                None,
            ));
        }
        let Some(p) = policy else {
            return Ok((SelectedResponse::None, None));
        };
        let Some(held) = Self::incompatible_held(state, &p, fingerprint).await? else {
            return Ok((SelectedResponse::Policy(p), None));
        };
        // An incompatible policy must not prevent an explicit withdrawal.
        let update = UpdateOnly::new(
            p.manifest.release.clone(),
            p.manifest.requests.install_now.as_ref(),
            p.manifest.requests.revoked_allows.as_ref(),
        );
        Ok((
            SelectedResponse::UpdateOnly {
                update: Box::new(update),
                retained: Some(p),
            },
            Some(held),
        ))
    }

    /// Read-only preview of what core would serve `edge` for `fingerprint`, without rendering on
    /// demand, pinning a response, or counting as an edge fetch.
    pub(crate) async fn preview(
        &self,
        state: &AppState,
        edge: &str,
        fingerprint: &str,
    ) -> CoreResult<ResponsePreview> {
        let Some((policy, mut decision)) = self.served_for(edge, fingerprint) else {
            // A read asks the same background publisher as a config change. In particular, a
            // whole-pass render failure must leave this nothing-served view available.
            self.trigger(Some(edge));
            return Ok(ResponsePreview {
                response: SelectedResponse::None,
                decision: Decision::default(),
            });
        };
        let (response, live_held) =
            Self::select_response(state, edge, fingerprint, policy, &decision).await?;
        if let Some(held) = live_held {
            decision.held = Some(held);
        }
        if matches!(response, SelectedResponse::None) && decision.held.is_none() {
            self.trigger(Some(edge));
        }
        Ok(ResponsePreview { response, decision })
    }

    fn backoff_error(state: &AppState, edge: &str, fingerprint: &str) -> CoreError {
        if !state.edges.hub.registry_stale() && !state.edges.hub.pins(edge, fingerprint) {
            CoreError::Forbidden("edge registration changed".into())
        } else {
            CoreError::Unavailable("edge configuration refresh recently failed".into())
        }
    }

    /// Resolve and pin the exact response before sending any bytes.
    pub(crate) async fn delivery(
        &self,
        state: &SharedState,
        edge: &str,
        fingerprint: &str,
    ) -> CoreResult<(Bytes, String, Option<String>, i64)> {
        let (policy, decision) = match self.decision_for(edge, fingerprint, state.clock.instant()) {
            CachedDecision::Ready(policy, decision) => (policy, *decision),
            CachedDecision::Backoff => return Err(Self::backoff_error(state, edge, fingerprint)),
            CachedDecision::Miss => {
                // A concurrent fetch or the publisher may have refreshed the
                // registration (or hit a failure) while this request waited for the render lock.
                let _serial = self.render_lock.lock().await;
                match self.decision_for(edge, fingerprint, state.clock.instant()) {
                    CachedDecision::Ready(policy, decision) => (policy, *decision),
                    CachedDecision::Backoff => return Err(Self::backoff_error(state, edge, fingerprint)),
                    CachedDecision::Miss => {
                        let (model, revision) = match state.config.model_at_revision().await {
                            Ok(pair) => pair,
                            Err(e) => {
                                self.record_refresh_failure(edge, fingerprint, state.clock.instant());
                                self.trigger(Some(edge));
                                return Err(e);
                            }
                        };
                        if model.edges.get(edge).is_none_or(|def| def.key != fingerprint) {
                            return Err(CoreError::Forbidden("edge registration changed".into()));
                        }
                        if let Err(e) = self
                            .render_locked(state, (model, revision), Some(BTreeSet::from([edge.to_string()])))
                            .await
                        {
                            if self.served_for(edge, fingerprint).is_none() {
                                self.record_refresh_failure(edge, fingerprint, state.clock.instant());
                                self.trigger(Some(edge));
                            }
                            return Err(e);
                        }
                        self.served_for(edge, fingerprint)
                            .ok_or_else(|| CoreError::Forbidden("edge registration changed".into()))?
                    }
                }
            }
        };
        let (response, _) = Self::select_response(state, edge, fingerprint, policy, &decision).await?;
        match response {
            SelectedResponse::Policy(p) => {
                let seq = self
                    .pin_served(state, edge, &p.id, p.manifest.release.as_ref(), Some(&p))
                    .await?;
                Ok((p.bytes.clone(), p.id.clone(), Some(p.published_at.clone()), seq))
            }
            SelectedResponse::UpdateOnly { update, .. } => {
                let seq = self
                    .pin_served(state, edge, &update.id, update.release.as_ref(), None)
                    .await?;
                Ok((update.bytes, update.id, None, seq))
            }
            SelectedResponse::None => Err(CoreError::NotFound(format!("no config for edge {edge:?}"))),
        }
    }

    async fn incompatible_held(
        state: &AppState,
        published: &Published,
        fingerprint: &str,
    ) -> CoreResult<Option<Held>> {
        // A cached publication may precede a downgrade or replacement of the edge.
        if published.config.lookup_providers.is_empty() {
            return Ok(None);
        }
        let (id, fp) = (published.edge.clone(), fingerprint.to_owned());
        let hello = state
            .db
            .read(move |c| crate::config::store::lookup_report(c, &id, Some(&fp)))
            .await?;
        Ok(missing_module_held(
            published,
            hello.as_ref().map(|h| h.lookup_modules.as_slice()),
        ))
    }

    /// Pin once per release version, even across policy changes and repeated
    /// install requests. An empty version represents a withdrawal.
    async fn pin_served(
        &self,
        state: &AppState,
        edge: &str,
        id: &str,
        release: Option<&ReleaseOffer>,
        policy: Option<&Published>,
    ) -> CoreResult<i64> {
        if let Ok(last) = self.last_pinned.lock()
            && let Some((etag, seq)) = last.get(edge)
            && etag == id
        {
            return Ok(*seq);
        }
        let publisher = state.edges.publisher.clone();
        let mut named = policy.map(Published::named).unwrap_or_default();
        let release_version = release.map(|r| r.version.clone()).unwrap_or_default();
        named.push(("release", String::new(), release_version));
        let guard_version = policy
            .and_then(|p| p.manifest.guard_release.as_ref().map(|g| g.version.clone()))
            .unwrap_or_default();
        named.push(("guard_release", String::new(), guard_version));
        let (edge, id) = (edge.to_string(), id.to_string());
        let clock = state.clock.clone();
        state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let now = clock.now_ts();
                let seq = publisher.served_seq.fetch_add(1, Ordering::SeqCst) + 1;
                tx.execute(
                    "UPDATE edge_manifests SET served_seq = ?1 WHERE manifest_id = ?2",
                    params![seq, id],
                )?;
                for (kind, target, nid) in &named {
                    tx.execute(
                        "INSERT INTO edge_pins(edge_id, kind, target, id, served_seq, pinned_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(edge_id, kind, target, id) DO UPDATE SET served_seq = excluded.served_seq",
                        params![edge, kind, target, nid, seq, now],
                    )?;
                }
                // Only policy pins have a serve limit. A request alone cannot
                // retire a release or guard release the edge may still be using.
                tx.execute(
                    "DELETE FROM edge_pins WHERE edge_id = ?1 AND kind NOT IN ('release', 'guard_release') AND served_seq < (
                       SELECT min(s) FROM (SELECT DISTINCT served_seq AS s FROM edge_pins
                         WHERE edge_id = ?1 AND kind NOT IN ('release', 'guard_release') ORDER BY served_seq DESC LIMIT ?2))",
                    params![edge, MAX_PINNED_SERVES],
                )?;
                tx.commit()?;
                if let Ok(mut last) = publisher.last_pinned.lock() {
                    last.insert(edge, (id, seq));
                }
                Ok::<_, CoreError>(seq)
            })
            .await
    }
}

struct RenderCtx<'a> {
    state: &'a SharedState,
    model: &'a crate::config::Model,
    shared: &'a SharedInputs,
    def: &'a crate::config::model::EdgeDef,
    current: Option<&'a Published>,
}

enum EdgeBuild {
    Candidate(Candidate),
    Held(Option<Candidate>),
}

fn metadata_changed(p: &Published, cand: &Candidate) -> bool {
    let r = &cand.r;
    let now = (
        &r.missing_heads,
        &r.missing_verdict_sets,
        &r.missing_secrets,
        &r.unavailable_secrets,
        &r.secrets,
        cand.waiting_for_key,
        cand.config_revision,
        &cand.omitted_trials,
    );
    let was = (
        &p.missing_heads,
        &p.missing_verdict_sets,
        &p.missing_secrets,
        &p.unavailable_secrets,
        &p.wanted_secrets,
        p.waiting_for_key,
        p.config_revision,
        &p.omitted_trials,
    );
    now != was
}

/// Decides `r`'s envelope, sealing a new one when its secrets changed, and fills its manifest.
/// `Err(RenderError::TooLarge)` when the edge would refuse the envelope or the finished manifest
/// (decision record 0130), and `Err(RenderError::CannotSeal)` when its secrets can't be sealed to
/// its key: the publisher then holds the edge on what it has, as for a config past the bounds.
fn candidate(
    edge: &str,
    mut r: Rendered,
    shared: &SharedInputs,
    current: Option<&Published>,
    decision: Decision,
) -> Result<Candidate, RenderError> {
    let too_large = |reason: String| RenderError::TooLarge {
        edge: edge.to_owned(),
        reason,
    };
    let key = shared.keys.get(edge);
    let cur_env = current.and_then(|p| p.envelope.clone());
    let plan = plan_envelope(&r, key, cur_env.as_deref());
    let envelope = match (&plan, key) {
        (EnvelopePlan::Keep, _) => cur_env,
        (EnvelopePlan::Seal, Some(key)) => {
            let sealed = seal(edge, key, &r.secrets, &shared.secrets)?;
            let size = u64::try_from(sealed.bytes.len()).unwrap_or(u64::MAX);
            if size > picket_api::envelope::MAX_ENVELOPE {
                return Err(too_large(format!(
                    "its secrets envelope is {size} bytes, more than the {} an edge accepts",
                    picket_api::envelope::MAX_ENVELOPE
                )));
            }
            Some(Arc::new(sealed))
        }
        _ => None,
    };
    // When keeping the previous envelope while the controller key is readable or unavailable,
    // never publish a controller config whose key revision disagrees with the kept envelope or
    // gives a new controller its predecessor's key. An absent controller secret goes out with an
    // empty revision as before.
    if plan == EnvelopePlan::Keep
        && let Some(c) = r.config.unifi.controller.as_ref()
        && let Some(sec) = crate::unifi::controller_secret(c)
        && (r.secrets.contains_key(&sec) || r.unavailable_secrets.contains(&sec))
    {
        let env_rev = envelope.as_ref().and_then(|e| e.revisions.get(&sec));
        let matches_env = !c.api_key_revision.is_empty() && env_rev == Some(&c.api_key_revision);
        if !matches_env {
            let reusable = current
                .and_then(|p| p.config.unifi.controller.as_ref())
                .filter(|prev| {
                    prev.generation == c.generation
                        && super::render::same_credentials(prev, c)
                        && !prev.api_key_revision.is_empty()
                        && env_rev == Some(&prev.api_key_revision)
                })
                .map(|prev| prev.api_key_revision.clone());
            if let Some(rev) = reusable {
                if let Some(ctrl) = r.config.unifi.controller.as_mut() {
                    ctrl.api_key_revision = rev;
                }
                let value =
                    serde_json::to_value(&r.config).map_err(|e| RenderError::Serialize(e.to_string()))?;
                let config_bytes = picket_api::ids::canonical_json(&value);
                picket_api::edge_limits::check_object(&config_bytes).map_err(too_large)?;
                let config_id = picket_api::ids::object_id(&config_bytes);
                r.config_bytes = config_bytes;
                r.config_id = config_id.clone();
                r.manifest.config = config_id;
            } else {
                return Err(RenderError::CannotSeal {
                    edge: edge.to_owned(),
                    reason:
                        "cannot seal the UniFi controller API key while another required secret is unavailable"
                            .into(),
                });
            }
        }
    }
    let waiting_for_key = matches!(plan_envelope(&r, key, None), EnvelopePlan::WaitingForKey);
    r.manifest.secrets = envelope.as_ref().map(|e| SecretsRef {
        id: e.id.clone(),
        key: e.key.clone(),
    });
    let (manifest_bytes, manifest_id) = manifest_bytes(&r.manifest)?;
    if let Err(reason) = picket_api::edge_limits::check_object(&manifest_bytes) {
        return Err(too_large(format!("its manifest: {reason}")));
    }
    Ok(Candidate {
        edge: edge.to_owned(),
        r,
        manifest_bytes,
        manifest_id,
        envelope,
        waiting_for_key,
        config_revision: None,
        omitted_trials: Vec::new(),
        decision,
    })
}

/// Seals the values of `wanted` (name → revision) for `edge` under its key. A failure is this
/// edge's alone (its key, its number of secrets), so it is a [`RenderError`] the publisher holds
/// the edge on, never one that stops the render for every edge.
fn seal(
    edge: &str,
    key: &EdgeKey,
    wanted: &BTreeMap<String, String>,
    reads: &BTreeMap<String, Read>,
) -> Result<Sealed, RenderError> {
    let cannot_seal = |reason: String| RenderError::CannotSeal {
        edge: edge.to_owned(),
        reason,
    };
    let mut values = BTreeMap::new();
    let mut revisions = BTreeMap::new();
    for (n, rev) in wanted {
        if let Some(Read::Value { value, revision }) = reads.get(n) {
            values.insert(n.clone(), value.clone());
            revisions.insert(n.clone(), revision.clone());
        } else {
            return Err(cannot_seal(format!(
                "secret {n} at revision {rev} has no value to seal"
            )));
        }
    }
    let env = picket_api::envelope::seal(edge, &key.public, &revisions, &values).map_err(|e| match e {
        picket_api::envelope::EnvelopeError::TooMany => RenderError::TooLarge {
            edge: edge.to_owned(),
            reason: format!(
                "its secrets envelope would hold {} secrets, more than the {} an edge accepts",
                values.len(),
                picket_api::envelope::MAX_SECRETS
            ),
        },
        e => cannot_seal(e.to_string()),
    })?;
    let bytes = env.to_bytes();
    Ok(Sealed {
        id: picket_api::ids::object_id(&bytes),
        key: key.id.clone(),
        revisions,
        bytes: Bytes::from(bytes),
    })
}

/// Loads `edge`'s newest manifest with what it names, as served (`None`: none stored).
fn load_published(c: &Connection, edge: &str) -> Result<Option<Published>, String> {
    let row: Option<(String, String, String)> = c
        .query_row(
            "SELECT manifest_id, body_json, published_at FROM edge_manifests WHERE edge_id = ?1
             ORDER BY pub_seq DESC LIMIT 1",
            [edge],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((id, body, published_at)) = row else {
        return Ok(None);
    };
    if picket_api::ids::object_id(body.as_bytes()) != id {
        return Err("the manifest's bytes don't give its id".into());
    }
    let manifest: Manifest =
        serde_json::from_str(&body).map_err(|e| format!("the manifest doesn't parse: {e}"))?;
    let (config_body, config_published_at): (String, String) = c
        .query_row(
            "SELECT body_json, published_at FROM edge_configs WHERE config_id = ?1 AND edge_id = ?2",
            params![manifest.config, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or("the config it names is gone")?;
    if picket_api::ids::object_id(config_body.as_bytes()) != manifest.config {
        return Err("the config's bytes don't give its id".into());
    }
    let config: EdgeConfig =
        serde_json::from_str(&config_body).map_err(|e| format!("the config doesn't parse: {e}"))?;
    let envelope = match &manifest.secrets {
        None => None,
        Some(s) => {
            let (key, revisions, bytes): (String, String, Vec<u8>) = c
                .query_row(
                    "SELECT key_id, revisions_json, body FROM edge_envelopes WHERE envelope_id = ?1 AND edge_id = ?2",
                    params![s.id, edge],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?
                .ok_or("the secrets envelope it names is gone")?;
            let revisions: BTreeMap<String, String> = serde_json::from_str(&revisions)
                .map_err(|e| format!("the envelope's revisions don't parse: {e}"))?;
            Some(Arc::new(Sealed {
                id: s.id.clone(),
                key,
                revisions,
                bytes: Bytes::from(bytes),
            }))
        }
    };
    Ok(Some(Published {
        edge: edge.to_owned(),
        id,
        bytes: Bytes::from(body.into_bytes()),
        published_at,
        manifest,
        config_id: picket_api::ids::object_id(config_body.as_bytes()),
        config_bytes: Bytes::from(config_body.into_bytes()),
        config_published_at,
        config_revision: None,
        config: Arc::new(config),
        wanted_secrets: envelope.as_ref().map(|e| e.revisions.clone()).unwrap_or_default(),
        envelope,
        waiting_for_key: false,
        missing_heads: Vec::new(),
        missing_verdict_sets: Vec::new(),
        missing_secrets: Vec::new(),
        unavailable_secrets: Vec::new(),
        omitted_trials: Vec::new(),
    }))
}

/// Retires the requests renders found no longer apply (`(edge, kind, provider, reason)`, #154),
/// in one writer transaction; the next render no longer reads them.
async fn retire_requests(
    state: &SharedState,
    retire: Vec<(String, super::render::Retire)>,
) -> CoreResult<()> {
    if retire.is_empty() {
        return Ok(());
    }
    let clock = state.clock.clone();
    let n = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let n = retire_in(&tx, &retire, &clock.now_ts())?;
            tx.commit()?;
            Ok::<_, CoreError>(n)
        })
        .await?;
    tracing::info!(requests = n, "edge requests that no longer apply were retired");
    Ok(())
}

/// Retires requests in `tx`, by id: a request made since the render read its state stays as it
/// is.
fn retire_in(
    tx: &rusqlite::Transaction<'_>,
    retire: &[(String, super::render::Retire)],
    now: &str,
) -> rusqlite::Result<usize> {
    let mut n = 0;
    for (edge, r) in retire {
        n += tx.execute(
            "UPDATE edge_requests SET retired_at = ?5, retired_reason = ?6
             WHERE edge_id = ?1 AND kind = ?2 AND provider = ?3 AND request_id = ?4 AND retired_at IS NULL",
            params![edge, r.kind, r.provider, r.request_id, now, r.reason],
        )?;
    }
    Ok(n)
}

/// How often a render reads its inputs at most when the configuration changes meanwhile.
const LOAD_TRIES: usize = 5;

/// Render inputs shared by every edge.
pub struct SharedInputs {
    /// The configuration revision the heads and verdict sets were read at.
    pub revision: i64,
    /// What each secret's source says now, for every secret a lookup provider references.
    pub secrets: BTreeMap<String, Read>,
    /// Each edge's secrets key (`edge_keys`).
    pub keys: BTreeMap<String, EdgeKey>,
    /// Each bundle's current head (before per-edge budgets).
    pub bundle_heads: BTreeMap<String, String>,
    /// The heads the edges' configs name now that are still their bundle's own: those an edge may stay
    /// on for want of room ([`crate::compiler::store::own_heads`]).
    pub own_heads: BTreeSet<(String, String)>,
    /// The in-memory sizes of the current heads and of the heads the edges' configs name now
    /// (bundles.md §2 Budget).
    pub head_sizes: BTreeMap<String, crate::compiler::store::HeadSize>,
    /// The bundles every edge needs ([`crate::edges::render::edge_bundles`]).
    pub needed: BTreeSet<String>,
    /// The current heads' parts with an overlay: bundle → (part id, bytes), for compaction
    /// (bundles.md §5).
    pub overlay_parts: BTreeMap<String, Vec<(String, u64)>>,
    pub verdict_sets: BTreeMap<String, String>,
    /// Total resident page-directory bytes of the synced providers' sets.
    pub verdict_directories: u64,
    /// The overlay bytes each named verdict set costs each edge (every edge names every `before_answer`
    /// provider's set; edge.md §17), by provider.
    pub verdict_overlays: BTreeMap<String, u64>,
    pub release: Option<crate::edges::render::ReleaseInput>,
    pub guard_release: Option<picket_api::edge_config::GuardReleaseOffer>,
    /// The LAN CA's current root (`EdgeConfig.lanca_root`, core.md §11).
    pub lanca_root: String,
    /// The Chrome major version core's outbound `User-Agent` names now (`EdgeConfig.chrome_major`).
    pub chrome_major: u16,
    /// The administration port this core run actually bound (`state.services`), for `EdgeConfig.core_ui`.
    pub web_listener: Option<crate::edges::render::CoreWebListener>,
    /// Core's own private addresses.
    pub core_ips: Vec<std::net::IpAddr>,
    /// The UniFi controller, snapshots and bindings (#729).
    pub unifi: crate::unifi::Inputs,
    /// The model the inputs were loaded for (the UniFi assignment reads its profiles).
    pub model: Arc<crate::config::Model>,
}

impl SharedInputs {
    /// The inputs the publisher renders `model` with now, with the model they are for: the one at the
    /// configuration's newer `revision` when it changed while they were read. The heads must be of the
    /// bundles the model has: one created since with a deleted one's id would lend its head to the
    /// profiles of that one.
    pub async fn load(
        state: &AppState,
        mut model: crate::config::Model,
        mut revision: i64,
    ) -> CoreResult<(Self, crate::config::Model, i64)> {
        for _ in 0..LOAD_TRIES {
            let shared = Self::load_with(state, &model).await?;
            if shared.revision == revision {
                return Ok((shared, model, revision));
            }
            (model, revision) = state.config.model_at_revision().await?;
        }
        Err(CoreError::Conflict(
            "the configuration kept changing while the edge configs' inputs were read".into(),
        ))
    }

    /// [`SharedInputs::load`] for previews and reads (the impact preview's model, never
    /// committed): the same inputs, as a render reads them.
    pub async fn peek(state: &AppState, model: &crate::config::Model) -> CoreResult<Self> {
        Self::load_with(state, model).await
    }

    async fn load_with(state: &AppState, model: &crate::config::Model) -> CoreResult<Self> {
        // The model's references, and those of each edge's served config: a held config
        // (`render::keep`) may name a secret the model no longer references (a provider moved
        // to another one, or detached), and its edge keeps using that value until the hold ends.
        // The proxies' credentials go to the edges that route through them (#66), in the same
        // envelope: the model's, and those a held config's proxies name. A proxy only core uses
        // is never read for an edge.
        let mut names: BTreeSet<String> = model
            .lookup_providers
            .values()
            .flat_map(|p| p.secret_refs())
            .chain(crate::edges::render::proxy_secrets(
                model,
                &crate::edges::render::edge_proxies(model),
            ))
            .collect();
        for e in model.edges.keys() {
            if let Some(p) = state.edges.publisher.current(e) {
                names.extend(
                    p.config
                        .lookup_providers
                        .values()
                        .flat_map(|lp| crate::config::model::secret_refs_in(&lp.config)),
                );
                names.extend(
                    p.config
                        .proxies
                        .values()
                        .flat_map(|px| px.secret_refs().map(str::to_owned).collect::<Vec<_>>()),
                );
            }
        }
        // Each controller's API key, for its edge's envelope (#729), and the one a held config's
        // controller names.
        let unifi = crate::unifi::inputs(state).await?;
        names.extend(unifi.controllers.values().map(|c| c.api_key_secret.clone()));
        for e in model.edges.keys() {
            if let Some(p) = state.edges.publisher.current(e) {
                names.extend(
                    p.config
                        .unifi
                        .controller
                        .as_ref()
                        .and_then(crate::unifi::controller_secret),
                );
            }
        }
        let secrets = state.config.secret_reads(names.into_iter().collect()).await?;
        // Heads the edges' current manifests name: the budget keeps an edge on them.
        let mut named: BTreeSet<(String, String)> = BTreeSet::new();
        for e in model.edges.keys() {
            if let Some(p) = state.edges.publisher.current(e) {
                named.extend(p.manifest.bundles.iter().map(|(b, h)| (b.clone(), h.clone())));
            }
        }
        // Before the revision, which a change of names moves: the root made for the new names never comes with
        // the settings before it.
        let lanca_root = state.lanca.load().fingerprint();
        let needed = crate::edges::render::edge_bundles(model);
        let needed2 = needed.clone();
        let sync: BTreeSet<_> = crate::lookups::sync_providers(model).into_iter().collect();
        let (
            revision,
            bundle_heads,
            own_heads,
            verdict_sets,
            head_sizes,
            overlay_parts,
            verdict_overlays,
            verdict_directories,
            keys,
        ) = state
            .db
            .read(move |c| {
                let c = &c.unchecked_transaction()?;
                let revision = crate::config::store::revision(c)?;
                let heads = current_bundle_heads(c)?;
                let own = crate::compiler::store::own_heads(c, &named)?;
                let mut all: Vec<_> = named.into_iter().collect();
                all.extend(heads.iter().map(|(b, h)| (b.clone(), h.clone())));
                let sizes = crate::compiler::store::head_sizes(c, &all)?;
                let parts = crate::compiler::store::overlay_parts(c, needed2.iter())?;
                let mut sets = BTreeMap::new();
                let mut overlay = BTreeMap::new();
                let mut directory_bytes = 0u64;
                // Select a head and both charges from the same SQLite snapshot.
                let mut query = c.prepare(
                    "SELECT s.provider_id, s.head_id, s.overlay_bytes, s.index_bytes
                         FROM verdict_set_state s JOIN lookup_providers p
                         ON p.id = s.provider_id AND p.cache_generation = s.generation",
                )?;
                let mut rows = query.query([])?;
                while let Some(row) = rows.next()? {
                    let provider: String = row.get(0)?;
                    if sync.contains(&provider) {
                        sets.insert(provider.clone(), row.get(1)?);
                        overlay.insert(provider, row.get(2)?);
                        directory_bytes = directory_bytes.saturating_add(row.get(3)?);
                    }
                }
                Ok::<_, CoreError>((
                    revision,
                    heads,
                    own,
                    sets,
                    sizes,
                    parts,
                    overlay,
                    directory_bytes,
                    edge_keys(c)?,
                ))
            })
            .await?;
        Ok(Self {
            revision,
            secrets,
            keys,
            needed,
            overlay_parts,
            head_sizes,
            bundle_heads,
            own_heads,
            verdict_sets,
            verdict_overlays,
            verdict_directories,
            release: state.edges.releases.offer(),
            guard_release: state.edges.releases.guard_offer(),
            lanca_root,
            chrome_major: picket_provider_sdk::user_agent::chrome_major(),
            web_listener: state
                .services
                .get()
                .map(|s| crate::edges::render::CoreWebListener {
                    admin: std::net::SocketAddr::new(s.admin.ip(), s.admin_ui_port),
                    tls: s.tls,
                    managed: state.web_cert.get().is_some(),
                }),
            core_ips: crate::net::local_lan_ips(&state.core_ips()),
            unifi,
            model: Arc::new(model.clone()),
        })
    }
}

/// The bundle heads core names before per-edge budgets: each bundle's current head (the version
/// its last build published). Per edge, [`crate::compiler::budget`] keeps
/// an edge on its head where a newer one would pass its `bundle_budget_mib`.
pub fn current_bundle_heads(c: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    crate::compiler::store::current_heads(c)
}

/// Each edge's secrets key (`edge_keys`); a row that doesn't check out is left out.
pub fn edge_keys(c: &Connection) -> rusqlite::Result<BTreeMap<String, EdgeKey>> {
    let mut st = c.prepare("SELECT edge_id, key_id, x25519_public, mlkem768_public FROM edge_keys")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (edge, id, x25519, mlkem768) = row?;
        let k = picket_api::session::EdgeSecretsKey { id, x25519, mlkem768 };
        if let Some(public) = picket_api::envelope::reported_public(&k) {
            out.insert(edge, EdgeKey { id: k.id, public });
        }
    }
    Ok(out)
}

/// Records what `p` names in `edge_named`: a version keeps the time core first named it there while
/// core goes on naming it, and one named again after another starts anew (a config undone to an
/// earlier one has that one's id). A target no longer named is dropped.
fn name_versions(tx: &Transaction<'_>, p: &Published, now: &str) -> rusqlite::Result<()> {
    let named = p.named();
    let keep: BTreeSet<(String, String)> = named.iter().map(|(k, t, _)| (k.to_string(), t.clone())).collect();
    let existing: Vec<(String, String)> = {
        let mut st = tx.prepare("SELECT kind, target FROM edge_named WHERE edge_id = ?1")?;
        st.query_map([&p.edge], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (k, t) in existing {
        if !keep.contains(&(k.clone(), t.clone())) {
            tx.execute(
                "DELETE FROM edge_named WHERE edge_id = ?1 AND kind = ?2 AND target = ?3",
                params![p.edge, k, t],
            )?;
        }
    }
    for (kind, target, id) in named {
        tx.execute(
            "INSERT INTO edge_named(edge_id, kind, target, id, named_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(edge_id, kind, target) DO UPDATE SET id = excluded.id, named_at = excluded.named_at,
                active_at = NULL WHERE edge_named.id <> excluded.id",
            params![p.edge, kind, target, id, now],
        )?;
    }
    Ok(())
}

/// True when `have` lists `(kind, target, id)` among its active, previous or in-progress
/// versions.
pub fn have_lists(have: &Have, kind: &str, target: &str, id: &str) -> bool {
    let has = |m: &BTreeMap<String, Vec<String>>| m.get(target).is_some_and(|v| v.iter().any(|x| x == id));
    match kind {
        "config" => have.config.iter().any(|x| x == id) || have.in_progress.config.as_deref() == Some(id),
        "bundle" => has(&have.bundles) || has(&have.in_progress.bundles),
        "verdict_set" => has(&have.verdict_sets) || has(&have.in_progress.verdict_sets),
        "secrets" => have.secrets.iter().any(|x| x == id) || have.in_progress.secrets.as_deref() == Some(id),
        _ => true,
    }
}

/// Ends the pins a `have` report releases (storage.md §4): those served at or before the
/// manifest its `fetched` names that it no longer lists. Configs and envelopes whose pin ended,
/// and those it lists as active or previous, get `last_used_at` now. Call inside the status
/// transaction.
pub fn end_pins(tx: &Transaction<'_>, edge: &str, have: &Have, now: &str) -> rusqlite::Result<usize> {
    for id in &have.config {
        tx.execute(
            "UPDATE edge_configs SET last_used_at = ?2 WHERE config_id = ?1 AND edge_id = ?3",
            params![id, now, edge],
        )?;
    }
    for id in &have.secrets {
        tx.execute(
            "UPDATE edge_envelopes SET last_used_at = ?2 WHERE envelope_id = ?1 AND edge_id = ?3",
            params![id, now, edge],
        )?;
    }
    let Some(fetched) = have.fetched.as_deref() else {
        return Ok(0);
    };
    let seq: Option<i64> = match tx
        .query_row(
            "SELECT served_seq FROM edge_manifests WHERE manifest_id = ?1 AND edge_id = ?2",
            params![fetched, edge],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(seq) => seq.flatten(),
        // The pins it would end stay until the edge's next report. The edge's status matters more.
        Err(e) => {
            tracing::warn!(edge, error = %e, "cannot read which manifest the edge fetched; the pins that would end with it stay for now");
            None
        }
    };
    // An ETag may recur after a rollback. Only a receipt matching a
    // current pin on this edge can retire earlier release versions.
    if let Some(receipt) = have.release_receipt {
        tx.execute(
            "DELETE FROM edge_pins WHERE edge_id = ?1 AND kind IN ('release', 'guard_release') AND served_seq < ?2
             AND EXISTS (SELECT 1 FROM edge_pins WHERE edge_id = ?1 AND kind IN ('release', 'guard_release') AND served_seq = ?2)",
            params![edge, receipt],
        )?;
    }
    let Some(seq) = seq else { return Ok(0) };
    let rows: Vec<(String, String, String)> = {
        let mut st =
            tx.prepare("SELECT kind, target, id FROM edge_pins WHERE edge_id = ?1 AND served_seq <= ?2")?;
        st.query_map(params![edge, seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut ended = 0;
    for (kind, target, id) in rows {
        if have_lists(have, &kind, &target, &id) {
            continue;
        }
        tx.execute(
            "DELETE FROM edge_pins WHERE edge_id = ?1 AND kind = ?2 AND target = ?3 AND id = ?4",
            params![edge, kind, target, id],
        )?;
        match kind.as_str() {
            "config" => {
                tx.execute(
                    "UPDATE edge_configs SET last_used_at = ?2 WHERE config_id = ?1",
                    params![id, now],
                )?;
            }
            "secrets" => {
                tx.execute(
                    "UPDATE edge_envelopes SET last_used_at = ?2 WHERE envelope_id = ?1",
                    params![id, now],
                )?;
            }
            _ => {}
        }
        ended += 1;
    }
    Ok(ended)
}

/// Raises `bundle_over_budget` for each bundle an edge stays behind on, that holds its config or
/// that a new edge runs without, and for verdict sets that alone don't fit, and resolves the edge's others (bundles.md §2 Budget; core.md
/// §9): an alert stays open while the edge can't take the bundle's current head.
async fn over_budget_alerts(
    state: &SharedState,
    budgets: Vec<(String, crate::compiler::budget::Resolved)>,
) -> CoreResult<()> {
    if budgets.is_empty() {
        return Ok(());
    }
    if budgets
        .iter()
        .all(|(_, r)| r.kept.is_empty() && r.verdict_directory_hold.is_none() && r.hold.is_none())
    {
        // Nothing over budget: write only when an over-budget alert of these edges is open (or
        // resolved by hand: it fits now, so it settles).
        let edges: Vec<String> = budgets.iter().map(|(e, _)| e.clone()).collect();
        let open: i64 = state
            .db
            .read(move |c| {
                let mut n = 0i64;
                for e in &edges {
                    n += c.query_row(
                        "SELECT count(*) FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1)
                           AND kind = 'bundle_over_budget' AND edge_id = ?1",
                        [e],
                        |r| r.get::<_, i64>(0),
                    )?;
                }
                Ok::<_, CoreError>(n)
            })
            .await?;
        if open == 0 {
            return Ok(());
        }
    }
    let alerts = state.alerts.clone();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let mut ch = crate::alerts::Changes::default();
            for (edge, r) in &budgets {
                let prefix = format!("bundle_over_budget:{edge}:");
                let edge_name = names::edge(edge);
                if let Some(required) = r.verdict_directory_hold {
                    let key = format!("{prefix}verdict:directories");
                    let details = serde_json::json!({"edge": edge, "directory_bytes": required,
                        "budget_bytes": r.budget, "changes_waiting": true});
                    let spec = crate::alerts::RaiseSpec::new(
                        "bundle_over_budget",
                        crate::alerts::Severity::Warning,
                        key,
                        format!("The verdict sets edge {edge_name}'s lookup providers need don't fit its bundle budget. Its configuration changes are waiting."),
                        details,
                    )
                    .edge(edge.clone());
                    alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                    // Bundle fallbacks have not been evaluated while the directories alone
                    // exceed the limit. Leave their existing alerts until the next evaluation.
                    if r.sets_overlay <= r.overlay_budget {
                        let fits = serde_json::json!({"fits": true});
                        alerts.resolve_in(&tx, &format!("{prefix}verdict:overlays"), Some(&fits), &mut ch)?;
                    }
                    continue;
                }
                let mut keep: BTreeSet<String> = BTreeSet::new();
                if r.hold == Some(Hold::VerdictSets) {
                    let key = format!("{prefix}verdict:overlays");
                    keep.insert(key.clone());
                    let spec = crate::alerts::RaiseSpec::new(
                        "bundle_over_budget",
                        crate::alerts::Severity::Warning,
                        key,
                        format!("The overlays of the verdict sets edge {edge_name}'s lookup providers need don't fit its overlay budget. Its configuration changes are waiting."),
                        serde_json::json!({"edge": edge, "overlay_bytes": r.sets_overlay,
                            "overlay_budget_bytes": r.overlay_budget, "changes_waiting": true}),
                    )
                    .edge(edge.clone());
                    alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                }
                for (bundle, kept, wanted) in &r.kept {
                    let key = format!("{prefix}{bundle}");
                    keep.insert(key.clone());
                    let waiting = r.hold.is_some();
                    let which = match (r.total > r.budget, r.overlay > r.overlay_budget) {
                        (true, true) => "bundle and overlay budgets",
                        (false, true) => "overlay budget",
                        _ => "bundle budget",
                    };
                    let named = names::bundle(bundle);
                    let title = if waiting {
                        format!("Bundle {named} doesn't fit edge {edge_name}'s {which}; config changes for the edge are waiting")
                    } else if kept.is_empty() {
                        format!("Bundle {named} doesn't fit edge {edge_name}'s {which}; the edge runs without it for now")
                    } else {
                        format!("Bundle {named}'s new version doesn't fit edge {edge_name}'s {which}; the edge stays on its version")
                    };
                    let spec = crate::alerts::RaiseSpec::new(
                        "bundle_over_budget",
                        crate::alerts::Severity::Warning,
                        key,
                        title,
                        serde_json::json!({
                            "edge": edge, "bundle": bundle, "kept_head": kept, "wanted_head": wanted,
                            "budget_bytes": r.budget, "named_bytes": r.total, "changes_waiting": waiting,
                            "overlay_budget_bytes": r.overlay_budget, "overlay_bytes": r.overlay,
                            "compaction_requested": r.compact.contains_key(bundle),
                        }),
                    )
                    .edge(edge.clone())
                    .bundle(bundle.clone());
                    alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                }
                let open: Vec<String> = {
                    let mut st = tx.prepare(
                        "SELECT dedupe_key FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1)
                           AND kind = 'bundle_over_budget' AND edge_id = ?1",
                    )?;
                    st.query_map([edge], |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()?
                };
                // While the verdict sets hold, no bundle is evaluated: the alert of one the edge needs
                // stays until one is.
                let evaluated = |k: &str| {
                    let bundle = k.strip_prefix(&prefix).unwrap_or_default();
                    r.hold != Some(Hold::VerdictSets) || !r.heads.contains_key(bundle)
                };
                for k in open {
                    if !keep.contains(&k) && evaluated(&k) {
                        alerts.resolve_in(&tx, &k, Some(&serde_json::json!({"fits": true})), &mut ch)?;
                    }
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

/// Publish a lease only if its assignment is available for download.
async fn store_assignment(state: &AppState, edge: &str, es: &mut EdgeState) -> CoreResult<()> {
    if let Err(e) = crate::unifi::keep_issued(state, edge, es.unifi_issued.as_deref()).await {
        if es.unifi_issued.is_none() {
            // The edge still learns that it has none. The next render notes it.
            tracing::warn!(edge, error = %e, "noting that no UniFi assignment is issued failed");
            return Ok(());
        }
        es.requests.assignment = None;
        es.unifi_issued = None;
        return Err(e);
    }
    Ok(())
}

/// The hold while a lookup scope names a bundle that has no head for the edge. Not for an edge's first
/// config: without one the edge answers no name at all, and with it only the lookups concerned are
/// held up (docs/decisions/0031). A bundle that the running config already names in a scope without a head
/// holds nothing either: the other bundles of a new edge would wait for it.
fn unbuilt_held(
    model: &crate::config::Model,
    heads: &BTreeMap<String, String>,
    running: &Published,
) -> Option<Held> {
    let already = running.config.scope_bundles();
    let already = |b: &str| already.contains(b) && !running.manifest.bundles.contains_key(b);
    let missing: Vec<String> = super::render::scope_bundles(model)
        .into_iter()
        .filter(|b| !heads.contains_key(b) && !already(b))
        .collect();
    (!missing.is_empty()).then(|| Held {
        reason: HeldReason::UnbuiltBundle,
        message: unbuilt_message(&missing),
    })
}

fn unbuilt_message(missing: &[String]) -> Reason {
    let named = missing
        .iter()
        .take(MAX_NAMED)
        .map(|b| Reason::default().bundle(b));
    let more = match missing.len().saturating_sub(MAX_NAMED) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Reason::from("The scope of a lookup before answering names ")
        .then(&Reason::join(named, ", "))
        .text(more)
        .text(", which has no published build yet. Core keeps serving the current configuration, and other changes wait. Secrets and requests still go out.")
}

fn unsupported_held(why: &str) -> Held {
    Held {
        reason: HeldReason::UnsupportedRelease,
        message: format!(
            "Edge {why}. Reinstall a supported release on the device. Core is holding new policy and updates."
        )
        .into(),
    }
}

fn missing_module_held(published: &Published, reported: Option<&[String]>) -> Option<Held> {
    published
        .config
        .lookup_providers
        .iter()
        .find_map(|(provider, cfg)| {
            (!super::render::supports_lookup(reported, &cfg.module))
                .then(|| {
                    Held::of_render(&RenderError::MissingModule {
                        edge: published.edge.clone(),
                        module: cfg.module.clone(),
                        provider: provider.clone(),
                    })
                })
                .flatten()
        })
}

fn unsupported_edge(es: &EdgeState, def: &crate::config::model::EdgeDef) -> Option<Decision> {
    let why = es
        .running
        .version
        .as_deref()
        .and_then(crate::instance::unsupported_release)?;
    Some(Decision {
        fingerprint: def.key.clone(),
        held: Some(unsupported_held(&why)),
        ..Decision::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_inputs() -> SharedInputs {
        SharedInputs {
            revision: 0,
            secrets: BTreeMap::new(),
            keys: BTreeMap::new(),
            own_heads: BTreeSet::new(),
            bundle_heads: BTreeMap::new(),
            head_sizes: BTreeMap::new(),
            needed: BTreeSet::new(),
            overlay_parts: BTreeMap::new(),
            verdict_sets: BTreeMap::new(),
            verdict_directories: 0,
            verdict_overlays: BTreeMap::new(),
            release: None,
            guard_release: None,
            lanca_root: String::new(),
            chrome_major: 0,
            web_listener: None,
            core_ips: Vec::new(),
            unifi: crate::unifi::Inputs::default(),
            model: Arc::new(crate::config::Model::default()),
        }
    }

    fn rendered(secrets: &[(&str, &str)], unavailable: &[&str]) -> Rendered {
        Rendered {
            config: EdgeConfig::default(),
            config_bytes: Vec::new(),
            config_id: String::new(),
            manifest: picket_api::edge_config::Manifest::default(),
            secrets: secrets
                .iter()
                .map(|(n, r)| (n.to_string(), r.to_string()))
                .collect(),
            missing_heads: Vec::new(),
            missing_verdict_sets: Vec::new(),
            missing_secrets: Vec::new(),
            unavailable_secrets: unavailable.iter().map(|n| n.to_string()).collect(),
            retire: Vec::new(),
        }
    }

    fn sealed(key: &str, revisions: &[(&str, &str)]) -> Sealed {
        Sealed {
            id: "e".repeat(64),
            key: key.into(),
            revisions: revisions
                .iter()
                .map(|(n, r)| (n.to_string(), r.to_string()))
                .collect(),
            bytes: Bytes::new(),
        }
    }

    /// Decision record 0131, Sealing: nothing without references; never plaintext without a
    /// key; the same envelope while its revisions and key hold, or while a source can't answer
    /// for a value it holds (the edge keeps a credential that still works); a new one otherwise.
    #[test]
    fn the_envelope_is_resealed_only_when_its_revisions_or_key_change() {
        let k = EdgeKey {
            id: "k1".into(),
            public: picket_api::envelope::PublicKey::new(
                [7; picket_api::envelope::X25519_PUBLIC_LEN],
                [7; picket_api::envelope::ML_KEM_768_PUBLIC_LEN],
            ),
        };
        assert_eq!(
            plan_envelope(&rendered(&[], &[]), Some(&k), None),
            EnvelopePlan::None
        );
        let r1 = rendered(&[("tok", "r1")], &[]);
        assert_eq!(plan_envelope(&r1, None, None), EnvelopePlan::WaitingForKey);
        assert_eq!(plan_envelope(&r1, Some(&k), None), EnvelopePlan::Seal);
        let cur = sealed("k1", &[("tok", "r1")]);
        assert_eq!(plan_envelope(&r1, Some(&k), Some(&cur)), EnvelopePlan::Keep);
        // A rotation, and a new key.
        let r2 = rendered(&[("tok", "r2")], &[]);
        assert_eq!(plan_envelope(&r2, Some(&k), Some(&cur)), EnvelopePlan::Seal);
        let k2 = EdgeKey {
            id: "k2".into(),
            public: picket_api::envelope::PublicKey::new(
                [8; picket_api::envelope::X25519_PUBLIC_LEN],
                [8; picket_api::envelope::ML_KEM_768_PUBLIC_LEN],
            ),
        };
        assert_eq!(plan_envelope(&r1, Some(&k2), Some(&cur)), EnvelopePlan::Seal);
        // The source of a value it holds can't answer: kept, even with another value changed.
        let down = rendered(&[("other", "o2")], &["tok"]);
        let cur2 = sealed("k1", &[("tok", "r1"), ("other", "o1")]);
        assert_eq!(plan_envelope(&down, Some(&k), Some(&cur2)), EnvelopePlan::Keep);
        // Also once the edge's key changed: core can't seal that value again, so the envelope
        // stays and the edge opens it with its previous key.
        assert_eq!(plan_envelope(&down, Some(&k2), Some(&cur2)), EnvelopePlan::Keep);
        // A reference that has no answer yet and no value held: nothing to keep or seal.
        assert_eq!(
            plan_envelope(&rendered(&[], &["tok"]), Some(&k), None),
            EnvelopePlan::None
        );
        // A secret no longer referenced: the envelope goes.
        assert_eq!(
            plan_envelope(&rendered(&[], &[]), Some(&k), Some(&cur)),
            EnvelopePlan::None
        );
    }

    #[test]
    fn explains_a_required_directory_hold_even_before_first_publication() {
        let resolved = crate::compiler::budget::Resolved {
            verdict_directory_hold: Some(8 * MIB + 1),
            budget: 8 * MIB,
            ..Default::default()
        };
        for has_current in [false, true] {
            let held = Decision::of_budget("key", has_current, &resolved).held.unwrap();
            assert_eq!(held.reason, HeldReason::OverBudget);
            assert!(
                held.message.contains("budget of 8 MiB")
                    && held
                        .message
                        .contains("under Memory, raise Bundles (MiB) to at least 9."),
                "{}",
                held.message
            );
            let overlays = crate::compiler::budget::Resolved {
                hold: Some(Hold::VerdictSets),
                ..Default::default()
            };
            let held = Decision::of_budget("key", has_current, &overlays).held.unwrap();
            assert!(
                held.message
                    .contains("raise Changes since build (MiB) in the gateway's Settings, under Memory."),
                "{}",
                held.message
            );
        }
    }

    #[test]
    fn a_held_message_keeps_its_last_sentence_with_the_longest_names() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE bundles (id TEXT, name TEXT); CREATE TABLE lookup_providers (id TEXT, name TEXT)",
        )
        .unwrap();
        // As long as a name can be (`config::validate::MAX_NAME` characters).
        let name = "\u{1f6ab}".repeat(crate::config::validate::MAX_NAME);
        let ids: Vec<String> = (0..9).map(|i| format!("list-{i}")).collect();
        for id in &ids {
            for table in ["bundles", "lookup_providers"] {
                let sql = format!("INSERT INTO {table} VALUES (?1, ?2)");
                c.execute(&sql, [id, &name]).unwrap();
            }
        }
        let max = crate::compiler::budget::Resolved {
            hold: Some(Hold::Bundle(ids[0].clone())),
            total: u64::MAX,
            budget: u64::MAX,
            overlay: u64::MAX,
            overlay_budget: u64::MAX,
            ..Default::default()
        };
        let module = RenderError::MissingModule {
            edge: "e".into(),
            module: "m".repeat(64),
            provider: ids[0].clone(),
        };
        for (message, names, end) in [
            (
                Decision::of_budget("key", true, &max).held.unwrap().message,
                1,
                "still go out.",
            ),
            (
                Held::of_render(&module).unwrap().message,
                1,
                "holds the new configuration back",
            ),
            (unbuilt_message(&ids), MAX_NAMED, "and 4 more, which has"),
            (unbuilt_message(&ids), MAX_NAMED, "still go out."),
        ] {
            let text = names::held(Some(&c), &message);
            assert_eq!(text.matches(&name).count(), names, "{text}");
            assert!(
                text.ends_with(end) || (!end.ends_with('.') && text.contains(end)),
                "{text}"
            );
        }
    }

    /// README §2 Bounded: the periodic render marks every edge without waking the loop. It used
    /// to trigger itself, which left a stored permit, so the wait after each periodic render
    /// returned at once for an empty turn. On the paused clock: each wait takes a full period.
    #[tokio::test(start_paused = true)]
    async fn an_idle_render_loop_waits_a_period_between_renders() {
        let p = Publisher::new(DEBOUNCE);
        let stop = tokio_util::sync::CancellationToken::new();
        let mut every = tokio::time::interval(RENDER_EVERY);
        every.tick().await;
        let t0 = tokio::time::Instant::now();
        for turn in 1..=3u32 {
            assert!(p.wait(&stop, &mut every).await);
            assert_eq!(t0.elapsed(), RENDER_EVERY * turn, "turn {turn}");
            let dirty = p.take_dirty();
            assert!(
                matches!(dirty, Dirty::All),
                "turn {turn}: the periodic render marks every edge"
            );
        }
        // A trigger still wakes it at once.
        p.trigger(Some("e1"));
        assert!(p.wait(&stop, &mut every).await);
        assert_eq!(t0.elapsed(), RENDER_EVERY * 3);
        stop.cancel();
        assert!(!p.wait(&stop, &mut every).await);
    }

    /// #144 item 16: a failed render re-marks its edges under the lock that clears `rendering`,
    /// so an observer sampling [`Publisher::idle`] while renders fail and retry never reads idle.
    #[test]
    fn idle_never_reads_true_while_a_failed_render_retries() {
        use std::sync::atomic::AtomicBool;

        let p = Arc::new(Publisher::new(DEBOUNCE));
        p.trigger(Some("e1"));
        let done = Arc::new(AtomicBool::new(false));
        let observer = std::thread::spawn({
            let (p, done) = (Arc::clone(&p), Arc::clone(&done));
            move || {
                let mut idle_seen = false;
                while !done.load(Ordering::Acquire) {
                    idle_seen |= p.idle();
                }
                idle_seen
            }
        });
        for _ in 0..20_000 {
            let Dirty::Some(edges) = p.take_dirty() else {
                panic!("the retry re-marked e1");
            };
            p.finish_render(Some(Some(edges)));
        }
        done.store(true, Ordering::Release);
        assert!(!observer.join().unwrap(), "idle while a retry was pending");
        assert!(!p.idle());
        p.take_dirty();
        p.finish_render(None);
        assert!(p.idle());
    }

    #[test]
    fn refresh_failure_backoff_is_scoped_to_edge_key_and_window() {
        let p = Publisher::new(DEBOUNCE);
        let t0 = tokio::time::Instant::now();
        assert!(matches!(p.decision_for("e1", "fp1", t0), CachedDecision::Miss));

        p.record_refresh_failure("e1", "fp1", t0);
        assert!(matches!(
            p.decision_for("e1", "fp1", t0 + Duration::from_secs(1)),
            CachedDecision::Backoff
        ));
        // A different key for the same edge (valid replacement) or another edge is not backed off.
        assert!(matches!(
            p.decision_for("e1", "fp2", t0 + Duration::from_secs(1)),
            CachedDecision::Miss
        ));
        assert!(matches!(
            p.decision_for("e2", "fp1", t0 + Duration::from_secs(1)),
            CachedDecision::Miss
        ));
        // Backoff expires at RETRY_AFTER.
        assert!(matches!(
            p.decision_for("e1", "fp1", t0 + RETRY_AFTER),
            CachedDecision::Miss
        ));
        // A recorded decision for the key takes precedence even if an earlier failure was noted.
        p.record_refresh_failure("e1", "fp1", t0 + RETRY_AFTER);
        if let Ok(mut cur) = p.current.lock() {
            cur.decisions.insert(
                "e1".into(),
                Decision {
                    fingerprint: "fp1".into(),
                    ..Decision::default()
                },
            );
        }
        assert!(matches!(
            p.decision_for("e1", "fp1", t0 + RETRY_AFTER + Duration::from_secs(1)),
            CachedDecision::Ready(None, _)
        ));
    }

    /// Trial bundles share what the mandatory ones leave of either budget: one that no longer fits beside
    /// those before it is left out, and a smaller one after it still gets in.
    #[test]
    fn trial_bundles_share_the_room_that_is_left() {
        use crate::compiler::{budget::Resolved, store::HeadSize};
        let bundle = |id: &str| {
            let def = serde_json::json!({"id": id, "name": id});
            (id.to_owned(), serde_json::from_value(def).unwrap())
        };
        let profile = serde_json::json!({"id": "p", "name": "p", "trial_bundles": ["a", "b", "c", "gone"]});
        let model = crate::config::Model {
            profiles: [("p".to_owned(), serde_json::from_value(profile).unwrap())].into(),
            bundles: ["a", "b", "c", "gone"].map(bundle).into(),
            ..Default::default()
        };
        // The room left is 100 in both budgets.
        for overlay in [false, true] {
            let size = |n: u64| HeadSize {
                mem_bytes: if overlay { 1 } else { n },
                overlay_bytes: if overlay { n } else { 0 },
            };
            let shared = SharedInputs {
                bundle_heads: ["a", "b", "c"].map(|b| (b.into(), format!("head-{b}"))).into(),
                head_sizes: [("head-a", 60), ("head-b", 60), ("head-c", 40)]
                    .map(|(h, n)| (h.into(), size(n)))
                    .into(),
                ..no_inputs()
            };
            let resolved = Resolved {
                total: 900,
                budget: 1000,
                overlay: 400,
                overlay_budget: 500,
                ..Resolved::default()
            };
            let mut heads = BTreeMap::from([("block".to_owned(), "head-block".to_owned())]);
            let omitted = Publisher::admit_optional_trials(&model, &shared, &resolved, &mut heads);
            assert_eq!(omitted, ["b"], "overlay {overlay}");
            assert_eq!(heads.keys().collect::<Vec<_>>(), ["a", "block", "c"]);
        }
    }

    /// #748 items 3 & 9: When `EnvelopePlan::Keep` retains the existing envelope because another
    /// required secret is unavailable, `candidate` never publishes a new `api_key_revision` with
    /// an old envelope and never allows a replacement controller to receive its predecessor's key.
    #[test]
    fn candidate_keeps_controller_key_revision_and_envelope_consistent() {
        let k = EdgeKey {
            id: "k1".into(),
            public: picket_api::envelope::PublicKey::new(
                [7; picket_api::envelope::X25519_PUBLIC_LEN],
                [7; picket_api::envelope::ML_KEM_768_PUBLIC_LEN],
            ),
        };
        let mut shared = SharedInputs {
            keys: BTreeMap::from([("e1".into(), k)]),
            ..no_inputs()
        };
        shared.secrets.insert(
            "unifi_key".into(),
            Read::Value {
                value: "new-secret".into(),
                revision: "r2".into(),
            },
        );
        shared.secrets.insert(
            "other_sec".into(),
            Read::Unavailable("external secret source unreachable".into()),
        );

        let make_ctrl = |url: &str, generation: &str, rev: &str| picket_api::unifi::ControllerConfig {
            generation: generation.into(),
            url: url.into(),
            api_key: format!("{}unifi_key}}", picket_lookup::secrets::SECRET_PREFIX),
            api_key_revision: rev.into(),
            ..Default::default()
        };

        let mut cur_cfg = EdgeConfig::default();
        cur_cfg.unifi.controller = Some(make_ctrl("https://192.0.2.1", "g1", "r1"));
        let cur_env = Arc::new(sealed("k1", &[("unifi_key", "r1"), ("other_sec", "o1")]));
        let current = Published {
            edge: "e1".into(),
            id: "1".repeat(64),
            bytes: Bytes::new(),
            published_at: String::new(),
            manifest: Manifest::default(),
            config_id: "2".repeat(64),
            config_bytes: Bytes::new(),
            config_published_at: String::new(),
            config_revision: None,
            config: Arc::new(cur_cfg),
            wanted_secrets: cur_env.revisions.clone(),
            envelope: Some(Arc::clone(&cur_env)),
            waiting_for_key: false,
            missing_heads: Vec::new(),
            missing_verdict_sets: Vec::new(),
            missing_secrets: Vec::new(),
            unavailable_secrets: Vec::new(),
            omitted_trials: Vec::new(),
        };

        // 1. Same controller & generation with external rotation (r1 -> r2) while other_sec is
        //    unavailable: candidate keeps cur_env (r1) and reverts api_key_revision to r1 so the
        //    published config and envelope remain consistent.
        let mut r_same_gen = rendered(&[("unifi_key", "r2")], &["other_sec"]);
        r_same_gen.config.unifi.controller = Some(make_ctrl("https://192.0.2.1", "g1", "r2"));
        let cand = candidate("e1", r_same_gen, &shared, Some(&current), Decision::default()).unwrap();
        assert_eq!(
            cand.r.config.unifi.controller.as_ref().unwrap().api_key_revision,
            "r1",
            "must revert api_key_revision to match the kept envelope"
        );
        assert_eq!(cand.envelope.as_ref().unwrap().revisions["unifi_key"], "r1");
        assert_eq!(
            cand.r.manifest.config,
            picket_api::ids::object_id(&cand.r.config_bytes)
        );

        // 2. Rotated generation (g1 -> g2) while other_sec is unavailable: cannot seal r2 and must
        //    not publish (g2, r2) with old envelope r1 -> returns CannotSeal so publisher holds.
        let mut r_new_gen = rendered(&[("unifi_key", "r2")], &["other_sec"]);
        r_new_gen.config.unifi.controller = Some(make_ctrl("https://192.0.2.1", "g2", "r2"));
        let err = candidate("e1", r_new_gen, &shared, Some(&current), Decision::default())
            .err()
            .expect("new generation with unsealable key must not publish mismatched envelope");
        assert!(matches!(err, RenderError::CannotSeal { .. }), "{err}");

        // 3. Replacement controller (url1 -> url2, g1 -> g2) while unifi_key itself is unavailable:
        //    must return CannotSeal and never send predecessor's sealed key to replacement console.
        let mut r_replaced = rendered(&[], &["unifi_key", "other_sec"]);
        r_replaced.config.unifi.controller = Some(make_ctrl("https://192.0.2.2", "g2", ""));
        let err = candidate("e1", r_replaced, &shared, Some(&current), Decision::default())
            .err()
            .expect("replacement controller must not reuse predecessor's key");
        assert!(matches!(err, RenderError::CannotSeal { .. }), "{err}");

        // 4. Absent controller secret alongside another already-sealed secret ("nothing changed"
        //    EnvelopePlan::Keep): must still publish with an empty api_key_revision instead of
        //    freezing the edge with CannotSeal.
        let mut cur_absent_cfg = EdgeConfig::default();
        cur_absent_cfg.unifi.controller = Some(make_ctrl("https://192.0.2.1", "g1", ""));
        let cur_other_env = Arc::new(sealed("k1", &[("other_sec", "o1")]));
        let current_other = Published {
            config: Arc::new(cur_absent_cfg),
            wanted_secrets: cur_other_env.revisions.clone(),
            envelope: Some(Arc::clone(&cur_other_env)),
            ..current
        };
        let mut r_absent = rendered(&[("other_sec", "o1")], &[]);
        r_absent.missing_secrets.push("unifi_key".into());
        r_absent.config.unifi.controller = Some(make_ctrl("https://192.0.2.1", "g1", ""));
        let cand = candidate("e1", r_absent, &shared, Some(&current_other), Decision::default())
            .expect("absent controller key must not block policy updates while another secret is sealed");
        assert_eq!(
            cand.r.config.unifi.controller.as_ref().unwrap().api_key_revision,
            ""
        );
        assert_eq!(cand.envelope.as_ref().unwrap().revisions["other_sec"], "o1");
    }
}
