//! The UniFi routes of the UI API (`/api/ui/v1/unifi/…`):
//!
//! | Route | What |
//! |---|---|
//! | `GET controllers`, `GET`, `PUT controllers/{edge}` | each edge's own single-site controller |
//! | `GET status` | per edge: its controller's reads, its snapshot's age, its assignment |
//! | `GET networks`, `clients`, `devices` (`?edge=`) | the snapshots' objects, with bindings and effective profiles |
//! | `GET known-devices` | every client and device with an ID, by name: what a device filter offers |
//! | `GET bindings` (`?edge=`), `POST bindings` | the bindings; a previewed set of changes saved, all or none |
//! | `POST preview` | what binding changes would change, without saving them |
//! | `GET profile-usage` (`?profile=`) | what each profile serves: its networks, its groups and tags and their members |
//! | `GET writes`, `POST writes` (`202`) | controller writes and how far each got |
//! | `GET network-policies` (`?edge=`), `PUT network-policies` | each network's DNS redirection and destination access, with what the edges proved and the NAT work; one policy changed |
//! | `DELETE network-policies/cleanup/{marker}` | dismiss a NAT rule Picket can't prove gone |

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use picket_api::unifi::{
    self as wire, Assignment, Capabilities, ClientInfo, ControllerError, ControllerWrite, DeviceInfo,
    GroupKind, Network, Source, WriteOp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Binding, BindingState, Controller, Inputs, Snapshot, store};
use crate::config::Model;
use crate::error::{CoreError, CoreResult};
use crate::state::{AppState, SharedState};
use crate::web::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::web::openapi::{Op, Routes};

/// Fewest and most seconds between periodic reads.
pub const MIN_REFRESH_S: u32 = 60;
pub const MAX_REFRESH_S: u32 = 3600;
/// Most changes a preview lists per edge.
pub const MAX_PREVIEW_CHANGES: usize = 500;
/// Most writes `GET writes` lists.
pub const MAX_WRITES_LISTED: usize = 200;

// ---------------------------------------------------------------------------------------------
// Controller

/// `PUT unifi/controllers/{edge}`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControllerBody {
    /// `https://<host>[:port]` of the UniFi OS console: a single-site controller, such as the
    /// UniFi gateway's own Network application. The edge refuses a controller that lists more
    /// than one site (`multi_site_unsupported`).
    pub url: String,
    /// The name of the secret holding the API key (set with `PUT secrets/{name}`; responses return the secret name, never its value).
    pub api_key_secret: String,
    /// A trust store (id) the controller's certificate chains to, for a private CA.
    #[serde(default)]
    pub trust_store: Option<String>,
    /// The SHA-256 of the controller's leaf certificate (DER), 64 lowercase hex digits: explicit
    /// trust in a self-signed console certificate.
    #[serde(default)]
    pub pin_sha256: Option<String>,
    /// Seconds between periodic reads, 60 to 3600 (default 300).
    #[serde(default)]
    #[schemars(range(min = MIN_REFRESH_S, max = MAX_REFRESH_S))]
    pub refresh_s: Option<u32>,
    /// How long after its read an assignment may grant access, 900 to 604800 seconds (default
    /// 86400), and at least twice `refresh_s`.
    #[serde(default)]
    #[schemars(range(min = wire::MIN_MAX_AGE_S, max = wire::MAX_MAX_AGE_S))]
    pub max_age_s: Option<u64>,
}

/// An edge's controller.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ControllerView {
    /// The edge: the only one that talks to this controller.
    pub edge: String,
    pub url: String,
    pub api_key_secret: String,
    /// The secret has a value.
    pub api_key_set: bool,
    /// Changes with the console, key or trust: bindings made under another generation don't
    /// apply until confirmed again. Opaque.
    pub generation: String,
    pub trust_store: Option<String>,
    pub pin_sha256: Option<String>,
    pub refresh_s: u32,
    pub max_age_s: u64,
    pub updated_at: String,
}

fn controller_view(c: &Controller, model: &Model, secrets: &BTreeMap<String, bool>) -> ControllerView {
    let api_key_set = model.secrets.get(&c.api_key_secret).is_some_and(|s| s.has_value)
        || secrets.get(&c.api_key_secret).copied().unwrap_or(false);
    ControllerView {
        edge: c.edge.clone(),
        url: c.url.clone(),
        api_key_secret: c.api_key_secret.clone(),
        api_key_set,
        generation: c.generation.clone(),
        trust_store: c.trust_store.clone(),
        pin_sha256: c.pin_sha256.clone(),
        refresh_s: c.refresh_s,
        max_age_s: c.max_age_s,
        updated_at: c.updated_at.clone(),
    }
}

async fn external_secret_presence(s: &SharedState) -> CoreResult<BTreeMap<String, bool>> {
    Ok(s.config
        .secret_sources()
        .list_external()
        .await?
        .into_iter()
        .map(|e| (e.name, e.has_value))
        .collect())
}

/// Checks `edge`'s controller body against `model`.
pub fn check_controller(edge: &str, b: &ControllerBody, model: &Model, now: &str) -> CoreResult<Controller> {
    check_controller_with_secrets(edge, b, model, &BTreeMap::new(), now)
}

/// Checks `edge`'s controller body against `model` and any external secret sources.
fn check_controller_with_secrets(
    edge: &str,
    b: &ControllerBody,
    model: &Model,
    secrets: &BTreeMap<String, bool>,
    now: &str,
) -> CoreResult<Controller> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    if !model.edges.contains_key(edge) {
        return bad(format!("edge: no edge {edge:?}"));
    }
    // Kept as the parser writes it: every reader of it then sees the same host and port.
    let url = match url::Url::parse(&b.url) {
        Ok(u)
            if u.scheme() == "https"
                && u.host_str().is_some_and(|h| !h.is_empty())
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && matches!(u.path(), "" | "/") =>
        {
            u.as_str().trim_end_matches('/').to_owned()
        }
        _ => return bad("url: https://<host>[:port], without a path, credentials or query".into()),
    };
    if !model.secrets.contains_key(&b.api_key_secret) && !secrets.contains_key(&b.api_key_secret) {
        return bad(format!(
            "api_key_secret: no secret {:?} (set it with PUT secrets/{{name}} first)",
            b.api_key_secret
        ));
    }
    if b.pin_sha256.is_some() && b.trust_store.is_some() {
        // The edge trusts a pinned certificate alone: with a store too, it couldn't connect at
        // all.
        return bad("pin_sha256: either a pin or a trust store, not both".into());
    }
    if let Some(t) = &b.trust_store
        && !model.trust_stores.contains_key(t)
    {
        return bad(format!("trust_store: no trust store {t:?}"));
    }
    if b.pin_sha256
        .as_deref()
        .is_some_and(|p| !picket_api::ids::is_object_id(p))
    {
        return bad("pin_sha256: 64 lowercase hex digits".into());
    }
    let refresh_s = b.refresh_s.unwrap_or(wire::DEFAULT_REFRESH_S);
    if !(MIN_REFRESH_S..=MAX_REFRESH_S).contains(&refresh_s) {
        return bad(format!("refresh_s: {MIN_REFRESH_S} to {MAX_REFRESH_S}"));
    }
    let max_age_s = b.max_age_s.unwrap_or(wire::DEFAULT_MAX_AGE_S);
    if !(wire::MIN_MAX_AGE_S..=wire::MAX_MAX_AGE_S).contains(&max_age_s)
        || max_age_s < 2 * u64::from(refresh_s)
    {
        return bad(format!(
            "max_age_s: {} to {}, and at least twice refresh_s",
            wire::MIN_MAX_AGE_S,
            wire::MAX_MAX_AGE_S
        ));
    }
    Ok(Controller {
        generation: String::new(),
        edge: edge.to_owned(),
        url,
        api_key_secret: b.api_key_secret.clone(),
        trust_store: b.trust_store.clone(),
        pin_sha256: b.pin_sha256.clone(),
        refresh_s,
        max_age_s,
        updated_at: now.to_owned(),
        multi_site_refused: false,
        proven_url: String::new(),
    })
}

fn no_controller(edge: &str) -> ApiError {
    ApiError::not_found(format!("edge {edge:?} has no UniFi controller"))
}

async fn list_controllers(State(s): State<SharedState>) -> ApiResult<Json<Vec<ControllerView>>> {
    let model = s.config.model().await?;
    let secrets = external_secret_presence(&s).await?;
    let all =
        s.db.read(|c| store::controllers(c).map_err(CoreError::from))
            .await?;
    Ok(Json(
        all.iter().map(|c| controller_view(c, &model, &secrets)).collect(),
    ))
}

async fn get_controller(
    State(s): State<SharedState>,
    ApiPath(edge): ApiPath<String>,
) -> ApiResult<Json<ControllerView>> {
    let model = s.config.model().await?;
    let secrets = external_secret_presence(&s).await?;
    let e = edge.clone();
    let c =
        s.db.read(move |c| store::controller(c, &e).map_err(CoreError::from))
            .await?
            .ok_or_else(|| no_controller(&edge))?;
    Ok(Json(controller_view(&c, &model, &secrets)))
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ControllerEdit {
    /// Optional controller revision (`generation@updated_at`), or `new` for initial setup.
    revision: Option<String>,
}

async fn put_controller(
    State(s): State<SharedState>,
    ApiPath(edge): ApiPath<String>,
    ApiQuery(edit): ApiQuery<ControllerEdit>,
    ApiJson(body): ApiJson<ControllerBody>,
) -> ApiResult<Json<ControllerView>> {
    let now_ts = s.clock.now();
    let now = crate::util::ts(&now_ts);
    let e = edge.clone();
    let alerts = s.alerts.clone();
    let secrets = external_secret_presence(&s).await?;
    let secrets_tx = secrets.clone();
    let (c, model, ch, grant_edges) =
        s.db.write(move |db| {
            let tx = db.transaction()?;
            let model = crate::config::store::load_model(&tx)?;
            if let Some(expected) = edit.revision {
                let current = store::controller(&tx, &e)?
                    .map_or_else(|| "new".into(), |c| format!("{}@{}", c.generation, c.updated_at));
                if expected != current {
                    return Err(CoreError::ConflictCode(
                        "controller_changed",
                        "The controller settings changed. Reload before saving.".into(),
                    ));
                }
            }
            let checked = check_controller_with_secrets(&e, &body, &model, &secrets_tx, &now)?;
            let c = store::put_controller(&tx, &checked)?;
            let grant_edges = crate::edges::grants::recheck_pending_in(&tx, &model, now_ts)?;
            let mut ch = crate::alerts::Changes::default();
            crate::config::trust::reconcile_in(&tx, &alerts, &model, now_ts, &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>((c, model, ch, grant_edges))
        })
        .await?;
    s.alerts.announce(ch);
    crate::edges::grants::notify_rechecked(&s, &grant_edges).await;
    s.edges.publisher.trigger(Some(&edge));
    Ok(Json(controller_view(&c, &model, &secrets)))
}

// ---------------------------------------------------------------------------------------------
// Status

/// A controller read.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReadView {
    pub read_id: String,
    /// The edge that sent it.
    pub edge: String,
    pub started_at: String,
    /// When it completed (at most a minute later than `received_at`).
    pub observed_at: String,
    pub received_at: String,
    /// Every list of the controller's site was read in full.
    pub complete: bool,
    pub version: Option<String>,
    pub capabilities: Capabilities,
    /// Why it is incomplete; `multi_site_unsupported` for a controller with more than one site.
    pub error: Option<ControllerError>,
}

fn read_view(r: store::ReadRow) -> ReadView {
    ReadView {
        read_id: r.read_id,
        edge: r.edge,
        started_at: r.started_at,
        observed_at: r.observed_at,
        received_at: r.received_at,
        complete: r.complete,
        version: r.version,
        capabilities: r.capabilities,
        error: r.error,
    }
}

/// How old an edge's snapshot is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// Within the refresh rhythm.
    Fresh,
    /// Older than three refresh periods: reconciliation has stopped; still in force.
    Stale,
    /// Older than the shorter of the stored and current `max_age_s` (or dated ahead of core's clock): the edge refuses DNS.
    Expired,
    /// No complete read yet.
    Missing,
}

/// The site an edge's snapshot is of.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SiteStatus {
    /// The site's id, name and description, as the last complete read gave them.
    pub id: Option<String>,
    pub name: Option<String>,
    pub desc: Option<String>,
    /// The read its snapshot is.
    pub read_id: Option<String>,
    pub observed_at: Option<String>,
    pub age_s: Option<u64>,
    /// When assignments resting on it stop granting access.
    pub expires_at: Option<String>,
    pub freshness: Freshness,
    /// How many clients UniFi has that Picket doesn't list: offline and in no client group. It makes no
    /// difference to who gets DNS.
    pub clients_left_out: u32,
}

/// Where an edge's assignment stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentState {
    /// The edge applies the current assignment and its lease holds.
    Active,
    /// Issued; the edge hasn't reported applying it yet.
    Pending,
    /// The lease ended: the edge refuses DNS.
    Expired,
    /// None to issue: no complete read of the edge's controller yet.
    Missing,
}

/// Assignment changes that wait because core holds the edge's configuration back, and that one
/// lacks profiles they name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AssignmentWaiting {
    /// The profiles the edge's configuration lacks.
    pub profiles: Vec<String>,
    /// Why core holds the new configuration back.
    pub reason: String,
    /// Until when core sends the edge its previous assignment. `None` once it sends the current
    /// one: under that one the edge refuses the DNS of clients these profiles apply to.
    pub previous_until: Option<String>,
}

fn waiting(s: &AppState, edge: &str, c: &Controller, issued: &super::Issued) -> Option<AssignmentWaiting> {
    let (served, decision) = s.edges.publisher.served(edge);
    let (served, held) = (served?, decision.held?);
    let profiles = super::lacking(&issued.assignment, &served.config);
    (!profiles.is_empty()).then(|| AssignmentWaiting {
        profiles: profiles.into_iter().collect(),
        reason: held.message,
        previous_until: served
            .manifest
            .assignment
            .as_ref()
            .filter(|l| l.id != issued.lease.id)
            .map(|l| ts_of(super::handover_at(l, c.max_age_s))),
    })
}

/// An edge: its controller, its reads and snapshot, and its assignment.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeStatus {
    pub edge: String,
    pub name: String,
    pub controller: ControllerView,
    pub last_read: Option<ReadView>,
    pub last_complete_read: Option<ReadView>,
    /// Picket can change the controller: the last complete read is recent, and no read since found
    /// more than one site.
    pub ready: bool,
    pub site: SiteStatus,
    /// The assignment issued now (its id).
    pub assignment: Option<String>,
    pub lease_observed_at: Option<String>,
    pub lease_expires_at: Option<String>,
    /// The assignment the edge last reported applying, and since when.
    pub applied: Option<String>,
    pub applied_at: Option<String>,
    pub state: AssignmentState,
    /// Set while assignment changes wait for a configuration core holds back.
    pub waiting: Option<AssignmentWaiting>,
}

/// `GET unifi/status`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StatusView {
    /// Every edge (every edge with a controller).
    pub edges: Vec<EdgeStatus>,
}

fn ts_of(unix: i64) -> String {
    crate::util::ts(&jiff::Timestamp::from_second(unix).unwrap_or_default())
}

async fn status(State(s): State<SharedState>) -> ApiResult<Json<StatusView>> {
    let model = s.config.model().await?;
    let secrets = external_secret_presence(&s).await?;
    let inputs = super::inputs(&s).await?;
    let edges: Vec<String> = inputs.controllers.keys().cloned().collect();
    let (reads, states, names) =
        s.db.read(move |c| {
            let names: BTreeMap<String, (String, String, String)> = c
                .prepare("SELECT edge_id, site_id, name, descr FROM unifi_sites")?
                .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))?
                .collect::<rusqlite::Result<_>>()?;
            let mut reads = BTreeMap::new();
            for e in edges {
                reads.insert(e.clone(), store::last_reads(c, &e)?);
            }
            Ok::<_, CoreError>((reads, store::edge_states(c)?, names))
        })
        .await?;
    let now = s.clock.now();
    let mut reads = reads;
    let edges = inputs
        .controllers
        .values()
        .filter_map(|c| {
            let def = model.edges.get(&c.edge)?;
            let snap = inputs.snapshots.get(&c.edge);
            let age_s = snap.map(|x| u64::try_from((now - x.observed_at).as_secs()).unwrap_or(0));
            let freshness = match (snap, age_s) {
                (None, _) => Freshness::Missing,
                (Some(x), _) if x.ahead_of(now) || x.expires_at(c) <= now.as_second() => Freshness::Expired,
                (Some(_), Some(a)) if a >= u64::from(c.refresh_s) * super::STALE_REFRESHES => {
                    Freshness::Stale
                }
                _ => Freshness::Fresh,
            };
            let names = names.get(&c.edge);
            let site = SiteStatus {
                id: names.map(|n| n.0.clone()),
                name: names.map(|n| n.1.clone()),
                desc: names.map(|n| n.2.clone()),
                read_id: snap.map(|x| x.read_id.clone()),
                observed_at: snap.map(|x| crate::util::ts(&x.observed_at)),
                age_s,
                expires_at: snap.map(|x| ts_of(x.expires_at(c))),
                freshness,
                clients_left_out: snap.map_or(0, |x| x.inventory.clients_left_out),
            };
            let issued = super::issue(&inputs, &model, def);
            let (applied, applied_lease, applied_at) = states
                .get(&def.id)
                .map(|st| {
                    (
                        st.applied_id.clone(),
                        st.applied_lease.clone(),
                        st.applied_at.clone(),
                    )
                })
                .unwrap_or_default();
            let state = match &issued {
                None => AssignmentState::Missing,
                Some(i) if i.lease.expires_at <= now.as_second() => AssignmentState::Expired,
                Some(i) if super::lease_applied(applied_lease.as_ref(), &i.lease) => AssignmentState::Active,
                Some(_) => AssignmentState::Pending,
            };
            let (last, complete) = reads.remove(&c.edge).unwrap_or_default();
            Some(EdgeStatus {
                edge: def.id.clone(),
                name: def.name.clone(),
                controller: controller_view(c, &model, &secrets),
                ready: recent_read(c, complete.as_ref(), now).is_ok(),
                last_read: last.map(read_view),
                last_complete_read: complete.map(read_view),
                site,
                assignment: issued.as_ref().map(|i| i.lease.id.clone()),
                lease_observed_at: issued.as_ref().map(|i| ts_of(i.lease.observed_at)),
                lease_expires_at: issued.as_ref().map(|i| ts_of(i.lease.expires_at)),
                applied,
                applied_at,
                state,
                waiting: issued.as_ref().and_then(|i| waiting(&s, &def.id, c, i)),
            })
        })
        .collect();
    Ok(Json(StatusView { edges }))
}

// ---------------------------------------------------------------------------------------------
// Bindings

/// A binding with where it stands.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BindingView {
    pub id: String,
    /// The edge that owns it; the object is of its controller.
    pub edge: String,
    /// The network's controller id.
    pub object: String,
    pub profile: String,
    /// An additional profile the network's clients may name.
    pub additional: bool,
    /// The network's name in the edge's snapshot now.
    pub name: Option<String>,
    /// Its name when it was bound.
    pub name_at_bind: String,
    /// The name differs from the one it had when bound (the binding holds).
    pub renamed: bool,
    pub state: BindingState,
    pub created_at: String,
    pub updated_at: String,
}

fn binding_view(b: &Binding, model: &Model, inputs: &Inputs, all: &[Binding]) -> BindingView {
    let snap = inputs.snapshots.get(&b.edge);
    let name = snap.and_then(|s| super::network_name(&s.inventory, &b.object));
    BindingView {
        id: b.id.clone(),
        edge: b.edge.clone(),
        object: b.object.clone(),
        profile: b.profile.clone(),
        additional: b.additional,
        name: name.map(str::to_owned),
        name_at_bind: b.name_at_bind.clone(),
        renamed: name.is_some_and(|n| n != b.name_at_bind),
        state: super::binding_state(b, snap, model, all, inputs.generation(&b.edge)),
        created_at: b.created_at.clone(),
        updated_at: b.updated_at.clone(),
    }
}

/// A binding to add or change.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingBody {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// The binding this one changes: its object stays, and it is confirmed under the controller
    /// in force. Absent for a new one, whose id core sets.
    #[serde(default)]
    pub id: Option<String>,
    /// The edge that owns it; the network is of its controller.
    pub edge: String,
    /// The network's controller id (from `GET unifi/networks`).
    pub object: String,
    pub profile: String,
    /// An additional profile its clients may name, beside the network's own.
    #[serde(default)]
    pub additional: bool,
}

/// Checks `b` against the model, the snapshots and `all` (the other bindings, without the one it
/// replaces), and gives the binding to store.
pub fn check_binding(
    b: &BindingBody,
    id: String,
    model: &Model,
    inputs: &Inputs,
    all: &[Binding],
    now: &str,
) -> CoreResult<Binding> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    if !model.edges.contains_key(&b.edge) {
        return bad(format!("edge: no edge {:?}", b.edge));
    }
    if b.profile == wire::NONE_PROFILE {
        if b.additional {
            return bad("profile: \"none\" cannot be an additional profile".into());
        }
    } else if !model.profiles.contains_key(&b.profile) {
        return bad(format!("profile: no profile {:?}", b.profile));
    }
    let Some(generation) = inputs.generation(&b.edge).map(str::to_owned) else {
        return Err(CoreError::ConflictCode(
            "no_controller",
            format!("edge {:?} has no UniFi controller", b.edge),
        ));
    };
    if b.generation != generation {
        return Err(CoreError::ConflictCode(
            "controller_changed",
            "Reload the inventory and check the object on the current controller.".into(),
        ));
    }
    let Some(snap) = inputs.snapshots.get(&b.edge) else {
        return Err(CoreError::ConflictCode(
            "no_snapshot",
            format!("no complete read of edge {:?}'s controller yet", b.edge),
        ));
    };
    let Some(name) = super::network_name(&snap.inventory, &b.object) else {
        return Err(CoreError::ConflictCode(
            "object_missing",
            format!("edge {:?}'s controller has no network {:?}", b.edge, b.object),
        ));
    };
    if !super::network_usable(&snap.inventory, &b.object) {
        return Err(CoreError::ConflictCode(
            "network_disabled",
            format!(
                "network {:?} is disabled or a WAN: it serves no clients",
                b.object
            ),
        ));
    }
    let same = |x: &&Binding| x.edge == b.edge && x.object == b.object;
    if all
        .iter()
        .filter(same)
        .any(|x| x.profile == b.profile || (!x.additional && !b.additional))
    {
        return Err(CoreError::ConflictCode(
            "binding_exists",
            "the network already has this profile, or a profile of its own".into(),
        ));
    }
    if b.additional
        && !all
            .iter()
            .filter(same)
            .any(|x| !x.additional && x.generation == generation)
    {
        return Err(CoreError::ConflictCode(
            "needs_network_profile",
            "an additional profile needs the network's own profile first".into(),
        ));
    }
    let redirected = all.iter().filter(|x| x.edge == b.edge && !x.additional).count();
    if !b.additional && redirected >= picket_api::unifi_nat::MAX_REDIRECTED_NETWORKS {
        return Err(CoreError::ConflictCode(
            "too_many_networks",
            format!(
                "an edge redirects the DNS of at most {} networks, each with a profile of its own",
                picket_api::unifi_nat::MAX_REDIRECTED_NETWORKS
            ),
        ));
    }
    check_limit(all.len())?;
    Ok(Binding {
        id,
        generation,
        edge: b.edge.clone(),
        object: b.object.clone(),
        profile: b.profile.clone(),
        additional: b.additional,
        name_at_bind: name.to_owned(),
        created_at: now.to_owned(),
        updated_at: now.to_owned(),
    })
}

fn check_limit(count: usize) -> CoreResult<()> {
    if count >= super::MAX_BINDINGS {
        return Err(CoreError::ConflictCode(
            "too_many_bindings",
            format!("at most {} bindings", super::MAX_BINDINGS),
        ));
    }
    Ok(())
}

/// The read `edge`'s snapshot is, as a check saw it.
fn snapshot_read(inputs: &Inputs, edge: &str) -> String {
    inputs
        .snapshots
        .get(edge)
        .map(|x| x.read_id.clone())
        .unwrap_or_default()
}

fn new_binding_id() -> String {
    format!("b-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// `?edge=`: one edge's objects or bindings, else all.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct EdgeFilter {
    pub edge: Option<String>,
}

async fn list_bindings(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<BindingView>>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    Ok(Json(
        inputs
            .bindings
            .iter()
            .filter(|b| q.edge.as_ref().is_none_or(|e| &b.edge == e))
            .map(|b| binding_view(b, &model, &inputs, &inputs.bindings))
            .collect(),
    ))
}

/// Every binding edit must name the state its preview was worked out from.
#[derive(Deserialize, JsonSchema)]
struct Reviewed {
    /// The edge's `token` from the preview (`EdgePreview.token`).
    token: String,
}

impl Reviewed {
    /// The `(edge, network_object)` scope the token names (`edge:object:hash`).
    fn scope(&self) -> (&str, &str) {
        let Some((rest, _hash)) = self.token.rsplit_once(':') else {
            return ("", "");
        };
        rest.split_once(':').unwrap_or(("", ""))
    }

    fn check(&self, token: &str) -> CoreResult<()> {
        if self.token != token {
            return Err(CoreError::ConflictCode(
                "snapshot_changed",
                "The inventory or the assignments have changed. Preview again before saving.".into(),
            ));
        }
        Ok(())
    }
}

/// What a preview of `(edge, object)`'s bindings was worked out from, as one value: the edge and
/// target network, then a hash of the controller generation, the read of its snapshot (empty
/// without one) and each of its bindings, inactive ones included. Another edge's state doesn't
/// enter it. The edge and network come first so that a save whose bindings are gone meanwhile still
/// finds the reviewed scope to check, and a token for one network can never save another.
fn state_token(
    edge: &str,
    object: &str,
    generation: Option<&str>,
    read_id: &str,
    bindings: &[&Binding],
) -> String {
    let mut bindings: Vec<_> = bindings
        .iter()
        .map(|b| {
            (
                &b.id,
                &b.generation,
                &b.object,
                &b.profile,
                b.additional,
                &b.name_at_bind,
                &b.created_at,
                &b.updated_at,
            )
        })
        .collect();
    bindings.sort();
    let state = serde_json::to_vec(&(edge, object, generation, read_id, bindings)).unwrap_or_default();
    format!("{edge}:{object}:{}", blake3::hash(&state).to_hex())
}

/// [`state_token`] of `(edge, object)` in `inputs`: what its preview returns and its save must send back.
pub fn preview_token(inputs: &Inputs, edge: &str, object: &str) -> String {
    let bindings: Vec<&Binding> = inputs.bindings.iter().filter(|b| b.edge == edge).collect();
    state_token(
        edge,
        object,
        inputs.generation(edge),
        &snapshot_read(inputs, edge),
        &bindings,
    )
}

/// Saves every change of `body`, or none. They are worked out as the preview works them out, from
/// the state its token names; the transaction refuses unless the edge still has that state.
async fn save_bindings(
    State(s): State<SharedState>,
    ApiQuery(reviewed): ApiQuery<Reviewed>,
    ApiJson(body): ApiJson<BindingChanges>,
) -> ApiResult<Json<Vec<BindingView>>> {
    body.check_size()?;
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let (edge, object) = {
        let (e, o) = reviewed.scope();
        (e.to_owned(), o.to_owned())
    };
    reviewed.check(&preview_token(&inputs, &edge, &object))?;
    let (scope_edge, scope_object) = body.scope(&inputs)?;
    if scope_edge != edge || scope_object != object {
        return Err(
            CoreError::Invalid("changes of exactly one network on the edge the token names".into()).into(),
        );
    }
    let applied = apply(&body, &model, &inputs, &s.clock.now_ts())?;
    let before: Vec<&Binding> = inputs.bindings.iter().filter(|b| b.edge == edge).collect();
    let after: Vec<Binding> = applied
        .bindings
        .iter()
        .filter(|b| b.edge == edge && applied.upserted.contains(&b.id))
        .cloned()
        .collect();
    let existing: BTreeSet<String> = before.iter().map(|b| b.id.clone()).collect();
    let (id, obj, delete) = (edge.clone(), object.clone(), body.delete);
    let now_ts = s.clock.now();
    let grant_edges =
        s.db.write(move |c| {
            let tx = c.transaction()?;
            // An inactive binding can outlive its controller's snapshot: it is removed against an
            // empty read.
            let current: Option<String> = rusqlite::OptionalExtension::optional(tx.query_row(
                "SELECT read_id FROM unifi_sites WHERE edge_id = ?1",
                [&id],
                |r| r.get(0),
            ))?;
            let bindings = store::bindings(&tx, Some(&id))?;
            reviewed.check(&state_token(
                &id,
                &obj,
                store::generation(&tx, &id)?.as_deref(),
                current.as_deref().unwrap_or_default(),
                &bindings.iter().collect::<Vec<_>>(),
            ))?;
            for d in &delete {
                store::delete_binding(&tx, d)?;
            }
            for b in &after {
                let valid = (!b.additional && b.profile == wire::NONE_PROFILE)
                    || store::profile_exists(&tx, &b.profile)?;
                if !valid {
                    return Err(CoreError::Invalid(format!("profile: no profile {:?}", b.profile)));
                }
                if existing.contains(&b.id) {
                    store::update_binding(&tx, b)?;
                } else {
                    check_limit(tx.query_row("SELECT count(*) FROM unifi_bindings", [], |r| r.get(0))?)?;
                    store::insert_binding(&tx, b)?;
                }
            }
            let grant_edges = crate::edges::grants::recheck_pending_for_stored_model_in(&tx, now_ts)?;
            tx.commit()?;
            Ok::<_, CoreError>(grant_edges)
        })
        .await?;
    crate::edges::grants::notify_rechecked(&s, &grant_edges).await;
    s.edges.publisher.trigger(Some(&edge));
    Ok(Json(
        applied
            .bindings
            .iter()
            .filter(|b| applied.upserted.contains(&b.id))
            .map(|b| binding_view(b, &model, &inputs, &applied.bindings))
            .collect(),
    ))
}

// ---------------------------------------------------------------------------------------------
// Effective profiles

/// Ordinary DNS (and unnamed encrypted DNS): the profile and why, or why it is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct OrdinaryView {
    pub profile: Option<String>,
    /// How it was chosen (`network_profile`, `group_profile`,
    /// `device_tag`, `routed_network`).
    pub selected: Option<String>,
    /// Why it is refused (`network_unassigned`, `group_conflict`, `tag_conflict`,
    /// `device_untagged`, `pending_adoption`, `adoption_unknown`, `unknown_network`, …).
    pub refusal: Option<String>,
}

/// The profiles a named DoH or DoT request may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct NamedView {
    pub profiles: Vec<String>,
    pub refusal: Option<String>,
}

/// What a client or device gets on one edge, as the controller locates it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct EffectiveView {
    pub edge: String,
    /// The assignment it was worked out from.
    pub assignment: String,
    pub ordinary: OrdinaryView,
    pub named: NamedView,
}

fn outcome(e: &wire::Effective) -> (OrdinaryView, NamedView) {
    let ordinary = match &e.ordinary {
        Ok(c) => OrdinaryView {
            profile: Some(c.profile.clone()),
            selected: Some(c.selected.as_str().into()),
            refusal: None,
        },
        Err(r) => OrdinaryView {
            profile: None,
            selected: None,
            refusal: Some(r.as_str().into()),
        },
    };
    let named = match &e.named {
        Ok(p) => NamedView {
            profiles: p.clone(),
            refusal: None,
        },
        Err(r) => NamedView {
            profiles: vec![],
            refusal: Some(r.as_str().into()),
        },
    };
    (ordinary, named)
}

fn effective_view(edge: &str, id: &str, a: &Assignment, source: Source<'_>) -> EffectiveView {
    let (ordinary, named) = outcome(&wire::effective(a, source));
    EffectiveView {
        edge: edge.to_owned(),
        assignment: id.to_owned(),
        ordinary,
        named,
    }
}

/// The active (non-expired) assignment issued now to `edge`: (edge, id, assignment).
fn edge_assignment(inputs: &Inputs, model: &Model, edge: &str) -> Vec<(String, String, Assignment)> {
    model
        .edges
        .get(edge)
        .and_then(|e| super::issue(inputs, model, e))
        .filter(|i| i.lease.expires_at > inputs.now.as_second())
        .map(|i| (edge.to_owned(), i.lease.id, i.assignment))
        .into_iter()
        .collect()
}

/// The snapshots `edge` selects: its own, or every edge's, with their edges.
fn selected_snapshots<'a>(
    inputs: &'a Inputs,
    model: &Model,
    edge: Option<&str>,
) -> CoreResult<Vec<(&'a String, &'a Snapshot)>> {
    match edge {
        None => Ok(inputs.snapshots.iter().collect()),
        Some(e) => {
            if !model.edges.contains_key(e) {
                return Err(CoreError::NotFound(format!("no edge {e:?}")));
            }
            Ok(inputs.snapshots.get_key_value(e).into_iter().collect())
        }
    }
}

/// A network of an edge's controller.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct NetworkView {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// The edge whose controller reported it.
    pub edge: String,
    #[serde(flatten)]
    pub network: Network,
    /// Its bindings.
    pub bindings: Vec<BindingView>,
}

/// What Picket's groups or tags give a client or device ([`ObjectRole`](wire::ObjectRole)).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GrantedView {
    /// Its profile: one, unless someone put it in several `Picket:Default:` groups or tags in
    /// UniFi.
    pub profiles: Vec<String>,
    /// The additional profiles it may name over DoH or DoT.
    pub allowed: Vec<String>,
}

impl From<Option<super::objects::Granted>> for GrantedView {
    fn from(g: Option<super::objects::Granted>) -> Self {
        let g = g.unwrap_or_default();
        Self {
            profiles: g.profiles.into_iter().collect(),
            allowed: g.allowed.into_iter().collect(),
        }
    }
}

/// A client of an edge's controller.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ClientView {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// The edge whose controller reported it.
    pub edge: String,
    #[serde(flatten)]
    pub client: ClientInfo,
    #[serde(flatten)]
    pub granted: GrantedView,
    /// What it gets on the edge, on the network the controller places it in.
    pub effective: Vec<EffectiveView>,
}

/// A UniFi device (gateways included).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceView {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// The edge whose controller reported it.
    pub edge: String,
    #[serde(flatten)]
    pub device: DeviceInfo,
    #[serde(flatten)]
    pub granted: GrantedView,
    pub effective: Vec<EffectiveView>,
}

struct Lists {
    model: std::sync::Arc<Model>,
    inputs: Inputs,
}

impl Lists {
    fn generation(&self, edge: &str) -> String {
        self.inputs.generation(edge).unwrap_or_default().to_owned()
    }
}

async fn lists(s: &AppState) -> CoreResult<Lists> {
    Ok(Lists {
        model: s.config.model().await?.into(),
        inputs: super::inputs(s).await?,
    })
}

fn bindings_of(l: &Lists, edge: &str, object: &str) -> Vec<BindingView> {
    l.inputs
        .bindings
        .iter()
        .filter(|b| b.edge == edge && b.object == object)
        .map(|b| binding_view(b, &l.model, &l.inputs, &l.inputs.bindings))
        .collect()
}

async fn networks(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<NetworkView>>> {
    let l = lists(&s).await?;
    let mut out = Vec::new();
    for (edge, snap) in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        for n in &snap.inventory.networks {
            out.push(NetworkView {
                generation: l.generation(edge),
                edge: edge.clone(),
                network: n.clone(),
                bindings: bindings_of(&l, edge, &n.id),
            });
        }
    }
    Ok(Json(out))
}

async fn clients(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<ClientView>>> {
    let l = lists(&s).await?;
    let mut out = Vec::new();
    for (edge, snap) in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        let assignments = edge_assignment(&l.inputs, &l.model, edge);
        let mut granted = super::objects::granted(&snap.inventory.groups, &l.model);
        // The client record of a UniFi device: its tags decide, and are what a change replaces.
        let tags = super::objects::granted(&snap.inventory.tags, &l.model);
        for d in &snap.inventory.devices {
            granted.remove(&d.mac);
            granted.extend(tags.get(&d.mac).map(|g| (d.mac.clone(), g.clone())));
        }
        // A member only its groups list has no client record: it is an alert (`super::orphans`).
        for c in snap.inventory.clients.iter().filter(|c| !c.group_only) {
            let effective = assignments
                .iter()
                .map(|(e, id, a)| {
                    let source = Source::Local {
                        network: c.network_id.as_deref(),
                        mac: &c.mac,
                    };
                    effective_view(e, id, a, source)
                })
                .collect();
            out.push(ClientView {
                generation: l.generation(edge),
                edge: edge.clone(),
                client: c.clone(),
                granted: granted.remove(&c.mac).into(),
                effective,
            });
        }
    }
    Ok(Json(out))
}

async fn devices(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<DeviceView>>> {
    let l = lists(&s).await?;
    let mut out = Vec::new();
    for (edge, snap) in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        let assignments = edge_assignment(&l.inputs, &l.model, edge);
        let mut granted = super::objects::granted(&snap.inventory.tags, &l.model);
        for d in &snap.inventory.devices {
            let effective = assignments
                .iter()
                .map(|(e, id, a)| {
                    effective_view(
                        e,
                        id,
                        a,
                        Source::Local {
                            network: None,
                            mac: &d.mac,
                        },
                    )
                })
                .collect();
            out.push(DeviceView {
                generation: l.generation(edge),
                edge: edge.clone(),
                device: d.clone(),
                granted: granted.remove(&d.mac).into(),
                effective,
            });
        }
    }
    Ok(Json(out))
}

async fn known_devices(State(s): State<SharedState>) -> ApiResult<Json<Vec<super::KnownDevice>>> {
    Ok(Json(super::known_devices(&s).await?.list().to_vec()))
}

// ---------------------------------------------------------------------------------------------
// Preview

/// Binding changes, deletions first: `POST unifi/preview` tries them, `POST unifi/bindings` saves
/// them.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingChanges {
    /// Bindings to add, or (with `id`) to put in place of an existing one.
    #[serde(default)]
    pub upsert: Vec<BindingBody>,
    /// Ids of bindings to remove.
    #[serde(default)]
    pub delete: Vec<String>,
}

impl BindingChanges {
    fn check_size(&self) -> ApiResult<()> {
        if self.upsert.len() + self.delete.len() > 256 {
            return Err(ApiError::unprocessable("at most 256 changes at once"));
        }
        Ok(())
    }

    /// The one `(edge, network)` a preview or save changes.
    fn scope(&self, inputs: &Inputs) -> CoreResult<(String, String)> {
        let mut edges: BTreeSet<&str> = self.upsert.iter().map(|u| u.edge.as_str()).collect();
        let mut objects: BTreeSet<&str> = self.upsert.iter().map(|u| u.object.as_str()).collect();
        for id in &self.delete {
            let Some(b) = inputs.bindings.iter().find(|b| &b.id == id) else {
                return Err(CoreError::Invalid(format!("delete: no binding {id:?}")));
            };
            edges.insert(&b.edge);
            objects.insert(&b.object);
        }
        match (
            edges.pop_first(),
            edges.is_empty(),
            objects.pop_first(),
            objects.is_empty(),
        ) {
            (Some(edge), true, Some(object), true) => Ok((edge.to_owned(), object.to_owned())),
            _ => Err(CoreError::Invalid(
                "changes must target exactly one network on one edge".into(),
            )),
        }
    }
}

/// The bindings as [`BindingChanges`] would leave them.
struct Applied {
    bindings: Vec<Binding>,
    /// Ids of those added or changed.
    upserted: BTreeSet<String>,
    /// Edges with a binding added, changed or removed.
    edges: BTreeSet<String>,
}

/// What a network, client or device would get differently.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewChange {
    /// `network`, `client` or `device`.
    pub kind: String,
    /// The network's id, or the client's or device's MAC.
    pub id: String,
    pub name: Option<String>,
    pub before: PreviewOutcome,
    pub after: PreviewOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PreviewOutcome {
    pub ordinary: OrdinaryView,
    pub named: NamedView,
}

/// One edge's part of a preview.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgePreview {
    /// The read behind the affected device list (empty without one).
    pub read_id: String,
    /// What this preview was worked out from: the edge, its controller generation and read, and
    /// all of its bindings. Send it as `token` to save these changes; the save is refused
    /// (`409 snapshot_changed`) if any of them changed meanwhile.
    pub token: String,
    pub edge: String,
    /// The assignment issued now, and the one the change would issue.
    pub before: Option<String>,
    pub after: Option<String>,
    pub changes: Vec<PreviewChange>,
    /// More than 500 changes: the rest are left out.
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct PreviewView {
    /// The bindings as they would be (`state` included).
    pub bindings: Vec<BindingView>,
    /// Each edge whose bindings would change.
    pub edges: Vec<EdgePreview>,
}

fn preview_outcome(a: Option<&Assignment>, source: Source<'_>) -> PreviewOutcome {
    let e = match a {
        Some(a) => wire::effective(a, source),
        None => wire::Effective {
            ordinary: Err(picket_api::logs::Refusal::AssignmentMissing),
            named: Err(picket_api::logs::Refusal::AssignmentMissing),
        },
    };
    let (ordinary, named) = outcome(&e);
    PreviewOutcome { ordinary, named }
}

/// Applies `body` to the bindings of `inputs`, checking each change against those before it.
fn apply(body: &BindingChanges, model: &Model, inputs: &Inputs, now: &str) -> CoreResult<Applied> {
    let mut after: Vec<Binding> = inputs.bindings.clone();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut upserted: BTreeSet<String> = BTreeSet::new();
    for id in &body.delete {
        let Some(i) = after.iter().position(|b| &b.id == id) else {
            return Err(CoreError::Invalid(format!("delete: no binding {id:?}")));
        };
        touched.insert(after.remove(i).edge);
    }
    for (n, u) in body.upsert.iter().enumerate() {
        let old = match &u.id {
            Some(id) if upserted.contains(id) => {
                return Err(CoreError::Invalid(format!(
                    "upsert[{n}].id: {id:?} is changed twice"
                )));
            }
            Some(id) => {
                let Some(i) = after.iter().position(|b| &b.id == id) else {
                    return Err(CoreError::Invalid(format!("upsert[{n}].id: no binding {id:?}")));
                };
                Some(after.remove(i))
            }
            None => None,
        };
        let id = old.as_ref().map_or_else(new_binding_id, |b| b.id.clone());
        let mut b = check_binding(u, id, model, inputs, &after, now).map_err(|e| match e {
            CoreError::Invalid(m) => CoreError::Invalid(format!("upsert[{n}]: {m}")),
            other => other,
        })?;
        if let Some(old) = old {
            if (&old.edge, &old.object, old.additional) != (&b.edge, &b.object, b.additional) {
                return Err(CoreError::Invalid(format!(
                    "upsert[{n}].id: binding {:?} is of another network",
                    old.id
                )));
            }
            b.created_at = old.created_at;
            b.name_at_bind = old.name_at_bind;
        }
        touched.insert(b.edge.clone());
        upserted.insert(b.id.clone());
        after.push(b);
    }
    for b in inputs
        .bindings
        .iter()
        .filter(|b| !b.additional && body.delete.contains(&b.id))
    {
        let mut remaining = after
            .iter()
            .filter(|x| x.edge == b.edge && x.object == b.object)
            .peekable();
        if remaining.peek().is_some() && remaining.all(|x| x.additional) {
            return Err(CoreError::ConflictCode(
                "has_additional",
                "delete the network's additional profiles first".into(),
            ));
        }
    }
    Ok(Applied {
        bindings: after,
        upserted,
        edges: touched,
    })
}

/// The preview of `body` (module docs).
pub fn preview(body: &BindingChanges, model: &Model, inputs: &Inputs, now: &str) -> CoreResult<PreviewView> {
    let (_, scope_object) = body.scope(inputs)?;
    let Applied {
        bindings: after,
        edges: touched,
        ..
    } = apply(body, model, inputs, now)?;
    let changed = Inputs {
        bindings: after.clone(),
        ..inputs.clone()
    };
    let mut edges = Vec::new();
    for edge in &touched {
        // An edge without a controller (or a read of it) still shows: its bindings can be
        // removed against an empty read.
        let Some(def) = model.edges.get(edge) else {
            continue;
        };
        let was = super::issue(inputs, model, def);
        let will = super::issue(&changed, model, def);
        let mut changes = Vec::new();
        let mut truncated = false;
        if let Some(snap) = inputs.snapshots.get(edge) {
            let inv = &snap.inventory;
            let (a0, a1) = (
                was.as_ref().map(|i| &i.assignment),
                will.as_ref().map(|i| &i.assignment),
            );
            let subjects = inv
                .networks
                .iter()
                .filter(|n| n.purpose != "wan" && n.enabled)
                .map(|n| {
                    (
                        "network",
                        n.id.as_str(),
                        Some(n.name.clone()),
                        Source::Local {
                            network: Some(&n.id),
                            mac: "",
                        },
                    )
                })
                .chain(inv.devices.iter().map(|d| {
                    (
                        "device",
                        d.mac.as_str(),
                        Some(d.name.clone()),
                        Source::Local {
                            network: None,
                            mac: &d.mac,
                        },
                    )
                }))
                .chain(inv.clients.iter().map(|c| {
                    let name = c.name.clone().or_else(|| c.hostname.clone());
                    (
                        "client",
                        c.mac.as_str(),
                        name,
                        Source::Local {
                            network: c.network_id.as_deref(),
                            mac: &c.mac,
                        },
                    )
                }));
            for (kind, id, name, source) in subjects {
                let (before, after) = (preview_outcome(a0, source), preview_outcome(a1, source));
                if before == after {
                    continue;
                }
                if changes.len() == MAX_PREVIEW_CHANGES {
                    truncated = true;
                    break;
                }
                changes.push(PreviewChange {
                    kind: kind.into(),
                    id: id.into(),
                    name,
                    before,
                    after,
                });
            }
        }
        edges.push(EdgePreview {
            read_id: snapshot_read(inputs, edge),
            token: preview_token(inputs, edge, &scope_object),
            edge: edge.clone(),
            before: was.map(|i| i.lease.id),
            after: will.map(|i| i.lease.id),
            changes,
            truncated,
        });
    }
    Ok(PreviewView {
        bindings: after
            .iter()
            .map(|b| binding_view(b, model, inputs, &after))
            .collect(),
        edges,
    })
}

async fn post_preview(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<BindingChanges>,
) -> ApiResult<Json<PreviewView>> {
    body.check_size()?;
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    body.scope(&inputs)?;
    Ok(Json(preview(&body, &model, &inputs, &s.clock.now_ts())?))
}

// ---------------------------------------------------------------------------------------------
// Profile usage

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct ProfileFilter {
    pub profile: Option<String>,
}

/// What a profile serves through UniFi: editing it changes every edge listed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProfileUsage {
    pub profile: String,
    pub name: Option<String>,
    /// The edges where a network, client or device uses it.
    pub edges: Vec<String>,
    /// Its networks.
    pub bindings: Vec<BindingView>,
    /// Its groups and tags on each connected edge's controller.
    pub objects: Vec<ProfileObject>,
    /// The clients and UniFi devices in them: who loses it when it is deleted.
    pub members: Vec<ProfileMember>,
}

/// Where one of a profile's groups or tags stands on an edge's controller.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ProfileObject {
    pub edge: String,
    pub kind: GroupKind,
    pub role: wire::ObjectRole,
    pub state: ProfileObjectState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileObjectState {
    /// The controller has it.
    Ready,
    /// Not there yet: Picket creates it.
    Missing,
    /// There more than once: each counts until Picket has merged them.
    Duplicated,
    /// The controller has no client groups, or no device tags.
    Unsupported,
}

/// A client or UniFi device in a profile's groups or tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ProfileMember {
    pub edge: String,
    /// `client_group`: a client; `device_tag`: a UniFi device.
    pub kind: GroupKind,
    pub role: wire::ObjectRole,
    pub mac: String,
    /// Controller object ID of the client or device, when present in the snapshot.
    pub id: Option<String>,
    pub name: Option<String>,
}

async fn profile_usage(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<ProfileFilter>,
) -> ApiResult<Json<Vec<ProfileUsage>>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let edges: Vec<String> = inputs.snapshots.keys().cloned().collect();
    let caps: BTreeMap<String, Capabilities> =
        s.db.read(move |c| {
            let mut out = BTreeMap::new();
            for e in edges {
                if let Some(r) = store::last_reads(c, &e)?.1 {
                    out.insert(e, r.capabilities);
                }
            }
            Ok::<_, CoreError>(out)
        })
        .await?;
    let mut ids: BTreeSet<String> = model.profiles.keys().cloned().collect();
    ids.extend(inputs.bindings.iter().map(|b| b.profile.clone()));
    if let Some(p) = &q.profile {
        ids.retain(|x| x == p);
        ids.insert(p.clone());
    }
    Ok(Json(
        ids.into_iter()
            .map(|p| usage_of(p, &model, &inputs, &caps))
            .collect(),
    ))
}

fn usage_of(
    profile: String,
    model: &Model,
    inputs: &Inputs,
    caps: &BTreeMap<String, Capabilities>,
) -> ProfileUsage {
    let bindings: Vec<BindingView> = inputs
        .bindings
        .iter()
        .filter(|b| b.profile == profile)
        .map(|b| binding_view(b, model, inputs, &inputs.bindings))
        .collect();
    let (mut objects, mut members) = (Vec::new(), Vec::new());
    for (edge, snap) in &inputs.snapshots {
        let inv = &snap.inventory;
        let clients: HashMap<&str, _> = inv.clients.iter().map(|c| (c.mac.as_str(), c)).collect();
        let member_info = |kind, mac: &str| match kind {
            GroupKind::ClientGroup => clients.get(mac).map(|c| {
                (
                    c.id.clone().filter(|id| !id.is_empty()),
                    c.name.clone().or_else(|| c.hostname.clone()),
                )
            }),
            GroupKind::DeviceTag => inv
                .devices
                .iter()
                .find(|d| d.mac == mac)
                .map(|d| (d.id.clone().filter(|id| !id.is_empty()), Some(d.name.clone()))),
        };
        for (kind, list) in super::objects::lists(inv) {
            let supported = caps.get(edge).is_none_or(|c| match kind {
                GroupKind::ClientGroup => c.groups,
                GroupKind::DeviceTag => c.tags,
            });
            for role in wire::ObjectRole::ALL {
                if profile == wire::NONE_PROFILE && role == wire::ObjectRole::Allow {
                    continue;
                }
                let name = role.object_name(&profile);
                let named: Vec<&wire::Group> = list.iter().filter(|g| g.name == name).collect();
                objects.push(ProfileObject {
                    edge: edge.clone(),
                    kind,
                    role,
                    state: match named.len() {
                        _ if !supported => ProfileObjectState::Unsupported,
                        0 => ProfileObjectState::Missing,
                        1 => ProfileObjectState::Ready,
                        _ => ProfileObjectState::Duplicated,
                    },
                });
                let macs: BTreeSet<&String> = named.iter().flat_map(|g| &g.members).collect();
                members.extend(macs.into_iter().map(|mac| {
                    let (id, name) = member_info(kind, mac).unwrap_or((None, None));
                    ProfileMember {
                        edge: edge.clone(),
                        kind,
                        role,
                        mac: mac.clone(),
                        id,
                        name,
                    }
                }));
            }
        }
    }
    let edges: BTreeSet<String> = bindings
        .iter()
        .map(|b| b.edge.clone())
        .chain(members.iter().map(|m: &ProfileMember| m.edge.clone()))
        .collect();
    ProfileUsage {
        name: model.profiles.get(&profile).map(|x| x.name.clone()),
        profile,
        edges: edges.into_iter().collect(),
        bindings,
        objects,
        members,
    }
}

// ---------------------------------------------------------------------------------------------
// Writes

/// How far a write got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteViewState {
    /// Waiting for the edge.
    Requested,
    /// The controller accepted it; no read has shown it yet.
    Accepted,
    /// A read shows it (the edge's read-back, or core's next complete read).
    Verified,
    Failed,
    /// The edge didn't take it within 15 minutes.
    Expired,
}

/// What keeps the edge from taking a requested write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteWait {
    /// The edge can't store its state (its `state_not_saved` condition), so it makes no write: it
    /// couldn't tell after a restart which ones it had made.
    StateNotSaved,
}

/// Whether the write's edge applies the change: the write is verified, and the edge
/// applies the assignment issued now, whose lease holds and whose read is no older than the one
/// that verified the write and still shows it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WriteActivation {
    pub edge: String,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WriteView {
    pub id: String,
    /// The controller generation this write was requested under.
    pub generation: String,
    /// The edge whose controller it was sent to.
    pub edge: String,
    pub op: WriteOp,
    pub requested_at: String,
    pub state: WriteViewState,
    /// What a `requested` write waits for, if the edge reports a reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waits_for: Option<WriteWait>,
    pub error: Option<ControllerError>,
    /// The id of a group or tag it created.
    pub created: Option<String>,
    pub reported_at: Option<String>,
    /// The complete read that showed it, and when that read completed.
    pub verified_read: Option<String>,
    pub verified_at: Option<String>,
    /// Controller acceptance isn't edge activation: the edge, and whether it applies the change.
    pub activation: Vec<WriteActivation>,
}

/// `POST unifi/writes`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteBody {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// The edge whose controller to write to.
    pub edge: String,
    pub op: WriteRequest,
}

/// What an operator asks of a controller.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WriteRequest {
    /// Set a client's alias (empty clears it).
    RenameClient { mac: String, name: String },
    /// Set a UniFi device's name (empty clears it).
    RenameDevice { mac: String, name: String },
    /// Set what a client or UniFi device gets of its own, through Picket's groups or tags. Its
    /// other memberships stay.
    SetProfiles {
        mac: String,
        /// Its profile; none leaves a client its network's, and refuses a UniFi device's plain DNS.
        profile: Option<String>,
        /// The additional profiles it may name over DoH or DoT.
        #[serde(default)]
        allowed: Vec<String>,
    },
    /// Take a client without a saved or active record out of a client group that still lists it,
    /// Picket's or not.
    RemoveMember { mac: String, group: String },
}

/// Whether `edge` is connected and reports that it can't store its state.
fn state_not_saved(s: &SharedState, edge: &str) -> bool {
    s.edges.hub.connected(edge)
        && s.edges
            .hub
            .live(edge)
            .conditions
            .iter()
            .any(|c| c.kind == picket_api::session::condition_kind::STATE_NOT_SAVED)
}

/// `unsaved`: whether an edge can't store its state now ([`state_not_saved`]).
fn write_view(
    w: store::WriteRow,
    model: &Model,
    inputs: &Inputs,
    states: &BTreeMap<String, store::EdgeStateRow>,
    unsaved: &dyn Fn(&str) -> bool,
    issued: &mut HashMap<String, Option<super::Issued>>,
) -> WriteView {
    let now = inputs.now;
    let expired = w.state == "requested"
        && crate::util::parse_ts(&w.requested_at).is_none_or(|t| (now - t).as_secs() >= super::WRITE_TTL_S);
    let state = match w.state.as_str() {
        "expired" => WriteViewState::Expired,
        _ if expired => WriteViewState::Expired,
        "accepted" => WriteViewState::Accepted,
        "verified" => WriteViewState::Verified,
        "failed" => WriteViewState::Failed,
        _ => WriteViewState::Requested,
    };
    // The evidence that verified it, as a time: compared as one, never as text.
    let verified_at = w
        .verified_observed_at
        .as_deref()
        .and_then(crate::util::parse_ts)
        .filter(|_| w.verified_read.is_some());
    let current = inputs.generation(&w.edge) == Some(w.generation.as_str());
    let activation = model
        .edges
        .get(&w.edge)
        .map(|e| WriteActivation {
            edge: e.id.clone(),
            active: current
                && verified_at.is_some_and(|v| {
                    let snap = inputs.snapshots.get(&e.id);
                    let applied = states.get(&e.id).and_then(|st| st.applied_lease.as_ref());
                    let current_issued = issued
                        .entry(e.id.clone())
                        .or_insert_with(|| super::issue(inputs, model, e));
                    current_issued.as_ref().is_some_and(|i| {
                        i.lease.expires_at > now.as_second()
                            && super::lease_applied(applied, &i.lease)
                            && i.observed_at >= v
                            && snap.is_some_and(|x| x.read_id == i.read_id && w.op.confirmed_by(&x.inventory))
                    })
                }),
        })
        .into_iter()
        .collect();
    let waits_for =
        (state == WriteViewState::Requested && unsaved(&w.edge)).then_some(WriteWait::StateNotSaved);
    WriteView {
        id: w.id,
        generation: w.generation,
        edge: w.edge,
        op: w.op,
        requested_at: w.requested_at,
        state,
        waits_for,
        error: w.error,
        created: w.created,
        reported_at: w.reported_at,
        verified_read: w.verified_read,
        verified_at: w.verified_observed_at,
        activation,
    }
}

pub(super) fn new_write_id() -> String {
    format!("w-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// `r` as the edge makes it, checked against the edge's snapshot `inv`, the read's capabilities and
/// the model. A MAC in both lists is a UniFi device, as it is for DNS.
pub fn write_op(
    r: &WriteRequest,
    model: &Model,
    inv: &wire::SiteInventory,
    caps: &Capabilities,
) -> CoreResult<WriteOp> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    // UniFi may still have a client the inventory doesn't list.
    let why = if inv.clients_left_out > 0 {
        ". The site has more clients than Picket lists: an offline one is listed again once it connects"
    } else {
        ""
    };
    let (mac, profile, allowed) = match r {
        WriteRequest::RenameClient { mac, name } | WriteRequest::RenameDevice { mac, name } => {
            let device = matches!(r, WriteRequest::RenameDevice { .. });
            if device && !inv.devices.iter().any(|d| &d.mac == mac) {
                return bad(format!("op.mac: site has no device {mac:?}"));
            }
            if !device && !inv.clients.iter().any(|c| &c.mac == mac) {
                return bad(format!("op.mac: Picket lists no client {mac:?} of the site{why}"));
            }
            if name.len() > wire::MAX_TEXT || name.chars().any(char::is_control) {
                return bad(format!(
                    "op.name: at most {} bytes, no control characters",
                    wire::MAX_TEXT
                ));
            }
            let (mac, name) = (mac.clone(), name.clone());
            return Ok(if device {
                WriteOp::RenameDevice { mac, name }
            } else {
                WriteOp::RenameClient { mac, name }
            });
        }
        WriteRequest::RemoveMember { mac, group } => {
            let left_behind = |c: &ClientInfo| &c.mac == mac && c.group_only && c.groups.contains(group);
            if !inv.clients.iter().any(left_behind) {
                return Err(CoreError::ConflictCode(
                    "membership_changed",
                    "the client has a record again, or it left the group: nothing is left to remove".into(),
                ));
            }
            return Ok(WriteOp::RemoveMember {
                mac: mac.clone(),
                group: group.clone(),
            });
        }
        WriteRequest::SetProfiles {
            mac,
            profile,
            allowed,
        } => (mac, profile, allowed),
    };
    let device = inv.devices.iter().any(|d| &d.mac == mac);
    if !device && !inv.clients.iter().any(|c| &c.mac == mac) {
        return bad(format!(
            "op.mac: Picket lists no client or device {mac:?} of the site{why}"
        ));
    }
    let (kind, list, can, what) = if device {
        (GroupKind::DeviceTag, &inv.tags, caps.tags, "device tags")
    } else {
        (GroupKind::ClientGroup, &inv.groups, caps.groups, "client groups")
    };
    if !can {
        return Err(CoreError::ConflictCode(
            "unsupported",
            format!("the last complete read found no {what} on this controller"),
        ));
    }
    if let Some(p) = profile
        && p != wire::NONE_PROFILE
        && !model.profiles.contains_key(p)
    {
        return bad(format!("op: no profile {p:?}"));
    }
    if let Some(p) = allowed
        .iter()
        .find(|p| *p == wire::NONE_PROFILE || !model.profiles.contains_key(*p))
    {
        return bad(format!("op: no profile {p:?}"));
    }
    // A profile that is already its own needs no permission beside.
    let mut allowed = allowed.clone();
    allowed.retain(|p| Some(p) != profile.as_ref());
    allowed.sort();
    allowed.dedup();
    for name in wire::access_names(profile.as_deref(), &allowed) {
        if !list.iter().any(|g| g.name == name) {
            return Err(CoreError::ConflictCode(
                "not_ready",
                format!("{name:?} isn't in UniFi yet: Picket is creating it, try again shortly"),
            ));
        }
    }
    Ok(WriteOp::SetProfiles {
        kind,
        mac: mac.clone(),
        profile: profile.clone(),
        allowed,
    })
}

async fn list_writes(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<WriteView>>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let (rows, states) =
        s.db.read(move |c| {
            Ok::<_, CoreError>((
                store::list_writes(c, q.edge.as_deref(), MAX_WRITES_LISTED)?,
                store::edge_states(c)?,
            ))
        })
        .await?;
    let mut issued = HashMap::new();
    let unsaved = |edge: &str| state_not_saved(&s, edge);
    Ok(Json(
        rows.into_iter()
            .map(|w| write_view(w, &model, &inputs, &states, &unsaved, &mut issued))
            .collect(),
    ))
}

/// Checks whether `c` is ready to accept writes: not under a multi-site refusal and backed by a
/// recent complete read.
pub(super) fn recent_read<'a>(
    c: &Controller,
    complete: Option<&'a store::ReadRow>,
    now: jiff::Timestamp,
) -> CoreResult<&'a store::ReadRow> {
    // A controller that now lists more than one site is no longer one Picket supports: the
    // snapshot keeps its lease, but nothing new is written until a supported read succeeds,
    // whatever other reads fail meanwhile.
    if c.multi_site_refused {
        return Err(CoreError::ConflictCode(
            "multi_site_unsupported",
            "the controller's latest read lists more than one site; Picket supports only single-site controllers"
                .into(),
        ));
    }
    let fresh = |r: &store::ReadRow| {
        crate::util::parse_ts(&r.received_at).is_some_and(|t| {
            let age = (now - t).as_secs();
            (0..crate::util::sat_i64(u64::from(c.refresh_s) * super::STALE_REFRESHES)).contains(&age)
        })
    };
    complete.filter(|r| fresh(r)).ok_or_else(|| {
        CoreError::ConflictCode(
            "stale_read",
            "no recent complete read of the controller: wait for the next one".into(),
        )
    })
}

async fn create_write(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<WriteBody>,
) -> ApiResult<(StatusCode, Json<WriteView>)> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    if !model.edges.contains_key(&body.edge) {
        return Err(ApiError::unprocessable(format!("edge: no edge {:?}", body.edge)));
    }
    let Some(c) = inputs.controller(&body.edge).cloned() else {
        return Err(CoreError::ConflictCode(
            "no_controller",
            format!("edge {:?} has no UniFi controller", body.edge),
        )
        .into());
    };
    if body.generation != c.generation {
        return Err(CoreError::ConflictCode(
            "controller_changed",
            "The controller changed. Reload the inventory before requesting a write.".into(),
        )
        .into());
    }
    let e = body.edge.clone();
    let (_, complete) =
        s.db.read(move |c| store::last_reads(c, &e).map_err(CoreError::from))
            .await?;
    // What a recent complete read of this controller found: one from before a
    // reconciliation stopped, or from another controller (its reads are gone), says nothing.
    let now = inputs.now;
    let complete = recent_read(&c, complete.as_ref(), now)?;
    let Some(snap) = inputs
        .snapshots
        .get(&body.edge)
        .filter(|x| !x.ahead_of(now) && x.expires_at(&c) > now.as_second())
    else {
        return Err(CoreError::ConflictCode(
            "no_snapshot",
            "no complete read of the edge's controller within its maximum age".into(),
        )
        .into());
    };
    let op = write_op(&body.op, &model, &snap.inventory, &complete.capabilities)?;
    let w = ControllerWrite {
        id: new_write_id(),
        generation: c.generation.clone(),
        site: snap.site.clone(),
        op,
    };
    let (edge, w2, now_s) = (c.edge.clone(), w.clone(), crate::util::ts(&now));
    let (row, states) =
        s.db.write(move |db| {
            let tx = db.transaction()?;
            // The controller as this transaction sees it: one replaced since the checks never
            // gets the write.
            if store::generation(&tx, &edge)?.as_ref() != Some(&w2.generation) {
                return Err(CoreError::ConflictCode(
                    "changed",
                    "the controller changed meanwhile: try again".into(),
                ));
            }
            if store::waiting_writes(&tx, &edge, now)? >= wire::MAX_CONTROLLER_WRITES {
                return Err(CoreError::ConflictCode(
                    "too_many_writes",
                    format!("{} writes already wait for the edge", wire::MAX_CONTROLLER_WRITES),
                ));
            }
            store::insert_write(&tx, &w2, &edge, &now_s)?;
            let row = store::list_writes(&tx, Some(&edge), MAX_WRITES_LISTED)?
                .into_iter()
                .find(|x| x.id == w2.id)
                .ok_or_else(|| CoreError::Other(anyhow::anyhow!("write {} not stored", w2.id)))?;
            let states = store::edge_states(&tx)?;
            tx.commit()?;
            Ok::<_, CoreError>((row, states))
        })
        .await?;
    s.edges.publisher.trigger(Some(&c.edge));
    Ok((
        StatusCode::ACCEPTED,
        Json(write_view(
            row,
            &model,
            &inputs,
            &states,
            &|edge| state_not_saved(&s, edge),
            &mut HashMap::new(),
        )),
    ))
}

// ---------------------------------------------------------------------------------------------
// Network policies (destination access per network)

/// `PUT unifi/network-policies`: one network's policy on one edge, composed from a
/// `GET unifi/network-policies` row.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyBody {
    pub edge: String,
    /// The edge's controller generation, as the row named it.
    pub generation: String,
    /// The policy the change started from, as the row gave it. A save is refused with
    /// `intent_changed` when another one is stored by now.
    pub base: picket_api::unifi_nat::NetworkPolicy,
    /// The policy; `network` names the network. The default one (destination
    /// access off) removes it. Any other policy is
    /// confirmed by this request under the generation: only so does it apply (sending a
    /// suspended policy again confirms it again).
    pub policy: picket_api::unifi_nat::NetworkPolicy,
}

fn policy_rows_from(
    s: &AppState,
    model: &Model,
    inputs: &Inputs,
    mut reports: super::nat::Reports,
    edge: Option<&str>,
) -> Vec<super::nat::PolicyRow> {
    for id in model
        .edges
        .keys()
        .filter(|id| edge.is_none_or(|e| e == id.as_str()))
    {
        let live = s.edges.hub.live(id);
        if let (Some(hb), Some(hb_at)) = (
            live.heartbeat.as_deref(),
            live.heartbeat_at.or(live.stored_heartbeat_at),
        ) {
            reports
                .networks
                .insert(id.clone(), (hb.unifi_networks.clone(), crate::util::ts(&hb_at)));
        }
        if !live.stored_controller_nat.is_empty() {
            reports.results.insert(id.clone(), live.stored_controller_nat);
        }
    }
    super::nat::rows(inputs, model, &reports, edge)
}

async fn policy_rows(s: &AppState, edge: Option<&str>) -> CoreResult<Vec<super::nat::PolicyRow>> {
    let model = s.config.model().await?;
    if let Some(e) = edge
        && !model.edges.contains_key(e)
    {
        return Err(CoreError::NotFound(format!("no edge {e:?}")));
    }
    let inputs = super::inputs(s).await?;
    let edges: Vec<String> = inputs.snapshots.keys().cloned().collect();
    let reports =
        s.db.read(move |c| super::nat::load_reports(c, &edges).map_err(CoreError::from))
            .await?;
    Ok(policy_rows_from(s, &model, &inputs, reports, edge))
}

async fn list_network_policies(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<super::nat::PolicyRow>>> {
    Ok(Json(policy_rows(&s, q.edge.as_deref()).await?))
}

/// Checks `b` against the edge, its controller in force and its latest read.
fn check_policy(b: &NetworkPolicyBody, model: &Model, inputs: &Inputs) -> CoreResult<()> {
    let conflict = |code: &'static str, m: String| Err(CoreError::ConflictCode(code, m));
    if !model.edges.contains_key(&b.edge) {
        return Err(CoreError::Invalid(format!("edge: no edge {:?}", b.edge)));
    }
    if !wire::is_object_id(&b.policy.network) {
        return Err(CoreError::Invalid(
            "policy.network: a UniFi network id: 1 to 64 of A-Z, a-z, 0-9, _ and -".into(),
        ));
    }
    let Some(c) = inputs.controller(&b.edge) else {
        return conflict(
            "no_controller",
            format!("edge {:?} has no UniFi controller", b.edge),
        );
    };
    if c.generation != b.generation {
        return conflict(
            "controller_changed",
            "the controller changed since the policy was read: read it again".into(),
        );
    }
    if b.policy.confirm_before_answer && !b.policy.add_entries {
        return Err(CoreError::Invalid(
            "policy.confirm_before_answer: requires add_entries".into(),
        ));
    }
    if b.policy.is_default() {
        return Ok(());
    }
    let Some(snap) = inputs.snapshots.get(&b.edge) else {
        return conflict(
            "no_snapshot",
            format!("no complete read of edge {:?}'s controller yet", b.edge),
        );
    };
    let Some(n) = snap.inventory.networks.iter().find(|n| n.id == b.policy.network) else {
        return conflict(
            "object_missing",
            format!(
                "the edge's controller has no network {:?}: its policy can only be turned off",
                b.policy.network
            ),
        );
    };
    if !super::network_usable(&snap.inventory, &n.id) {
        return conflict(
            "network_disabled",
            format!("network {:?} is disabled or a WAN: it serves no clients", n.id),
        );
    }
    if super::routed(&n.purpose) {
        return conflict(
            "network_routed",
            format!(
                "network {:?} is routed (VPN): it has no local ingress to redirect or filter",
                n.id
            ),
        );
    }
    Ok(())
}

/// Refuses a save whose `base` isn't the policy stored for `network` (the default one when none is).
fn check_base(
    def: &crate::config::model::EdgeDef,
    network: &str,
    base: &picket_api::unifi_nat::NetworkPolicy,
) -> CoreResult<()> {
    let unset = picket_api::unifi_nat::NetworkPolicy {
        network: network.to_owned(),
        ..Default::default()
    };
    let stored = def.settings.unifi.networks.iter().find(|p| p.network == network);
    if stored.unwrap_or(&unset) != base {
        return Err(CoreError::ConflictCode(
            "intent_changed",
            "this network's policy changed since it was read: read it again and save on what it holds now"
                .into(),
        ));
    }
    Ok(())
}

/// `edge`'s intent with its network policies as `f` leaves them.
fn edge_body(
    def: &crate::config::model::EdgeDef,
    policy: &picket_api::unifi_nat::NetworkPolicy,
) -> serde_json::Value {
    let mut body = def.stored.clone().unwrap_or_else(|| serde_json::json!({}));
    if let (Some(b), serde_json::Value::Object(m)) =
        (body.as_object_mut(), crate::config::edge_live::managed_of(def))
    {
        b.extend(m);
    }
    let mut list = def.settings.unifi.networks.clone();
    let off = policy.is_default();
    match list.iter().position(|p| p.network == policy.network) {
        Some(i) if off => {
            list.remove(i);
        }
        Some(i) => list[i] = policy.clone(),
        None if off => {}
        None => list.push(policy.clone()),
    }
    if !body.get("unifi").is_some_and(serde_json::Value::is_object) {
        body["unifi"] = serde_json::json!({});
    }
    body["unifi"]["networks"] = serde_json::to_value(&list).unwrap_or_default();
    body
}

async fn put_network_policy(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<crate::web::protect::PeerAddr>>,
    ApiJson(b): ApiJson<NetworkPolicyBody>,
) -> ApiResult<Json<super::nat::PolicyRow>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    check_policy(&b, &model, &inputs)?;
    let actor = crate::config::Actor::ui(peer.map(|p| crate::net::canonical_ip(p.0.0.ip()).to_string()));
    let (edge, base, policy, generation) = (
        b.edge.clone(),
        b.base.clone(),
        b.policy.clone(),
        b.generation.clone(),
    );
    let (approved_edge, approved) = (edge.clone(), policy.clone());
    let now = crate::util::ts(&s.clock.now());
    let (outcome, (raw_inputs, reports)) = s
        .config
        .apply_reading(
            crate::config::EntityKind::Edge,
            actor,
            crate::config::SaveOpts::default(),
            move |m| {
                let def = m
                    .edges
                    .get(&edge)
                    .ok_or_else(|| CoreError::NotFound(format!("no edge {edge:?}")))?;
                check_base(def, &policy.network, &base)?;
                Ok(crate::config::Op::Update(edge.clone(), edge_body(def, &policy)))
            },
            move |tx, _| {
                // In the same transaction: the controller is still the one the body was read under.
                if store::generation(tx, &approved_edge)?.as_deref() != Some(generation.as_str()) {
                    return Err(CoreError::ConflictCode(
                        "controller_changed",
                        "the controller changed meanwhile: read it again".into(),
                    ));
                }
                // The one place a policy is confirmed: under this generation.
                super::nat::approve(tx, &approved_edge, &generation, &approved, &now)?;
                // Read everything needed for the response before commit so a committed save
                // cannot be reported as failed by a post-commit read error.
                let raw_inputs = store::load_inputs_from(tx)?;
                let edges: Vec<String> = raw_inputs.snapshots.iter().map(|r| r.edge.clone()).collect();
                let reports = super::nat::load_reports(tx, &edges)?;
                Ok((raw_inputs, reports))
            },
        )
        .await?;
    let inputs = super::inputs_from_rows(&s, raw_inputs);
    let after = outcome.models.as_deref().map_or(&model, |(_, m)| m);
    // A confirmation of a policy already saved changes no config: render the edge either way.
    s.edges.publisher.trigger(Some(&b.edge));
    let row = policy_rows_from(&s, after, &inputs, reports, Some(&b.edge))
        .into_iter()
        .find(|r| r.network == b.policy.network);
    let missing_reason = if inputs.snapshots.contains_key(&b.edge) {
        "the network isn't in the edge's latest read"
    } else {
        "no complete read of the edge's controller yet"
    };
    // A policy turned off for a network gone from the read (or before the controller's first
    // read), with nothing left to clean up, has no row any more: it is gone, as asked.
    Ok(Json(row.unwrap_or_else(|| super::nat::PolicyRow {
        edge: b.edge.clone(),
        network: b.policy.network.clone(),
        name: None,
        policy: picket_api::unifi_nat::NetworkPolicy {
            network: b.policy.network.clone(),
            ..Default::default()
        },
        redirect: false,
        suspended: None,
        status: None,
        status_at: None,
        nat: Vec::new(),
        generation: Some(b.generation.clone()),
        editable: false,
        off_only: false,
        reason: Some(missing_reason.into()),
        enforce_warning: None,
    })))
}

async fn dismiss_cleanup(
    State(s): State<SharedState>,
    ApiPath(marker): ApiPath<String>,
) -> ApiResult<StatusCode> {
    if !picket_api::unifi_nat::is_marker(&marker) {
        return Err(ApiError::not_found("no such rule"));
    }
    let now = crate::util::ts(&s.clock.now());
    let alerts = s.alerts.clone();
    let (owner, ch) = s
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let dismissed = match super::nat::dismiss(&tx, &marker, &now)? {
                Ok(r) => r,
                Err(super::nat::DismissError::NotFound) => {
                    return Err(CoreError::NotFound("no such rule to clean up".into()));
                }
                Err(super::nat::DismissError::StillOwned) => {
                    return Err(CoreError::ConflictCode(
                        "still_owned",
                        "Picket proves this rule its own under the controller in force: take the network's DNS profile away and its edge removes it (or delete it in UniFi)".into(),
                    ));
                }
            };
            let mut ch = crate::alerts::Changes::default();
            super::nat::resolve_cleanup_alert(&tx, &alerts, &dismissed, "dismissed", &mut ch)?;
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, CoreError>((dismissed.owner_edge, ch))
        })
        .await?;
    s.alerts.announce(ch);
    s.edges.publisher.trigger(Some(&owner));
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    const T: &str = "unifi";
    Routes::new()
        .route(
            Op::get("/unifi/controllers", "listUnifiControllers", "Each edge's UniFi controller", T)
                .ok::<Vec<ControllerView>>(),
            list_controllers,
        )
        .route(
            Op::get("/unifi/controllers/{edge}", "getUnifiController", "The edge's UniFi controller (404 when it has none)", T)
                .ok::<ControllerView>()
                .err("404", "The edge has no controller."),
            get_controller,
        )
        .route(
            Op::put(
                "/unifi/controllers/{edge}",
                "putUnifiController",
                "Set the edge's own UniFi controller: the console URL of a single-site controller (such as the UniFi gateway's own Network application; the edge refuses one that lists more than one site), the secret holding the API key (an admin's: Picket also writes), how its certificate is trusted, the refresh period and the assignments' maximum age. Another key secret, trust store or pin starts a new generation: the old one's snapshot and reads go, and bindings and writes made under it don't apply until confirmed again. Another URL alone does so too unless the same console (its site and gateway) answers there; until a read shows that, the edge writes nothing to it",
                T,
            )
            .query::<ControllerEdit>()
            .body::<ControllerBody>()
            .err("409", "`controller_changed`: the controller settings changed since they were read.")
            .ok::<ControllerView>()
            .err("422", "`invalid`: an unknown edge, secret or trust store, both a pin and a trust store, a URL that isn't https://<host>[:port], or a period out of range. Nothing changed."),
            put_controller,
        )
        .route(
            Op::get(
                "/unifi/status",
                "getUnifiStatus",
                "Each edge's controller, its reads and capabilities, its snapshot's age and expiry, and its assignment and lease",
                T,
            )
            .ok::<StatusView>(),
            status,
        )
        .route(
            Op::get("/unifi/networks", "listUnifiNetworks", "The networks of the edges' snapshots (one edge's with edge), with their bindings", T)
                .query::<EdgeFilter>()
                .ok::<Vec<NetworkView>>(),
            networks,
        )
        .route(
            Op::get("/unifi/icons/{hash}", "getUnifiIcon", "A cached UniFi device thumbnail", T)
                .ok_raw(&["image/png"], |_| serde_json::json!({"type":"string","format":"binary"}))
                .err("404", "No such thumbnail"),
            super::icons::get,
        )
        .route(
            Op::get("/unifi/clients", "listUnifiClients", "The clients of the edges' snapshots, with the profiles each gets on its edge and why", T)
                .query::<EdgeFilter>()
                .ok::<Vec<ClientView>>(),
            clients,
        )
        .route(
            Op::get("/unifi/devices", "listUnifiDevices", "The UniFi devices (gateways included) of the edges' snapshots, with their adoption, tags and profiles", T)
                .query::<EdgeFilter>()
                .ok::<Vec<DeviceView>>(),
            devices,
        )
        .route(
            Op::get("/unifi/known-devices", "listKnownDevices", "The clients and UniFi devices the edges' controllers list with an ID, with their names: the devices the query log can be filtered by", T)
                .ok::<Vec<super::KnownDevice>>(),
            known_devices,
        )
        .route(
            Op::get("/unifi/bindings", "listUnifiBindings", "Bindings of networks to profiles, with where each stands", T)
                .query::<EdgeFilter>()
                .ok::<Vec<BindingView>>(),
            list_bindings,
        )
        .route(
            Op::post(
                "/unifi/bindings",
                "saveUnifiBindings",
                "Save a previewed set of changes to one edge's bindings, all or none; gives the bindings added or changed",
                T,
            )
            .query::<Reviewed>()
            .body::<BindingChanges>()
            .ok::<Vec<BindingView>>()
            .err("409", "`no_controller` (the edge has none), `no_snapshot`, `object_missing`, `network_disabled` (a disabled or WAN network), `binding_exists`, `needs_network_profile` (an additional profile before the network's own), `has_additional` (a network's own profile removed before its additional ones), `too_many_bindings`, `too_many_networks` (an edge redirects at most 64, each with a profile of its own), `controller_changed` (a binding names another controller), `snapshot_changed` (the edge's controller, snapshot or bindings are no longer those `token` names: preview again). Nothing changed.")
            .err("422", "`invalid`: an unknown edge, profile or binding id, an `id` of another network's binding or given twice, or changes of no edge, of several or of another edge than the token names. Nothing changed."),
            save_bindings,
        )
        .route(
            Op::post(
                "/unifi/preview",
                "previewUnifiBindings",
                "What binding changes would change on each edge they touch (assignment ids, and each network, client and device whose profiles would differ); saves nothing",
                T,
            )
            .body::<BindingChanges>()
            .ok::<PreviewView>()
            .err("409", "As `POST unifi/bindings` (other than `snapshot_changed`), for the first refused upsert or removal (such as `has_additional`).")
            .err("422", "`invalid`: an unknown binding id, or as `POST unifi/bindings`; the message names the upsert."),
            post_preview,
        )
        .route(
            Op::get(
                "/unifi/profile-usage",
                "getUnifiProfileUsage",
                "Each profile (or the one asked for): the networks it serves, where its groups and tags stand on each edge and who is in them: editing it changes them all",
                T,
            )
            .query::<ProfileFilter>()
            .ok::<Vec<ProfileUsage>>(),
            profile_usage,
        )
        .route(
            Op::get("/unifi/writes", "listUnifiWrites", "Controller writes (one edge's with edge), newest first (at most 200), with controller acceptance and edge activation", T)
                .query::<EdgeFilter>()
                .ok::<Vec<WriteView>>(),
            list_writes,
        )
        .route(
            Op::post(
                "/unifi/writes",
                "createUnifiWrite",
                "Ask an edge to write to its controller: rename a client or UniFi device, set the profiles a client or UniFi device gets of its own (through Picket's groups or tags; other memberships stay), or remove a client without a record from a group that lists it. Needs a recent complete read. Answered once queued (202); follow it in GET unifi/writes",
                T,
            )
            .body::<WriteBody>()
            .ok::<WriteView>()
            .status("202")
            .err("409", "`no_controller`, `controller_changed` (reload the inventory), `multi_site_unsupported` (the latest read lists more than one site), `stale_read` (no recent complete read), `no_snapshot` (none within its maximum age), `unsupported` (the controller lacks client groups or device tags), `not_ready` (Picket hasn't made the profile's group or tag yet), `membership_changed` (the last complete read has a record of the client to remove, or the group no longer lists it), `too_many_writes`, `changed` (the controller changed meanwhile). Nothing changed.")
            .err("422", "`invalid`: an unknown edge, client, device or profile, or a malformed op. Nothing changed."),
            create_write,
        )
        .route(
            Op::get(
                "/unifi/network-policies",
                "listUnifiNetworkPolicies",
                "Every edge's networks (one edge's with edge) with whether their DNS is redirected, their destination access policy, what the edge last proved of them, its NAT results and the NAT rules still to clean up; and a row for each network whose rules are left over from a controller or network gone",
                T,
            )
            .query::<EdgeFilter>()
            .ok::<Vec<super::nat::PolicyRow>>()
            .err("404", "No such edge."),
            list_network_policies,
        )
        .route(
            Op::put(
                "/unifi/network-policies",
                "putUnifiNetworkPolicy",
                "Change one network's policy on one edge, as read from GET unifi/network-policies (its controller generation, and its policy as `base`): checked against the edge's latest read, its controller and the policy stored now, then saved as an edge change with the usual config checks. The default policy (destination access off) removes it. Any other policy is confirmed by this request under the generation: a policy applies only as confirmed here, so one saved any other way, or left from another controller generation, stays suspended (the row's suspended says why) until it is sent here again",
                T,
            )
            .body::<NetworkPolicyBody>()
            .ok::<super::nat::PolicyRow>()
            .err("409", "`no_controller`, `controller_changed` (read again), `no_snapshot` (only the default policy is taken before the first complete read), `object_missing` (only the default policy is taken for a network gone from the read), `network_disabled`, `network_routed`, `intent_changed` (the stored policy isn't `base` any more: read it again). Nothing changed.")
            .err("422", "`invalid`: an unknown edge or a malformed network id; or the edge's config checks (`too_many`, …). Nothing changed."),
            put_network_policy,
        )
        .route(
            Op::delete(
                "/unifi/network-policies/cleanup/{marker}",
                "dismissUnifiNatCleanup",
                "Forget a NAT rule Picket created that it can't prove gone (unproven under this controller, released by an administrator, or of another controller generation), once it was removed in UniFi by hand",
                T,
            )
            .no_content()
            .err("404", "No such rule to clean up.")
            .err("409", "`still_owned`: Picket proves it its own under the controller in force and removes it itself."),
            dismiss_cleanup,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_view_reuses_issued_assignment_per_edge() {
        let now = jiff::Timestamp::from_second(1_800_000_000).unwrap();
        let now_s = crate::util::ts(&now);
        let mut model = Model::default();
        model.edges.insert(
            "e1".into(),
            crate::config::model::EdgeDef {
                id: "e1".into(),
                ..Default::default()
            },
        );
        let snap = Snapshot {
            site: "s1".into(),
            read_id: "r1".into(),
            observed_at: now,
            adoption: true,
            max_age_s: 3600,
            inventory: std::sync::Arc::new(wire::SiteInventory {
                id: "s1".into(),
                name: "default".into(),
                desc: "Home".into(),
                clients: vec![ClientInfo {
                    mac: "aa:00:00:00:00:01".into(),
                    name: Some("Alice".into()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        let mut inputs = Inputs {
            now,
            ..Default::default()
        };
        inputs.controllers.insert(
            "e1".into(),
            Controller {
                generation: "g1".into(),
                edge: "e1".into(),
                url: "https://192.0.2.1".into(),
                api_key_secret: "k".into(),
                trust_store: None,
                pin_sha256: None,
                refresh_s: 300,
                max_age_s: 3600,
                updated_at: now_s.clone(),
                multi_site_refused: false,
                proven_url: String::new(),
            },
        );
        inputs.snapshots.insert("e1".into(), snap);
        let expected_issued = super::super::issue(&inputs, &model, &model.edges["e1"]).unwrap();
        let mut states = BTreeMap::new();
        states.insert(
            "e1".into(),
            store::EdgeStateRow {
                assignment_id: Some(now_s.clone()),
                read_id: None,
                observed_at: Some(now_s.clone()),
                applied_id: Some(expected_issued.lease.id.clone()),
                applied_lease: Some(expected_issued.lease.clone()),
                applied_at: None,
            },
        );
        let mk = |id: &str, name: &str, verified: bool| store::WriteRow {
            id: id.into(),
            edge: "e1".into(),
            generation: "g1".into(),
            site: "s1".into(),
            op: WriteOp::RenameClient {
                mac: "aa:00:00:00:00:01".into(),
                name: name.into(),
            },
            requested_at: now_s.clone(),
            state: if verified { "verified" } else { "requested" }.into(),
            error: None,
            created: None,
            reported_at: None,
            written_at: None,
            verified_read: verified.then(|| "r1".into()),
            verified_observed_at: verified.then(|| now_s.clone()),
        };

        // Unverified writes never build or cache an assignment.
        let mut issued = HashMap::new();
        let v0 = write_view(
            mk("w0", "Alice", false),
            &model,
            &inputs,
            &states,
            &|_| false,
            &mut issued,
        );
        assert!(!v0.activation[0].active);
        assert!(issued.is_empty());

        // Multiple verified writes on one edge reuse a single cached assignment build.
        let v1 = write_view(
            mk("w1", "Alice", true),
            &model,
            &inputs,
            &states,
            &|_| false,
            &mut issued,
        );
        let v2 = write_view(
            mk("w2", "Reverted", true),
            &model,
            &inputs,
            &states,
            &|_| false,
            &mut issued,
        );
        assert!(v1.activation[0].active);
        assert!(!v2.activation[0].active);
        assert_eq!(issued.len(), 1);
        assert_eq!(
            issued["e1"].as_ref().map(|i| i.lease.id.as_str()),
            Some(expected_issued.lease.id.as_str())
        );
    }
}
