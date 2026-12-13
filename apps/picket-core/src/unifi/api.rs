//! The UniFi routes of the UI API (`/api/ui/v1/unifi/…`):
//!
//! | Route | What |
//! |---|---|
//! | `GET`, `PUT`, `DELETE controller` | the controller the designated edge reads |
//! | `GET status` | reads, each site's snapshot age, each integrated edge's assignment |
//! | `GET networks`, `clients`, `devices`, `groups` (`?edge=`) | the snapshots' objects, with bindings and effective profiles |
//! | `GET bindings` (`?edge=`), `POST bindings`, `PUT`/`DELETE bindings/{id}` | the bindings |
//! | `POST preview` | what binding changes would change, without saving them |
//! | `GET profile-usage` (`?profile=`) | the bindings and edges each profile serves |
//! | `GET writes`, `POST writes` (`202`) | controller writes and how far each got |

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use picket_api::unifi::{
    self as wire, Assignment, Capabilities, ClientInfo, ControllerError, ControllerWrite, DeviceInfo,
    GroupKind, Network, Source, WriteOp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Binding, BindingKind, BindingState, Controller, Inputs, Snapshot, store};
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
/// Most groups one membership write adds or removes.
pub const MAX_WRITE_GROUPS: usize = 16;

// ---------------------------------------------------------------------------------------------
// Controller

/// `PUT unifi/controller`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControllerBody {
    /// The designated edge: the only one that talks to the controller.
    pub edge: String,
    /// `https://<host>[:port]` of the UniFi OS console.
    pub url: String,
    /// The name of the secret holding the API key (set with `PUT secrets/{name}`; never returned).
    pub api_key_secret: String,
    /// A trust store (id) the controller's certificate chains to, for a private CA.
    #[serde(default)]
    pub trust_store: Option<String>,
    /// The SHA-256 of the controller's leaf certificate (DER), 64 lowercase hex digits: explicit
    /// trust in a self-signed console certificate.
    #[serde(default)]
    pub pin_sha256: Option<String>,
    /// Picket may write to the controller (renames, memberships, groups it creates). Default false.
    #[serde(default)]
    pub writes: bool,
    /// Seconds between periodic reads, 60 to 3600 (default 300).
    #[serde(default)]
    pub refresh_s: Option<u32>,
    /// How long after its read an assignment may grant access, 900 to 604800 seconds (default
    /// 86400), and at least twice `refresh_s`.
    #[serde(default)]
    pub max_age_s: Option<u64>,
}

/// The controller.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ControllerView {
    pub edge: String,
    pub url: String,
    pub api_key_secret: String,
    /// The secret has a value.
    pub api_key_set: bool,
    pub trust_store: Option<String>,
    pub pin_sha256: Option<String>,
    pub writes: bool,
    pub refresh_s: u32,
    pub max_age_s: u64,
    /// The sites the designated edge reads: every integrated edge's (`unifi.site`).
    pub sites: Vec<String>,
    pub updated_at: String,
}

fn controller_view(c: &Controller, model: &Model) -> ControllerView {
    ControllerView {
        edge: c.edge.clone(),
        url: c.url.clone(),
        api_key_secret: c.api_key_secret.clone(),
        api_key_set: model.secrets.get(&c.api_key_secret).is_some_and(|s| s.has_value),
        trust_store: c.trust_store.clone(),
        pin_sha256: c.pin_sha256.clone(),
        writes: c.writes,
        refresh_s: c.refresh_s,
        max_age_s: c.max_age_s,
        sites: super::controller_sites(model),
        updated_at: c.updated_at.clone(),
    }
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks a controller body against `model`.
pub fn check_controller(b: &ControllerBody, model: &Model, now: &str) -> CoreResult<Controller> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    if !model.edges.contains_key(&b.edge) {
        return bad(format!("edge: no edge {:?}", b.edge));
    }
    match url::Url::parse(&b.url) {
        Ok(u)
            if u.scheme() == "https"
                && u.host_str().is_some_and(|h| !h.is_empty())
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && matches!(u.path(), "" | "/") => {}
        _ => return bad("url: https://<host>[:port], without a path, credentials or query".into()),
    }
    if !model.secrets.contains_key(&b.api_key_secret) {
        return bad(format!(
            "api_key_secret: no secret {:?} (set it with PUT secrets/{{name}} first)",
            b.api_key_secret
        ));
    }
    if let Some(t) = &b.trust_store
        && !model.trust_stores.contains_key(t)
    {
        return bad(format!("trust_store: no trust store {t:?}"));
    }
    if b.pin_sha256.as_deref().is_some_and(|p| !is_hex64(p)) {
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
        edge: b.edge.clone(),
        url: b.url.trim_end_matches('/').to_owned(),
        api_key_secret: b.api_key_secret.clone(),
        trust_store: b.trust_store.clone(),
        pin_sha256: b.pin_sha256.clone(),
        writes: b.writes,
        refresh_s,
        max_age_s,
        updated_at: now.to_owned(),
    })
}

async fn get_controller(State(s): State<SharedState>) -> ApiResult<Json<ControllerView>> {
    let model = s.config.model().await?;
    let c =
        s.db.read(|c| store::controller(c).map_err(CoreError::from))
            .await?
            .ok_or_else(|| ApiError::not_found("no UniFi controller is set"))?;
    Ok(Json(controller_view(&c, &model)))
}

async fn put_controller(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<ControllerBody>,
) -> ApiResult<Json<ControllerView>> {
    let model = s.config.model().await?;
    let c = check_controller(&body, &model, &s.clock.now_ts())?;
    let stored = c.clone();
    s.db.write(move |db| store::put_controller(db, &stored).map_err(CoreError::from))
        .await?;
    s.edges.publisher.trigger(None);
    Ok(Json(controller_view(&c, &model)))
}

async fn delete_controller(State(s): State<SharedState>) -> ApiResult<StatusCode> {
    if !s
        .db
        .write(|db| store::delete_controller(db).map_err(CoreError::from))
        .await?
    {
        return Err(ApiError::not_found("no UniFi controller is set"));
    }
    s.edges.publisher.trigger(None);
    Ok(StatusCode::NO_CONTENT)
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
    /// When it completed (never later than `received_at`).
    pub observed_at: String,
    pub received_at: String,
    /// Every list of every site was read in full.
    pub complete: bool,
    pub version: Option<String>,
    pub capabilities: Capabilities,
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

/// How old a site's snapshot is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    /// Within the refresh rhythm.
    Fresh,
    /// Older than three refresh periods: reconciliation has stopped; still in force.
    Stale,
    /// Older than `max_age_s`: its edges refuse integrated access.
    Expired,
    /// No complete read yet.
    Missing,
}

/// A site an integrated edge serves, or a snapshot core keeps.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SiteStatus {
    pub id: String,
    pub name: Option<String>,
    pub desc: Option<String>,
    /// The read its snapshot is.
    pub read_id: Option<String>,
    pub observed_at: Option<String>,
    pub age_s: Option<u64>,
    /// When assignments resting on it stop granting access.
    pub expires_at: Option<String>,
    pub freshness: Freshness,
    /// The integrated edges serving it.
    pub edges: Vec<String>,
}

/// Where an integrated edge's assignment stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentState {
    /// The edge applies the current assignment and its lease holds.
    Active,
    /// Issued; the edge hasn't reported applying it yet.
    Pending,
    /// The lease ended: the edge refuses integrated access.
    Expired,
    /// None to issue: no controller, or no complete read of the edge's site.
    Missing,
}

/// An integrated edge.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct EdgeStatus {
    pub edge: String,
    pub name: String,
    pub site: String,
    /// The designated edge.
    pub designated: bool,
    /// The assignment issued now (its id).
    pub assignment: Option<String>,
    pub lease_observed_at: Option<String>,
    pub lease_expires_at: Option<String>,
    /// The assignment the edge last reported applying, and since when.
    pub applied: Option<String>,
    pub applied_at: Option<String>,
    pub state: AssignmentState,
}

/// `GET unifi/status`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct StatusView {
    pub controller: Option<ControllerView>,
    pub last_read: Option<ReadView>,
    pub last_complete_read: Option<ReadView>,
    /// Writes are enabled and the last read found the key's role permits them.
    pub writes_enabled: bool,
    pub sites: Vec<SiteStatus>,
    pub edges: Vec<EdgeStatus>,
}

fn ts_of(unix: i64) -> String {
    crate::util::ts(&jiff::Timestamp::from_second(unix).unwrap_or_default())
}

async fn status(State(s): State<SharedState>) -> ApiResult<Json<StatusView>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let ((last, complete), states, names) =
        s.db.read(|c| {
            let names: BTreeMap<String, (String, String)> = c
                .prepare("SELECT site_id, name, descr FROM unifi_sites")?
                .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
                .collect::<rusqlite::Result<_>>()?;
            Ok::<_, CoreError>((store::last_reads(c)?, store::edge_states(c)?, names))
        })
        .await?;
    let now = s.clock.now();
    let c = inputs.controller.as_ref();
    let mut site_ids: BTreeSet<String> = super::controller_sites(&model).into_iter().collect();
    site_ids.extend(inputs.snapshots.keys().cloned());
    let sites = site_ids
        .into_iter()
        .map(|id| {
            let snap = inputs.snapshots.get(&id);
            let age_s = snap.map(|x| u64::try_from((now - x.observed_at).as_secs()).unwrap_or(0));
            let freshness = match (age_s, c) {
                (None, _) => Freshness::Missing,
                (Some(a), Some(c)) if a >= c.max_age_s => Freshness::Expired,
                (Some(a), Some(c)) if a >= u64::from(c.refresh_s) * super::STALE_REFRESHES => {
                    Freshness::Stale
                }
                (Some(_), None) => Freshness::Expired,
                _ => Freshness::Fresh,
            };
            SiteStatus {
                name: names.get(&id).map(|n| n.0.clone()),
                desc: names.get(&id).map(|n| n.1.clone()),
                read_id: snap.map(|x| x.read_id.clone()),
                observed_at: snap.map(|x| crate::util::ts(&x.observed_at)),
                age_s,
                expires_at: snap.zip(c).map(|(x, c)| {
                    ts_of(
                        x.observed_at
                            .as_second()
                            .saturating_add(crate::util::sat_i64(c.max_age_s)),
                    )
                }),
                freshness,
                edges: model
                    .edges
                    .values()
                    .filter(|e| super::edge_site(e) == Some(id.as_str()))
                    .map(|e| e.id.clone())
                    .collect(),
                id,
            }
        })
        .collect();
    let edges = model
        .edges
        .values()
        .filter_map(|def| {
            let site = super::edge_site(def)?.to_owned();
            let issued = super::issue(&inputs, &model, def);
            let (applied, applied_at) = states
                .get(&def.id)
                .map(|st| (st.3.clone(), st.4.clone()))
                .unwrap_or_default();
            let state = match &issued {
                None => AssignmentState::Missing,
                Some(i) if i.lease.expires_at <= now.as_second() => AssignmentState::Expired,
                Some(i) if applied.as_deref() == Some(i.lease.id.as_str()) => AssignmentState::Active,
                Some(_) => AssignmentState::Pending,
            };
            Some(EdgeStatus {
                edge: def.id.clone(),
                name: def.name.clone(),
                site,
                designated: c.is_some_and(|c| c.edge == def.id),
                assignment: issued.as_ref().map(|i| i.lease.id.clone()),
                lease_observed_at: issued.as_ref().map(|i| ts_of(i.lease.observed_at)),
                lease_expires_at: issued.as_ref().map(|i| ts_of(i.lease.expires_at)),
                applied,
                applied_at,
                state,
            })
        })
        .collect();
    let writes_enabled =
        c.is_some_and(|c| c.writes) && complete.as_ref().is_some_and(|r| r.capabilities.writes);
    Ok(Json(StatusView {
        controller: c.map(|c| controller_view(c, &model)),
        last_read: last.map(read_view),
        last_complete_read: complete.map(read_view),
        writes_enabled,
        sites,
        edges,
    }))
}

// ---------------------------------------------------------------------------------------------
// Bindings

/// A binding with where it stands.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct BindingView {
    pub id: String,
    /// The edge that owns it.
    pub edge: String,
    pub site: String,
    pub kind: BindingKind,
    /// The object's controller id.
    pub object: String,
    pub profile: String,
    /// An additional profile a network's clients may name (networks only).
    pub additional: bool,
    /// The `$ctag` value its clients or devices carry (groups and tags only).
    pub ctag: Option<String>,
    /// The object's name in the site's snapshot now.
    pub name: Option<String>,
    /// Its name when it was bound.
    pub name_at_bind: String,
    /// The name differs from the one it had when bound (the binding holds).
    pub renamed: bool,
    /// The name says `Picket:Profile:<another profile>`: misleading, never acted on.
    pub misleading_name: bool,
    pub state: BindingState,
    pub created_at: String,
    pub updated_at: String,
}

fn binding_view(b: &Binding, model: &Model, inputs: &Inputs, all: &[Binding]) -> BindingView {
    let site = model.edges.get(&b.edge).and_then(super::edge_site);
    let snap = inputs.snapshots.get(&b.site);
    let name = snap.and_then(|s| super::object_name(&s.inventory, b.kind, &b.object));
    BindingView {
        id: b.id.clone(),
        edge: b.edge.clone(),
        site: b.site.clone(),
        kind: b.kind,
        object: b.object.clone(),
        profile: b.profile.clone(),
        additional: b.additional,
        ctag: b.ctag.clone(),
        name: name.map(str::to_owned),
        name_at_bind: b.name_at_bind.clone(),
        renamed: name.is_some_and(|n| n != b.name_at_bind),
        misleading_name: name.is_some_and(|n| super::misleading_name(n, &b.profile)),
        state: super::binding_state(b, site, snap, model, all),
        created_at: b.created_at.clone(),
        updated_at: b.updated_at.clone(),
    }
}

/// `POST unifi/bindings`; also an `upsert` of `POST unifi/preview`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingBody {
    /// In a preview: the binding this one replaces. Not taken by `POST bindings`.
    #[serde(default)]
    pub id: Option<String>,
    /// The integrated edge that owns it; the object is of its site.
    pub edge: String,
    pub kind: BindingKind,
    /// The object's controller id (from `GET unifi/networks` or `groups`).
    pub object: String,
    pub profile: String,
    /// Networks only: an additional profile its clients may name, beside the network's own.
    #[serde(default)]
    pub additional: bool,
    /// Groups and tags only: the `$ctag` value its members carry, 1 to 64 of `a-z0-9_-`.
    #[serde(default)]
    pub ctag: Option<String>,
}

/// `PUT unifi/bindings/{id}`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingUpdate {
    pub profile: String,
    #[serde(default)]
    pub ctag: Option<String>,
}

fn is_ctag(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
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
    let Some(def) = model.edges.get(&b.edge) else {
        return bad(format!("edge: no edge {:?}", b.edge));
    };
    if !model.profiles.contains_key(&b.profile) {
        return bad(format!("profile: no profile {:?}", b.profile));
    }
    if b.additional && b.kind != BindingKind::Network {
        return bad("additional: networks only".into());
    }
    match &b.ctag {
        Some(_) if b.kind == BindingKind::Network => return bad("ctag: groups and tags only".into()),
        Some(t) if !is_ctag(t) => return bad("ctag: 1 to 64 of a-z, 0-9, _ and -".into()),
        _ => {}
    }
    let Some(site) = super::edge_site(def) else {
        return Err(CoreError::ConflictCode(
            "not_integrated",
            format!("edge {:?} has no UniFi site (unifi.site)", b.edge),
        ));
    };
    let Some(snap) = inputs.snapshots.get(site) else {
        return Err(CoreError::ConflictCode(
            "no_snapshot",
            format!("no complete controller read of site {site:?} yet"),
        ));
    };
    let Some(name) = super::object_name(&snap.inventory, b.kind, &b.object) else {
        return Err(CoreError::ConflictCode(
            "object_missing",
            format!(
                "site {site:?} has no {} {:?}",
                b.kind.as_str().replace('_', " "),
                b.object
            ),
        ));
    };
    let same = |x: &&Binding| x.edge == b.edge && x.kind == b.kind && x.object == b.object;
    if all
        .iter()
        .filter(same)
        .any(|x| x.profile == b.profile || (!x.additional && !b.additional))
    {
        return Err(CoreError::ConflictCode(
            "binding_exists",
            "the object already maps to this profile, or already has its profile on this edge".into(),
        ));
    }
    if b.additional && !all.iter().filter(same).any(|x| !x.additional) {
        return Err(CoreError::ConflictCode(
            "needs_network_profile",
            "an additional profile needs the network's own profile first".into(),
        ));
    }
    if all.len() >= super::MAX_BINDINGS {
        return Err(CoreError::ConflictCode(
            "too_many_bindings",
            format!("at most {} bindings", super::MAX_BINDINGS),
        ));
    }
    Ok(Binding {
        id,
        edge: b.edge.clone(),
        site: site.to_owned(),
        kind: b.kind,
        object: b.object.clone(),
        profile: b.profile.clone(),
        additional: b.additional,
        ctag: b.ctag.clone(),
        name_at_bind: name.to_owned(),
        created_at: now.to_owned(),
        updated_at: now.to_owned(),
    })
}

fn new_binding_id() -> String {
    format!("b-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff)
}

/// `?edge=`: one edge's objects or bindings (its site's), else all.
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

async fn create_binding(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<BindingBody>,
) -> ApiResult<(StatusCode, Json<BindingView>)> {
    if body.id.is_some() {
        return Err(ApiError::unprocessable("id: set by core"));
    }
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let now = s.clock.now_ts();
    let b = check_binding(&body, new_binding_id(), &model, &inputs, &inputs.bindings, &now)?;
    let stored = b.clone();
    s.db.write(move |c| {
        let tx = c.transaction()?;
        // Checked against what the write sees: a binding made meanwhile is refused alike.
        let all = store::bindings(&tx, Some(&stored.edge))?;
        let same = |x: &&Binding| x.kind == stored.kind && x.object == stored.object;
        if all
            .iter()
            .filter(same)
            .any(|x| x.profile == stored.profile || (!x.additional && !stored.additional))
        {
            return Err(CoreError::ConflictCode(
                "binding_exists",
                "the object already has this binding".into(),
            ));
        }
        store::insert_binding(&tx, &stored)?;
        tx.commit()?;
        Ok::<_, CoreError>(())
    })
    .await?;
    s.edges.publisher.trigger(Some(&b.edge));
    let mut all = inputs.bindings.clone();
    all.push(b.clone());
    Ok((StatusCode::CREATED, Json(binding_view(&b, &model, &inputs, &all))))
}

async fn update_binding(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiJson(body): ApiJson<BindingUpdate>,
) -> ApiResult<Json<BindingView>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let old = inputs
        .bindings
        .iter()
        .find(|b| b.id == id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("no such binding"))?;
    if !model.profiles.contains_key(&body.profile) {
        return Err(ApiError::unprocessable(format!(
            "profile: no profile {:?}",
            body.profile
        )));
    }
    match &body.ctag {
        Some(_) if old.kind == BindingKind::Network => {
            return Err(ApiError::unprocessable("ctag: groups and tags only"));
        }
        Some(t) if !is_ctag(t) => return Err(ApiError::unprocessable("ctag: 1 to 64 of a-z, 0-9, _ and -")),
        _ => {}
    }
    if inputs.bindings.iter().any(|x| {
        x.id != old.id
            && x.edge == old.edge
            && x.kind == old.kind
            && x.object == old.object
            && x.profile == body.profile
    }) {
        return Err(CoreError::ConflictCode(
            "binding_exists",
            "the object already maps to this profile".into(),
        )
        .into());
    }
    let b = Binding {
        profile: body.profile,
        ctag: body.ctag,
        updated_at: s.clock.now_ts(),
        ..old
    };
    let stored = b.clone();
    s.db.write(move |c| store::update_binding(c, &stored).map_err(CoreError::from))
        .await?;
    s.edges.publisher.trigger(Some(&b.edge));
    let all: Vec<Binding> = inputs
        .bindings
        .iter()
        .map(|x| if x.id == b.id { b.clone() } else { x.clone() })
        .collect();
    Ok(Json(binding_view(&b, &model, &inputs, &all)))
}

async fn delete_binding(State(s): State<SharedState>, ApiPath(id): ApiPath<String>) -> ApiResult<StatusCode> {
    let edge =
        s.db.write(move |c| {
            let tx = c.transaction()?;
            let Some(b) = store::binding(&tx, &id)? else {
                return Err(CoreError::NotFound("no such binding".into()));
            };
            // A network's own profile goes last: additional ones need it.
            if b.kind == BindingKind::Network && !b.additional {
                let others = store::bindings(&tx, Some(&b.edge))?;
                if others
                    .iter()
                    .any(|x| x.kind == b.kind && x.object == b.object && x.additional)
                {
                    return Err(CoreError::ConflictCode(
                        "has_additional",
                        "delete the network's additional profiles first".into(),
                    ));
                }
            }
            store::delete_binding(&tx, &id)?;
            tx.commit()?;
            Ok::<_, CoreError>(b.edge)
        })
        .await?;
    s.edges.publisher.trigger(Some(&edge));
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Effective profiles

/// Ordinary DNS (and unnamed encrypted DNS): the profile and why, or why it is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct OrdinaryView {
    pub profile: Option<String>,
    /// How it was chosen (`network_profile`, `group_profile`, `groups_include_network`,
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
    /// Why they are permitted (`named_network`, `named_group`, `named_tag`).
    pub selected: Option<String>,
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
    /// Its `$ctag` values.
    pub ctags: Vec<String>,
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
        Ok((p, sel)) => NamedView {
            profiles: p.clone(),
            selected: Some(sel.as_str().into()),
            refusal: None,
        },
        Err(r) => NamedView {
            profiles: vec![],
            selected: None,
            refusal: Some(r.as_str().into()),
        },
    };
    (ordinary, named)
}

fn effective_view(edge: &str, id: &str, a: &Assignment, source: Source<'_>, mac: &str) -> EffectiveView {
    let (ordinary, named) = outcome(&wire::effective(a, source));
    let ctags = a
        .device(mac)
        .map(|d| d.ctags.clone())
        .or_else(|| a.client(mac).map(|c| c.ctags.clone()))
        .unwrap_or_default();
    EffectiveView {
        edge: edge.to_owned(),
        assignment: id.to_owned(),
        ordinary,
        named,
        ctags,
    }
}

/// The assignments issued now on `site`'s edges: (edge, id, assignment).
fn site_assignments(inputs: &Inputs, model: &Model, site: &str) -> Vec<(String, String, Assignment)> {
    model
        .edges
        .values()
        .filter(|e| super::edge_site(e) == Some(site))
        .filter_map(|e| super::issue(inputs, model, e).map(|i| (e.id.clone(), i.lease.id, i.assignment)))
        .collect()
}

/// The snapshots `edge` selects: its site's, or every one.
fn selected_snapshots<'a>(
    inputs: &'a Inputs,
    model: &Model,
    edge: Option<&str>,
) -> CoreResult<Vec<&'a Snapshot>> {
    match edge {
        None => Ok(inputs.snapshots.values().collect()),
        Some(e) => {
            let def = model
                .edges
                .get(e)
                .ok_or_else(|| CoreError::NotFound(format!("no edge {e:?}")))?;
            Ok(super::edge_site(def)
                .and_then(|s| inputs.snapshots.get(s))
                .into_iter()
                .collect())
        }
    }
}

/// A network of a site.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct NetworkView {
    pub site: String,
    #[serde(flatten)]
    pub network: Network,
    /// Its bindings, on every edge serving the site.
    pub bindings: Vec<BindingView>,
}

/// A client of a site.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ClientView {
    pub site: String,
    #[serde(flatten)]
    pub client: ClientInfo,
    /// What it gets on each edge serving the site, on the network the controller places it in.
    pub effective: Vec<EffectiveView>,
}

/// A UniFi device (gateways included).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceView {
    pub site: String,
    #[serde(flatten)]
    pub device: DeviceInfo,
    /// The device tags it carries (ids).
    pub tags: Vec<String>,
    pub effective: Vec<EffectiveView>,
}

/// A client group or a device tag.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct GroupView {
    pub site: String,
    pub kind: GroupKind,
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    pub bindings: Vec<BindingView>,
}

struct Lists {
    model: std::sync::Arc<Model>,
    inputs: Inputs,
}

async fn lists(s: &AppState) -> CoreResult<Lists> {
    Ok(Lists {
        model: s.config.model().await?.into(),
        inputs: super::inputs(s).await?,
    })
}

fn bindings_of(l: &Lists, site: &str, kind: BindingKind, object: &str) -> Vec<BindingView> {
    l.inputs
        .bindings
        .iter()
        .filter(|b| b.site == site && b.kind == kind && b.object == object)
        .map(|b| binding_view(b, &l.model, &l.inputs, &l.inputs.bindings))
        .collect()
}

async fn networks(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<NetworkView>>> {
    let l = lists(&s).await?;
    let mut out = Vec::new();
    for snap in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        for n in &snap.inventory.networks {
            out.push(NetworkView {
                site: snap.site.clone(),
                network: n.clone(),
                bindings: bindings_of(&l, &snap.site, BindingKind::Network, &n.id),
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
    for snap in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        let assignments = site_assignments(&l.inputs, &l.model, &snap.site);
        for c in &snap.inventory.clients {
            let effective = assignments
                .iter()
                .filter(|(e, _, _)| q.edge.as_ref().is_none_or(|q| q == e))
                .map(|(e, id, a)| {
                    let source = Source::Local {
                        network: c.network_id.as_deref(),
                        mac: &c.mac,
                    };
                    effective_view(e, id, a, source, &c.mac)
                })
                .collect();
            out.push(ClientView {
                site: snap.site.clone(),
                client: c.clone(),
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
    for snap in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        let assignments = site_assignments(&l.inputs, &l.model, &snap.site);
        for d in &snap.inventory.devices {
            let effective = assignments
                .iter()
                .filter(|(e, _, _)| q.edge.as_ref().is_none_or(|q| q == e))
                .map(|(e, id, a)| {
                    effective_view(
                        e,
                        id,
                        a,
                        Source::Local {
                            network: None,
                            mac: &d.mac,
                        },
                        &d.mac,
                    )
                })
                .collect();
            out.push(DeviceView {
                site: snap.site.clone(),
                device: d.clone(),
                tags: snap
                    .inventory
                    .tags
                    .iter()
                    .filter(|t| t.members.contains(&d.mac))
                    .map(|t| t.id.clone())
                    .collect(),
                effective,
            });
        }
    }
    Ok(Json(out))
}

async fn groups(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<GroupView>>> {
    let l = lists(&s).await?;
    let mut out = Vec::new();
    for snap in selected_snapshots(&l.inputs, &l.model, q.edge.as_deref())? {
        for (kind, list, bk) in [
            (
                GroupKind::ClientGroup,
                &snap.inventory.groups,
                BindingKind::ClientGroup,
            ),
            (GroupKind::DeviceTag, &snap.inventory.tags, BindingKind::DeviceTag),
        ] {
            for g in list {
                out.push(GroupView {
                    site: snap.site.clone(),
                    kind,
                    id: g.id.clone(),
                    name: g.name.clone(),
                    members: g.members.clone(),
                    bindings: bindings_of(&l, &snap.site, bk, &g.id),
                });
            }
        }
    }
    Ok(Json(out))
}

// ---------------------------------------------------------------------------------------------
// Preview

/// `POST unifi/preview`: binding changes to try, never saved.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewBody {
    /// Bindings to add, or (with `id`) to put in place of an existing one.
    #[serde(default)]
    pub upsert: Vec<BindingBody>,
    /// Ids of bindings to remove.
    #[serde(default)]
    pub delete: Vec<String>,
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
    pub edge: String,
    pub site: String,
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

/// The preview of `body` (module docs).
pub fn preview(body: &PreviewBody, model: &Model, inputs: &Inputs, now: &str) -> CoreResult<PreviewView> {
    let mut after: Vec<Binding> = inputs.bindings.clone();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    for id in &body.delete {
        let Some(i) = after.iter().position(|b| &b.id == id) else {
            return Err(CoreError::Invalid(format!("delete: no binding {id:?}")));
        };
        touched.insert(after.remove(i).edge);
    }
    for (n, u) in body.upsert.iter().enumerate() {
        let id = match &u.id {
            Some(id) => {
                let Some(i) = after.iter().position(|b| &b.id == id) else {
                    return Err(CoreError::Invalid(format!("upsert[{n}].id: no binding {id:?}")));
                };
                touched.insert(after.remove(i).edge);
                id.clone()
            }
            None => format!("preview-{n}"),
        };
        let b = check_binding(u, id, model, inputs, &after, now).map_err(|e| match e {
            CoreError::Invalid(m) => CoreError::Invalid(format!("upsert[{n}]: {m}")),
            other => other,
        })?;
        touched.insert(b.edge.clone());
        after.push(b);
    }
    let changed = Inputs {
        bindings: after.clone(),
        ..inputs.clone()
    };
    let mut edges = Vec::new();
    for edge in &touched {
        let Some(def) = model.edges.get(edge) else {
            continue;
        };
        let Some(site) = super::edge_site(def) else {
            continue;
        };
        let was = super::issue(inputs, model, def);
        let will = super::issue(&changed, model, def);
        let mut changes = Vec::new();
        let mut truncated = false;
        if let Some(snap) = inputs.snapshots.get(site) {
            let inv = &snap.inventory;
            let (a0, a1) = (
                was.as_ref().map(|i| &i.assignment),
                will.as_ref().map(|i| &i.assignment),
            );
            let subjects = inv
                .networks
                .iter()
                .filter(|n| n.purpose != "wan")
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
            edge: edge.clone(),
            site: site.to_owned(),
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
    ApiJson(body): ApiJson<PreviewBody>,
) -> ApiResult<Json<PreviewView>> {
    if body.upsert.len() + body.delete.len() > 256 {
        return Err(ApiError::unprocessable("at most 256 changes in one preview"));
    }
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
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
    /// The edges whose bindings map to it.
    pub edges: Vec<String>,
    pub bindings: Vec<BindingView>,
}

async fn profile_usage(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<ProfileFilter>,
) -> ApiResult<Json<Vec<ProfileUsage>>> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let mut ids: BTreeSet<String> = inputs.bindings.iter().map(|b| b.profile.clone()).collect();
    if let Some(p) = &q.profile {
        ids.retain(|x| x == p);
        ids.insert(p.clone());
    }
    Ok(Json(
        ids.into_iter()
            .map(|p| {
                let bindings: Vec<BindingView> = inputs
                    .bindings
                    .iter()
                    .filter(|b| b.profile == p)
                    .map(|b| binding_view(b, &model, &inputs, &inputs.bindings))
                    .collect();
                let edges: BTreeSet<String> = bindings.iter().map(|b| b.edge.clone()).collect();
                ProfileUsage {
                    name: model.profiles.get(&p).map(|x| x.name.clone()),
                    profile: p,
                    edges: edges.into_iter().collect(),
                    bindings,
                }
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------------------------
// Writes

/// How far a write got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteViewState {
    /// Waiting for the designated edge.
    Requested,
    /// The controller accepted it; no read has shown it yet.
    Accepted,
    /// A read shows it (the edge's read-back, or core's next complete read).
    Verified,
    Failed,
    /// The designated edge didn't take it within 15 minutes (or writes were turned off).
    Expired,
}

/// Whether an edge of the write's site applies an assignment from a read that shows it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WriteActivation {
    pub edge: String,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WriteView {
    pub id: String,
    pub site: String,
    /// The designated edge it was sent to.
    pub edge: String,
    pub op: WriteOp,
    pub requested_at: String,
    pub state: WriteViewState,
    pub error: Option<ControllerError>,
    /// The id of a group or tag it created.
    pub created: Option<String>,
    pub reported_at: Option<String>,
    /// The complete read that showed it, and when that read completed.
    pub verified_read: Option<String>,
    pub verified_at: Option<String>,
    /// Controller acceptance isn't edge activation: each edge of the site, and whether it
    /// applies the change.
    pub activation: Vec<WriteActivation>,
}

/// `POST unifi/writes`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteBody {
    /// The site's id.
    pub site: String,
    pub op: WriteOp,
}

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct WriteFilter {
    pub site: Option<String>,
}

fn write_view(
    w: store::WriteRow,
    model: &Model,
    states: &BTreeMap<String, store::EdgeStateRow>,
    now: jiff::Timestamp,
) -> WriteView {
    let expired = w.state == "requested"
        && crate::util::parse_ts(&w.requested_at).is_none_or(|t| (now - t).as_secs() >= super::WRITE_TTL_S);
    let state = match w.state.as_str() {
        _ if expired => WriteViewState::Expired,
        "accepted" => WriteViewState::Accepted,
        "verified" => WriteViewState::Verified,
        "failed" => WriteViewState::Failed,
        _ => WriteViewState::Requested,
    };
    let activation = model
        .edges
        .values()
        .filter(|e| super::edge_site(e) == Some(w.site.as_str()))
        .map(|e| WriteActivation {
            edge: e.id.clone(),
            active: w.verified_observed_at.as_ref().is_some_and(|v| {
                states
                    .get(&e.id)
                    .is_some_and(|(issued, _, observed, applied, _)| {
                        issued.is_some() && issued == applied && observed.as_ref().is_some_and(|o| o >= v)
                    })
            }),
        })
        .collect();
    WriteView {
        id: w.id,
        site: w.site,
        edge: w.edge,
        op: w.op,
        requested_at: w.requested_at,
        state,
        error: w.error,
        created: w.created,
        reported_at: w.reported_at,
        verified_read: w.verified_read,
        verified_at: w.verified_observed_at,
        activation,
    }
}

/// Checks a write against the snapshot of its site and the model.
pub fn check_write(b: &WriteBody, model: &Model, snap: &Snapshot) -> CoreResult<()> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    let inv = &snap.inventory;
    let text_ok = |s: &str| s.len() <= wire::MAX_TEXT && !s.chars().any(char::is_control);
    let membership =
        |add: &[String], remove: &[String], list: &[wire::Group], what: &str| -> CoreResult<()> {
            if add.is_empty() && remove.is_empty() {
                return Err(CoreError::Invalid(format!("{what}: add or remove at least one")));
            }
            if add.len() + remove.len() > MAX_WRITE_GROUPS {
                return Err(CoreError::Invalid(format!(
                    "{what}: at most {MAX_WRITE_GROUPS} at once"
                )));
            }
            for g in add.iter().chain(remove) {
                if !list.iter().any(|x| &x.id == g) {
                    return Err(CoreError::Invalid(format!("{what}: site has no {g:?}")));
                }
            }
            if add.iter().any(|g| remove.contains(g)) {
                return Err(CoreError::Invalid(format!(
                    "{what}: one id both added and removed"
                )));
            }
            Ok(())
        };
    match &b.op {
        WriteOp::RenameClient { mac, name } => {
            if !inv.clients.iter().any(|c| &c.mac == mac) {
                return bad(format!("op.mac: site has no client {mac:?}"));
            }
            if !text_ok(name) {
                return bad(format!(
                    "op.name: at most {} bytes, no control characters",
                    wire::MAX_TEXT
                ));
            }
        }
        WriteOp::SetClientGroups { mac, add, remove } => {
            if !wire::is_mac(mac) {
                return bad("op.mac: a lowercase MAC".into());
            }
            membership(add, remove, &inv.groups, "op")?;
        }
        WriteOp::SetDeviceTags { mac, add, remove } => {
            if !inv.devices.iter().any(|d| &d.mac == mac) {
                return bad(format!("op.mac: site has no device {mac:?}"));
            }
            membership(add, remove, &inv.tags, "op")?;
        }
        WriteOp::CreateGroup { kind, name } => {
            let Some(p) = name.strip_prefix(wire::PROFILE_OBJECT_PREFIX) else {
                return bad(format!("op.name: {}<profile id>", wire::PROFILE_OBJECT_PREFIX));
            };
            if !model.profiles.contains_key(p) {
                return bad(format!("op.name: no profile {p:?}"));
            }
            let list = match kind {
                GroupKind::ClientGroup => &inv.groups,
                GroupKind::DeviceTag => &inv.tags,
            };
            if list.iter().any(|g| &g.name == name) {
                return Err(CoreError::ConflictCode(
                    "exists",
                    format!("the site already has {name:?}: bind that one explicitly"),
                ));
            }
        }
    }
    Ok(())
}

async fn list_writes(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<WriteFilter>,
) -> ApiResult<Json<Vec<WriteView>>> {
    let model = s.config.model().await?;
    let (rows, states) =
        s.db.read(move |c| {
            Ok::<_, CoreError>((
                store::list_writes(c, q.site.as_deref(), MAX_WRITES_LISTED)?,
                store::edge_states(c)?,
            ))
        })
        .await?;
    let now = s.clock.now();
    Ok(Json(
        rows.into_iter()
            .map(|w| write_view(w, &model, &states, now))
            .collect(),
    ))
}

async fn create_write(
    State(s): State<SharedState>,
    ApiJson(body): ApiJson<WriteBody>,
) -> ApiResult<(StatusCode, Json<WriteView>)> {
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let Some(c) = inputs.controller.clone().filter(|c| c.writes) else {
        return Err(
            CoreError::ConflictCode("writes_disabled", "controller writes are turned off".into()).into(),
        );
    };
    let (_, complete) =
        s.db.read(|c| store::last_reads(c).map_err(CoreError::from))
            .await?;
    if !complete.is_some_and(|r| r.capabilities.writes) {
        return Err(CoreError::ConflictCode(
            "read_only",
            "the last complete read didn't find a key whose role permits writes".into(),
        )
        .into());
    }
    if !super::controller_sites(&model).contains(&body.site) {
        return Err(ApiError::unprocessable(format!(
            "site: no integrated edge serves {:?}",
            body.site
        )));
    }
    let Some(snap) = inputs.snapshots.get(&body.site) else {
        return Err(CoreError::ConflictCode("no_snapshot", "no complete read of the site yet".into()).into());
    };
    check_write(&body, &model, snap)?;
    let w = ControllerWrite {
        id: format!("w-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff),
        site: body.site,
        op: body.op,
    };
    let now = s.clock.now();
    let (edge, w2, now_s) = (c.edge.clone(), w.clone(), crate::util::ts(&now));
    let (row, states) =
        s.db.write(move |db| {
            let tx = db.transaction()?;
            if store::waiting_writes(&tx, &edge, now)? >= wire::MAX_CONTROLLER_WRITES {
                return Err(CoreError::ConflictCode(
                    "too_many_writes",
                    format!(
                        "{} writes already wait for the designated edge",
                        wire::MAX_CONTROLLER_WRITES
                    ),
                ));
            }
            store::insert_write(&tx, &w2, &edge, &now_s)?;
            let row = store::list_writes(&tx, Some(&w2.site), MAX_WRITES_LISTED)?
                .into_iter()
                .find(|x| x.id == w2.id)
                .ok_or_else(|| CoreError::Other(anyhow::anyhow!("write {} not stored", w2.id)))?;
            let states = store::edge_states(&tx)?;
            tx.commit()?;
            Ok::<_, CoreError>((row, states))
        })
        .await?;
    s.edges.publisher.trigger(Some(&c.edge));
    Ok((StatusCode::ACCEPTED, Json(write_view(row, &model, &states, now))))
}

// ---------------------------------------------------------------------------------------------

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    const T: &str = "unifi";
    Routes::new()
        .route(
            Op::get("/unifi/controller", "getUnifiController", "The UniFi controller the designated edge reads (404 when none is set)", T)
                .ok::<ControllerView>(),
            get_controller,
        )
        .route(
            Op::put(
                "/unifi/controller",
                "putUnifiController",
                "Set the UniFi controller: the designated edge, the console URL, the secret holding the API key, how its certificate is trusted, writes, the refresh period and the assignments' maximum age",
                T,
            )
            .body::<ControllerBody>()
            .ok::<ControllerView>()
            .err("422", "`invalid`: an unknown edge, secret or trust store, a URL that isn't https://<host>[:port], or a period out of range. Nothing changed."),
            put_controller,
        )
        .route(
            Op::delete(
                "/unifi/controller",
                "deleteUnifiController",
                "Remove the controller: no reads, and integrated edges get no assignment (they refuse integrated access)",
                T,
            )
            .no_content(),
            delete_controller,
        )
        .route(
            Op::get(
                "/unifi/status",
                "getUnifiStatus",
                "The controller's reads and capabilities, each site's snapshot age and expiry, and each integrated edge's assignment and lease",
                T,
            )
            .ok::<StatusView>(),
            status,
        )
        .route(
            Op::get("/unifi/networks", "listUnifiNetworks", "The networks of the sites' snapshots (one edge's site with edge), with their bindings", T)
                .query::<EdgeFilter>()
                .ok::<Vec<NetworkView>>(),
            networks,
        )
        .route(
            Op::get("/unifi/clients", "listUnifiClients", "The clients of the sites' snapshots, with the profiles each gets on each edge and why", T)
                .query::<EdgeFilter>()
                .ok::<Vec<ClientView>>(),
            clients,
        )
        .route(
            Op::get("/unifi/devices", "listUnifiDevices", "The UniFi devices (gateways included) of the sites' snapshots, with their adoption, tags and profiles", T)
                .query::<EdgeFilter>()
                .ok::<Vec<DeviceView>>(),
            devices,
        )
        .route(
            Op::get("/unifi/groups", "listUnifiGroups", "The client groups and device tags of the sites' snapshots, with their bindings", T)
                .query::<EdgeFilter>()
                .ok::<Vec<GroupView>>(),
            groups,
        )
        .route(
            Op::get("/unifi/bindings", "listUnifiBindings", "Bindings of networks, client groups and device tags to profiles, with where each stands", T)
                .query::<EdgeFilter>()
                .ok::<Vec<BindingView>>(),
            list_bindings,
        )
        .route(
            Op::post(
                "/unifi/bindings",
                "createUnifiBinding",
                "Bind an existing network, client group or device tag of an edge's site to a profile, by its id",
                T,
            )
            .body::<BindingBody>()
            .ok::<BindingView>()
            .status("201")
            .err("409", "`not_integrated` (the edge has no unifi.site), `no_snapshot`, `object_missing`, `binding_exists`, `needs_network_profile` (an additional profile before the network's own), `too_many_bindings`. Nothing changed.")
            .err("422", "`invalid`: an unknown edge or profile, `additional` on a group or tag, a `ctag` on a network or out of format. Nothing changed."),
            create_binding,
        )
        .route(
            Op::put("/unifi/bindings/{id}", "updateUnifiBinding", "Change a binding's profile or ctag", T)
                .body::<BindingUpdate>()
                .ok::<BindingView>()
                .err("409", "`binding_exists`: the object already maps to that profile.")
                .err("422", "`invalid`: an unknown profile or a ctag out of format."),
            update_binding,
        )
        .route(
            Op::delete("/unifi/bindings/{id}", "deleteUnifiBinding", "Remove a binding", T)
                .no_content()
                .err("409", "`has_additional`: a network's own profile while it has additional ones."),
            delete_binding,
        )
        .route(
            Op::post(
                "/unifi/preview",
                "previewUnifiBindings",
                "What binding changes would change on each edge they touch (assignment ids, and each network, client and device whose profiles would differ); saves nothing",
                T,
            )
            .body::<PreviewBody>()
            .ok::<PreviewView>()
            .err("409", "As `POST unifi/bindings`, for the first upsert refused.")
            .err("422", "`invalid`: an unknown binding id, or as `POST unifi/bindings`; the message names the upsert."),
            post_preview,
        )
        .route(
            Op::get(
                "/unifi/profile-usage",
                "getUnifiProfileUsage",
                "Each bound profile (or the one asked for), the edges and bindings it serves: editing it changes them all",
                T,
            )
            .query::<ProfileFilter>()
            .ok::<Vec<ProfileUsage>>(),
            profile_usage,
        )
        .route(
            Op::get("/unifi/writes", "listUnifiWrites", "Controller writes, newest first (at most 200), with controller acceptance and edge activation", T)
                .query::<WriteFilter>()
                .ok::<Vec<WriteView>>(),
            list_writes,
        )
        .route(
            Op::post(
                "/unifi/writes",
                "createUnifiWrite",
                "Ask the designated edge to write to the controller: rename a client, change a client's groups or a device's tags (other memberships stay), or create a Picket:Profile:<profile> group or tag. Answered once queued (202); follow it in GET unifi/writes",
                T,
            )
            .body::<WriteBody>()
            .ok::<WriteView>()
            .status("202")
            .err("409", "`writes_disabled`, `read_only` (no complete read found a key that may write), `no_snapshot`, `exists` (a group or tag of that name: bind it explicitly), `too_many_writes`. Nothing changed.")
            .err("422", "`invalid`: an unknown site, client, device, group, tag or profile, or a malformed op. Nothing changed."),
            create_write,
        )
}
