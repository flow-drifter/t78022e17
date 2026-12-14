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
//! | `GET network-policies` (`?edge=`), `PUT network-policies` | each integrated network's DNS redirection and destination access, with what the edges proved and the NAT work; one policy changed |
//! | `DELETE network-policies/cleanup/{marker}` | dismiss a NAT rule Picket can't prove gone |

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
    /// Changes with the console, key, trust or designated edge: bindings made under another
    /// generation don't apply until confirmed again. Opaque.
    pub generation: String,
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
        generation: c.generation.clone(),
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
    if !model.secrets.contains_key(&b.api_key_secret) {
        return bad(format!(
            "api_key_secret: no secret {:?} (set it with PUT secrets/{{name}} first)",
            b.api_key_secret
        ));
    }
    if b.pin_sha256.is_some() && b.trust_store.is_some() {
        // The designated edge trusts a pinned certificate alone: with a store too, it couldn't
        // connect at all.
        return bad("pin_sha256: either a pin or a trust store, not both".into());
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
        generation: String::new(),
        edge: b.edge.clone(),
        url,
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

#[derive(Deserialize, JsonSchema)]
struct ControllerEdit {
    /// The controller revision displayed when editing, or "new" for initial setup.
    revision: Option<String>,
}

async fn put_controller(
    State(s): State<SharedState>,
    ApiQuery(edit): ApiQuery<ControllerEdit>,
    ApiJson(body): ApiJson<ControllerBody>,
) -> ApiResult<Json<ControllerView>> {
    let now = s.clock.now_ts();
    let (c, model) =
        s.db.write(move |db| {
            let tx = db.transaction()?;
            let model = crate::config::store::load_model(&tx)?;
            if let Some(expected) = edit.revision {
                let current = store::controller(&tx)?
                    .map_or_else(|| "new".into(), |c| format!("{}@{}", c.generation, c.updated_at));
                if expected != current {
                    return Err(CoreError::ConflictCode(
                        "controller_changed",
                        "The controller settings changed. Reload before saving.".into(),
                    ));
                }
            }
            let checked = check_controller(&body, &model, &now)?;
            let c = store::put_controller(&tx, &checked)?;
            tx.commit()?;
            Ok::<_, CoreError>((c, model))
        })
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
    /// A known limitation of the Network release reported by the last complete read.
    pub gateway_unavailable: Option<String>,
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
            let freshness = match (snap, age_s, c) {
                (None, _, _) => Freshness::Missing,
                (Some(x), _, Some(c)) if x.ahead_of(now) || x.expires_at(c) <= now.as_second() => {
                    Freshness::Expired
                }
                (Some(_), Some(a), Some(c)) if a >= u64::from(c.refresh_s) * super::STALE_REFRESHES => {
                    Freshness::Stale
                }
                (Some(_), _, None) => Freshness::Expired,
                _ => Freshness::Fresh,
            };
            SiteStatus {
                name: names.get(&id).map(|n| n.0.clone()),
                desc: names.get(&id).map(|n| n.1.clone()),
                read_id: snap.map(|x| x.read_id.clone()),
                observed_at: snap.map(|x| crate::util::ts(&x.observed_at)),
                age_s,
                expires_at: snap.zip(c).map(|(x, c)| ts_of(x.expires_at(c))),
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
    let writes_enabled = c.is_some_and(|c| c.writes && writable_read(c, complete.as_ref(), now).is_ok());
    Ok(Json(StatusView {
        gateway_unavailable: inputs.gateway_unavailable.clone(),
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
        state: super::binding_state(
            b,
            site,
            snap,
            model,
            all,
            inputs.controller.as_ref().map(|c| c.generation.as_str()),
        ),
        created_at: b.created_at.clone(),
        updated_at: b.updated_at.clone(),
    }
}

/// `POST unifi/bindings`; also an `upsert` of `POST unifi/preview`.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindingBody {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// Site that supplied the object.
    pub site: String,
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
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    /// Site that supplied the object.
    pub site: String,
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
    let Some(generation) = inputs.controller.as_ref().map(|c| c.generation.clone()) else {
        return Err(CoreError::ConflictCode(
            "no_controller",
            "no UniFi controller is set".into(),
        ));
    };
    if b.generation != generation {
        return Err(CoreError::ConflictCode(
            "controller_changed",
            "Reload the inventory and check the object on the current controller.".into(),
        ));
    }
    if b.site != site {
        return Err(CoreError::ConflictCode(
            "site_changed",
            "The edge now serves a different site. Reload the inventory.".into(),
        ));
    }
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
    if b.kind == BindingKind::Network && !super::network_usable(&snap.inventory, &b.object) {
        return Err(CoreError::ConflictCode(
            "network_disabled",
            format!(
                "network {:?} is disabled or a WAN: it serves no clients",
                b.object
            ),
        ));
    }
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
    if b.additional
        && !all
            .iter()
            .filter(same)
            .any(|x| !x.additional && x.generation == generation && x.site == site)
    {
        return Err(CoreError::ConflictCode(
            "needs_network_profile",
            "an additional profile needs the network's own profile first".into(),
        ));
    }
    check_limit(all.len())?;
    Ok(Binding {
        id,
        generation,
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

fn check_limit(count: usize) -> CoreResult<()> {
    if count >= super::MAX_BINDINGS {
        return Err(CoreError::ConflictCode(
            "too_many_bindings",
            format!("at most {} bindings", super::MAX_BINDINGS),
        ));
    }
    Ok(())
}

/// The read `site`'s snapshot is, as a check saw it.
fn snapshot_read(inputs: &Inputs, site: &str) -> String {
    inputs
        .snapshots
        .get(site)
        .map(|x| x.read_id.clone())
        .unwrap_or_default()
}

/// Checks `b` again in the transaction that stores it, against what that transaction sees: the
/// controller generation, the snapshot it was checked against (`read_id`), its profile, and the
/// other bindings of its object (without `replacing`). A change in between is refused, never
/// stored half-checked.
fn recheck(
    tx: &rusqlite::Transaction<'_>,
    b: &Binding,
    read_id: &str,
    replacing: Option<&str>,
) -> CoreResult<()> {
    let model = crate::config::store::load_kind(tx, crate::config::EntityKind::Edge)?;
    if model.edges.get(&b.edge).and_then(super::edge_site) != Some(b.site.as_str()) {
        return Err(CoreError::ConflictCode(
            "site_changed",
            "the edge no longer serves this site".into(),
        ));
    }
    if replacing.is_none() {
        let count: usize = tx.query_row("SELECT count(*) FROM unifi_bindings", [], |r| r.get(0))?;
        check_limit(count)?;
    }
    if store::generation(tx)?.as_deref() != Some(b.generation.as_str()) {
        return Err(CoreError::ConflictCode(
            "controller_changed",
            "the UniFi controller changed meanwhile: check the binding again".into(),
        ));
    }
    let current: Option<String> = rusqlite::OptionalExtension::optional(tx.query_row(
        "SELECT read_id FROM unifi_sites WHERE site_id = ?1",
        [&b.site],
        |r| r.get(0),
    ))?;
    if current.as_deref() != Some(read_id) {
        return Err(CoreError::ConflictCode(
            "snapshot_changed",
            "a newer controller read arrived meanwhile: check the binding again".into(),
        ));
    }
    let profile: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM profiles WHERE id = ?1)",
        [&b.profile],
        |r| r.get(0),
    )?;
    if !profile {
        return Err(CoreError::Invalid(format!("profile: no profile {:?}", b.profile)));
    }
    let others: Vec<Binding> = store::bindings(tx, Some(&b.edge))?
        .into_iter()
        .filter(|x| x.kind == b.kind && x.object == b.object && Some(x.id.as_str()) != replacing)
        .collect();
    if others
        .iter()
        .any(|x| x.profile == b.profile || (!x.additional && !b.additional))
    {
        return Err(CoreError::ConflictCode(
            "binding_exists",
            "the object already has this binding".into(),
        ));
    }
    if b.additional
        && !others
            .iter()
            .any(|x| !x.additional && x.generation == b.generation && x.site == b.site)
    {
        return Err(CoreError::ConflictCode(
            "needs_network_profile",
            "an additional profile needs the network's own profile first".into(),
        ));
    }
    Ok(())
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

/// Every binding edit must name the inventory shown in the preview.
#[derive(Deserialize, JsonSchema)]
struct Reviewed {
    /// Site read from the preview. Use an empty value only for removal without a current snapshot.
    read_id: String,
}

impl Reviewed {
    fn check(&self, read_id: &str) -> CoreResult<()> {
        if self.read_id != read_id {
            return Err(CoreError::ConflictCode(
                "snapshot_changed",
                "The inventory has changed. Preview again before saving.".into(),
            ));
        }
        Ok(())
    }
}

async fn create_binding(
    State(s): State<SharedState>,
    ApiQuery(reviewed): ApiQuery<Reviewed>,
    ApiJson(body): ApiJson<BindingBody>,
) -> ApiResult<(StatusCode, Json<BindingView>)> {
    if body.id.is_some() {
        return Err(ApiError::unprocessable("id: set by core"));
    }
    let model = s.config.model().await?;
    let inputs = super::inputs(&s).await?;
    let now = s.clock.now_ts();
    let b = check_binding(&body, new_binding_id(), &model, &inputs, &inputs.bindings, &now)?;
    let read_id = snapshot_read(&inputs, &b.site);
    reviewed.check(&read_id)?;
    let stored = b.clone();
    s.db.write(move |c| {
        let tx = c.transaction()?;
        recheck(&tx, &stored, &read_id, None)?;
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
    ApiQuery(reviewed): ApiQuery<Reviewed>,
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
    match &body.ctag {
        Some(_) if old.kind == BindingKind::Network => {
            return Err(ApiError::unprocessable("ctag: groups and tags only"));
        }
        Some(t) if !is_ctag(t) => return Err(ApiError::unprocessable("ctag: 1 to 64 of a-z, 0-9, _ and -")),
        _ => {}
    }
    // Checked as a new binding of the same object: saving it confirms it under the controller in
    // force, so the object must be in that controller's snapshot of the edge's site now.
    let others: Vec<Binding> = inputs
        .bindings
        .iter()
        .filter(|x| x.id != old.id)
        .cloned()
        .collect();
    let checked = check_binding(
        &BindingBody {
            generation: body.generation,
            site: body.site,
            id: None,
            edge: old.edge.clone(),
            kind: old.kind,
            object: old.object.clone(),
            profile: body.profile,
            additional: old.additional,
            ctag: body.ctag,
        },
        old.id.clone(),
        &model,
        &inputs,
        &others,
        &s.clock.now_ts(),
    )?;
    if checked.site != old.site {
        return Err(CoreError::ConflictCode(
            "site_changed",
            format!(
                "the edge serves site {:?} now: bind the object there anew",
                checked.site
            ),
        )
        .into());
    }
    let b = Binding {
        created_at: old.created_at,
        name_at_bind: old.name_at_bind,
        ..checked
    };
    let read_id = snapshot_read(&inputs, &b.site);
    reviewed.check(&read_id)?;
    let stored = b.clone();
    s.db.write(move |c| {
        let tx = c.transaction()?;
        if store::binding(&tx, &stored.id)?.is_none() {
            return Err(CoreError::NotFound("no such binding".into()));
        }
        recheck(&tx, &stored, &read_id, Some(&stored.id))?;
        store::update_binding(&tx, &stored)?;
        tx.commit()?;
        Ok::<_, CoreError>(())
    })
    .await?;
    s.edges.publisher.trigger(Some(&b.edge));
    let mut all = others;
    all.push(b.clone());
    Ok(Json(binding_view(&b, &model, &inputs, &all)))
}

async fn delete_binding(
    State(s): State<SharedState>,
    ApiPath(id): ApiPath<String>,
    ApiQuery(reviewed): ApiQuery<Reviewed>,
) -> ApiResult<StatusCode> {
    let edge =
        s.db.write(move |c| {
            let tx = c.transaction()?;
            let Some(b) = store::binding(&tx, &id)? else {
                return Err(CoreError::NotFound("no such binding".into()));
            };
            // Preview evaluates the edge's current site. An inactive binding
            // can outlive its old site, or the edge's integration altogether.
            let model = crate::config::store::load_kind(&tx, crate::config::EntityKind::Edge)?;
            let site = model.edges.get(&b.edge).and_then(super::edge_site);
            let current = rusqlite::OptionalExtension::optional(tx.query_row(
                "SELECT read_id FROM unifi_sites WHERE site_id = ?1",
                [site],
                |r| r.get::<_, String>(0),
            ))?;
            reviewed.check(current.as_deref().unwrap_or_default())?;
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
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    pub site: String,
    #[serde(flatten)]
    pub network: Network,
    /// Its bindings, on every edge serving the site.
    pub bindings: Vec<BindingView>,
}

/// A client of a site.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ClientView {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
    pub site: String,
    #[serde(flatten)]
    pub client: ClientInfo,
    /// What it gets on each edge serving the site, on the network the controller places it in.
    pub effective: Vec<EffectiveView>,
}

/// A UniFi device (gateways included).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DeviceView {
    /// Controller generation that supplied the inventory row.
    pub generation: String,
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
    /// Controller generation that supplied the inventory row.
    pub generation: String,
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

impl Lists {
    fn generation(&self) -> String {
        self.inputs
            .controller
            .as_ref()
            .map(|c| c.generation.clone())
            .unwrap_or_default()
    }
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
                generation: l.generation(),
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
                generation: l.generation(),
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
                generation: l.generation(),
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
                    generation: l.generation(),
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
    /// The read behind the affected device list. Send as read_id when saving.
    pub read_id: String,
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
    for b in inputs
        .bindings
        .iter()
        .filter(|b| b.kind == BindingKind::Network && !b.additional && body.delete.contains(&b.id))
    {
        let mut remaining = after
            .iter()
            .filter(|x| x.edge == b.edge && x.kind == b.kind && x.object == b.object)
            .peekable();
        if remaining.peek().is_some() && remaining.all(|x| x.additional) {
            return Err(CoreError::ConflictCode(
                "has_additional",
                "delete the network's additional profiles first".into(),
            ));
        }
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
            read_id: snapshot_read(inputs, site),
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

/// Whether an edge of the write's site applies the change: the write is verified, and the edge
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
    /// Controller generation that supplied the inventory row.
    pub generation: String,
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
    inputs: &Inputs,
    states: &BTreeMap<String, store::EdgeStateRow>,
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
    let current = inputs
        .controller
        .as_ref()
        .is_some_and(|c| c.generation == w.generation);
    let activation = model
        .edges
        .values()
        .filter(|e| super::edge_site(e) == Some(w.site.as_str()))
        .map(|e| WriteActivation {
            edge: e.id.clone(),
            active: current
                && verified_at.is_some_and(|v| {
                    let snap = inputs.snapshots.get(&w.site);
                    let applied = states.get(&e.id).and_then(|st| st.3.as_deref());
                    super::issue(inputs, model, e).is_some_and(|i| {
                        i.lease.expires_at > now.as_second()
                            && applied == Some(i.lease.id.as_str())
                            && i.observed_at >= v
                            && snap.is_some_and(|x| {
                                x.read_id == i.read_id
                                    && store::shows(&x.inventory, &w.op, w.created.as_deref())
                            })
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

fn check_membership(
    b: &WriteBody,
    model: &Model,
    inputs: &Inputs,
    add: &[String],
    remove: &[String],
    list: &[wire::Group],
    kind: BindingKind,
) -> CoreResult<()> {
    let what = "op";
    let generation = inputs.controller.as_ref().map(|c| c.generation.as_str());
    // By a binding whose edge still serves the site.
    let mapped = |kind: BindingKind, id: &str| {
        inputs.bindings.iter().any(|x| {
            x.site == b.site
                && x.kind == kind
                && x.object == id
                && Some(x.generation.as_str()) == generation
                && model.edges.get(&x.edge).and_then(super::edge_site) == Some(b.site.as_str())
        })
    };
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
        if !mapped(kind, g) {
            return Err(CoreError::ConflictCode(
                "not_mapped",
                format!("{g:?} is bound to no profile: Picket edits only the memberships it maps"),
            ));
        }
    }
    if add.iter().any(|g| remove.contains(g)) {
        return Err(CoreError::Invalid(format!(
            "{what}: one id both added and removed"
        )));
    }
    Ok(())
}

/// Checks a write against the snapshot of its site, the read's capabilities, the bindings of the
/// controller in force and the model. A membership write names an existing client or device and
/// only groups or tags bound to a profile on the site: Picket edits the memberships it maps, and
/// leaves others to UniFi.
pub fn check_write(
    b: &WriteBody,
    model: &Model,
    snap: &Snapshot,
    caps: &Capabilities,
    inputs: &Inputs,
) -> CoreResult<()> {
    let bad = |m: String| Err(CoreError::Invalid(m));
    let inv = &snap.inventory;
    let text_ok = |s: &str| s.len() <= wire::MAX_TEXT && !s.chars().any(char::is_control);
    let unsupported = |what: &str| {
        Err(CoreError::ConflictCode(
            "unsupported",
            format!("the last complete read found no {what} on this controller"),
        ))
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
            if !caps.groups {
                return unsupported("client groups");
            }
            if !inv.clients.iter().any(|c| &c.mac == mac) {
                return bad(format!("op.mac: site has no client {mac:?}"));
            }
            check_membership(
                b,
                model,
                inputs,
                add,
                remove,
                &inv.groups,
                BindingKind::ClientGroup,
            )?;
        }
        WriteOp::SetDeviceTags { mac, add, remove } => {
            if !caps.tags {
                return unsupported("device tags");
            }
            if !inv.devices.iter().any(|d| &d.mac == mac) {
                return bad(format!("op.mac: site has no device {mac:?}"));
            }
            check_membership(b, model, inputs, add, remove, &inv.tags, BindingKind::DeviceTag)?;
        }
        WriteOp::CreateGroup { kind, name } => {
            let Some(p) = name.strip_prefix(wire::PROFILE_OBJECT_PREFIX) else {
                return bad(format!("op.name: {}<profile id>", wire::PROFILE_OBJECT_PREFIX));
            };
            if !model.profiles.contains_key(p) {
                return bad(format!("op.name: no profile {p:?}"));
            }
            let (list, can) = match kind {
                GroupKind::ClientGroup => (&inv.groups, caps.groups),
                GroupKind::DeviceTag => (&inv.tags, caps.tags),
            };
            if !can {
                return unsupported(match kind {
                    GroupKind::ClientGroup => "client groups",
                    GroupKind::DeviceTag => "device tags",
                });
            }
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
    let inputs = super::inputs(&s).await?;
    let (rows, states) =
        s.db.read(move |c| {
            Ok::<_, CoreError>((
                store::list_writes(c, q.site.as_deref(), MAX_WRITES_LISTED)?,
                store::edge_states(c)?,
            ))
        })
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(|w| write_view(w, &model, &inputs, &states))
            .collect(),
    ))
}

fn writable_read<'a>(
    c: &Controller,
    complete: Option<&'a store::ReadRow>,
    now: jiff::Timestamp,
) -> CoreResult<&'a store::ReadRow> {
    let fresh = |r: &store::ReadRow| {
        crate::util::parse_ts(&r.received_at).is_some_and(|t| {
            let age = (now - t).as_secs();
            (0..crate::util::sat_i64(u64::from(c.refresh_s) * super::STALE_REFRESHES)).contains(&age)
        })
    };
    let Some(complete) =
        complete.filter(|r| r.capabilities.writes && r.capabilities.role == wire::Role::Admin)
    else {
        return Err(CoreError::ConflictCode(
            "read_only",
            "the last complete read didn't find a key whose role permits writes".into(),
        ));
    };
    if !fresh(complete) {
        return Err(CoreError::ConflictCode(
            "stale_read",
            "no recent complete read confirms the key's role: wait for the next read".into(),
        ));
    }
    Ok(complete)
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
    if body.generation != c.generation {
        return Err(CoreError::ConflictCode(
            "controller_changed",
            "The controller changed. Reload the inventory before requesting a write.".into(),
        )
        .into());
    }
    let (_, complete) =
        s.db.read(|c| store::last_reads(c).map_err(CoreError::from))
            .await?;
    // The role as a recent complete read of this controller found it: one from before a
    // reconciliation stopped, or from another controller (its reads are gone), says nothing.
    let now = inputs.now;
    let complete = writable_read(&c, complete.as_ref(), now)?;
    if !super::controller_sites(&model).contains(&body.site) {
        return Err(ApiError::unprocessable(format!(
            "site: no integrated edge serves {:?}",
            body.site
        )));
    }
    let Some(snap) = inputs
        .snapshots
        .get(&body.site)
        .filter(|x| !x.ahead_of(now) && x.expires_at(&c) > now.as_second())
    else {
        return Err(CoreError::ConflictCode(
            "no_snapshot",
            "no complete read of the site within its maximum age".into(),
        )
        .into());
    };
    check_write(&body, &model, snap, &complete.capabilities, &inputs)?;
    let w = ControllerWrite {
        id: format!("w-{:012x}", rand::random::<u64>() & 0xffff_ffff_ffff),
        generation: c.generation.clone(),
        site: body.site,
        op: body.op,
    };
    let (edge, w2, now_s) = (c.edge.clone(), w.clone(), crate::util::ts(&now));
    let (row, states) =
        s.db.write(move |db| {
            let tx = db.transaction()?;
            // The controller as this transaction sees it: one replaced since the checks never
            // gets the write. (The designated edge checks the key's role again before writing.)
            if !store::controller(&tx)?.is_some_and(|ctl| ctl.writes && ctl.generation == w2.generation) {
                return Err(CoreError::ConflictCode(
                    "changed",
                    "the controller changed meanwhile: try again".into(),
                ));
            }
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
    Ok((
        StatusCode::ACCEPTED,
        Json(write_view(row, &model, &inputs, &states)),
    ))
}

// ---------------------------------------------------------------------------------------------
// Network policies (DNS redirection and destination access per network)

/// `PUT unifi/network-policies`: one network's policy on one integrated edge, composed from a
/// `GET unifi/network-policies` row.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPolicyBody {
    pub edge: String,
    /// The edge's site, as the row named it.
    pub site: String,
    /// The controller generation, as the row named it.
    pub generation: String,
    /// The policy; `network` names the network. Every field off removes it. Any other policy is
    /// confirmed by this request for the site under the generation: only so does it apply
    /// (sending a suspended policy again confirms it again).
    pub policy: picket_api::unifi_nat::NetworkPolicy,
}

async fn policy_rows(s: &AppState, edge: Option<&str>) -> CoreResult<Vec<super::nat::PolicyRow>> {
    let model = s.config.model().await?;
    if let Some(e) = edge
        && !model.edges.contains_key(e)
    {
        return Err(CoreError::NotFound(format!("no edge {e:?}")));
    }
    let inputs = super::inputs(s).await?;
    let sites: Vec<String> = inputs.snapshots.keys().cloned().collect();
    let reports =
        s.db.read(move |c| super::nat::load_reports(c, &sites).map_err(CoreError::from))
            .await?;
    Ok(super::nat::rows(&inputs, &model, &reports, edge))
}

async fn list_network_policies(
    State(s): State<SharedState>,
    ApiQuery(q): ApiQuery<EdgeFilter>,
) -> ApiResult<Json<Vec<super::nat::PolicyRow>>> {
    Ok(Json(policy_rows(&s, q.edge.as_deref()).await?))
}

/// Checks `b` against the edge, the controller in force and the site's latest read.
fn check_policy(
    b: &NetworkPolicyBody,
    model: &Model,
    inputs: &Inputs,
    caps: Option<&Capabilities>,
) -> CoreResult<()> {
    use picket_api::unifi_nat::RedirectMode;
    let conflict = |code: &'static str, m: String| Err(CoreError::ConflictCode(code, m));
    let Some(def) = model.edges.get(&b.edge) else {
        return Err(CoreError::Invalid(format!("edge: no edge {:?}", b.edge)));
    };
    if !wire::is_object_id(&b.policy.network) {
        return Err(CoreError::Invalid(
            "policy.network: a UniFi network id: 1 to 64 of A-Z, a-z, 0-9, _ and -".into(),
        ));
    }
    let Some(site) = super::edge_site(def) else {
        return conflict(
            "not_integrated",
            format!("edge {:?} has no UniFi site (unifi.site)", b.edge),
        );
    };
    if site != b.site {
        return conflict(
            "site_changed",
            format!("edge {:?} serves site {site:?} now", b.edge),
        );
    }
    let Some(c) = inputs.controller.as_ref() else {
        return conflict("no_controller", "no UniFi controller is set".into());
    };
    if c.generation != b.generation {
        return conflict(
            "controller_changed",
            "the controller changed since the policy was read: read it again".into(),
        );
    }
    let Some(snap) = inputs.snapshots.get(site) else {
        return conflict(
            "no_snapshot",
            format!("no complete controller read of site {site:?} yet"),
        );
    };
    let off = super::nat::is_off(&b.policy);
    let Some(n) = snap.inventory.networks.iter().find(|n| n.id == b.policy.network) else {
        if off {
            return Ok(());
        }
        return conflict(
            "object_missing",
            format!(
                "site {site:?} has no network {:?}: its policy can only be turned off",
                b.policy.network
            ),
        );
    };
    if off {
        return Ok(());
    }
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
    if b.policy.redirect == RedirectMode::Manage {
        if !c.writes {
            return conflict("writes_disabled", "Manage needs controller writes on".into());
        }
        if caps.is_none_or(|k| k.role != wire::Role::Admin) {
            return conflict("read_only", "Manage needs an API key whose role may write".into());
        }
        if caps.is_none_or(|k| !k.nat) {
            return conflict(
                "unsupported",
                "Manage needs a NAT rule endpoint, and the latest read of the site found none".into(),
            );
        }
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
    let off = super::nat::is_off(policy);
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
    let site = b.site.clone();
    let caps =
        s.db.read(move |c| store::site_capabilities(c, &site).map_err(CoreError::from))
            .await?;
    check_policy(&b, &model, &inputs, caps.as_ref())?;
    let actor = crate::config::Actor::ui(peer.map(|p| crate::net::canonical_ip(p.0.0.ip()).to_string()));
    let (edge, site, policy, generation) = (
        b.edge.clone(),
        b.site.clone(),
        b.policy.clone(),
        b.generation.clone(),
    );
    let (approved_edge, approved_site, approved) = (edge.clone(), site.clone(), policy.clone());
    let now = crate::util::ts(&s.clock.now());
    let designated = s
        .config
        .apply_reading(
            crate::config::EntityKind::Edge,
            actor,
            crate::config::SaveOpts::default(),
            move |m| {
                // As locked for the save: the edge still serves the site the body names.
                let def = m
                    .edges
                    .get(&edge)
                    .filter(|d| super::edge_site(d) == Some(site.as_str()))
                    .ok_or_else(|| {
                        CoreError::ConflictCode(
                            "site_changed",
                            "the edge's site changed meanwhile: read it again".into(),
                        )
                    })?;
                Ok(crate::config::Op::Update(edge.clone(), edge_body(def, &policy)))
            },
            move |tx, _| {
                // In the same transaction: the controller is still the one the body was read under.
                if store::generation(tx)?.as_deref() != Some(generation.as_str()) {
                    return Err(CoreError::ConflictCode(
                        "controller_changed",
                        "the controller changed meanwhile: read it again".into(),
                    ));
                }
                // The one place a policy is confirmed: for this site, under this generation.
                super::nat::approve(tx, &approved_edge, &approved_site, &generation, &approved, &now)?;
                super::nat::designated(tx).map_err(CoreError::from)
            },
        )
        .await
        .map(|(_, d)| d)?;
    // A confirmation of a policy already saved changes no config: render the edge and the
    // designated edge either way.
    s.edges.publisher.trigger(Some(&b.edge));
    if let Some(d) = designated.filter(|d| *d != b.edge) {
        s.edges.publisher.trigger(Some(&d));
    }
    let row = policy_rows(&s, Some(&b.edge))
        .await?
        .into_iter()
        .find(|r| r.site == b.site && r.network == b.policy.network);
    // A policy turned off for a network gone from the read, with nothing left to clean up, has
    // no row any more: it is gone, as asked.
    Ok(Json(row.unwrap_or_else(|| super::nat::PolicyRow {
        edge: b.edge.clone(),
        site: b.site.clone(),
        network: b.policy.network.clone(),
        name: None,
        policy: picket_api::unifi_nat::NetworkPolicy {
            network: b.policy.network.clone(),
            ..Default::default()
        },
        suspended: None,
        status: None,
        status_at: None,
        nat: Vec::new(),
        generation: Some(b.generation.clone()),
        editable: false,
        off_only: false,
        can_manage: false,
        reason: Some("the network isn't in the site's latest read".into()),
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
    let designated = s
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            match super::nat::dismiss(&tx, &marker, &now)? {
                Ok(_) => {}
                Err(super::nat::DismissError::NotFound) => {
                    return Err(CoreError::NotFound("no such rule to clean up".into()));
                }
                Err(super::nat::DismissError::StillOwned) => {
                    return Err(CoreError::ConflictCode(
                        "still_owned",
                        "Picket proves this rule its own under the controller in force: turn its policy off and the designated edge removes it (or delete it in UniFi)".into(),
                    ));
                }
            }
            let d = super::nat::designated(&tx)?;
            tx.commit()?;
            Ok::<_, CoreError>(d)
        })
        .await?;
    if let Some(d) = designated {
        s.edges.publisher.trigger(Some(&d));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------

/// The routes, with their operations (`web::openapi`).
pub fn routes() -> Routes {
    const T: &str = "unifi";
    Routes::new()
        .route(
            Op::get("/unifi/controller", "getUnifiController", "The UniFi controller the designated edge reads (404 when none is set)", T)
                .ok::<ControllerView>()
                .err("404", "No controller is configured."),
            get_controller,
        )
        .route(
            Op::put(
                "/unifi/controller",
                "putUnifiController",
                "Set the UniFi controller: the designated edge, the console URL, the secret holding the API key, how its certificate is trusted, writes, the refresh period and the assignments' maximum age. Another edge, URL, key secret, trust store or pin starts a new generation: the old one's snapshots and reads go, and bindings and writes made under it don't apply until confirmed again",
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
            Op::delete(
                "/unifi/controller",
                "deleteUnifiController",
                "Remove the controller and its snapshots and reads: integrated edges get no assignment (they refuse integrated access); bindings stay, applying again only once confirmed under a controller",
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
            Op::get("/unifi/icons/{hash}", "getUnifiIcon", "A cached UniFi device thumbnail", T)
                .ok_raw(&["image/png"], |_| serde_json::json!({"type":"string","format":"binary"}))
                .err("404", "No such thumbnail"),
            super::icons::get,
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
            .query::<Reviewed>()
            .body::<BindingBody>()
            .ok::<BindingView>()
            .status("201")
            .err("409", "`not_integrated` (the edge has no unifi.site), `site_changed`, `no_controller`, `no_snapshot`, `object_missing`, `network_disabled` (a disabled or WAN network), `binding_exists`, `needs_network_profile` (an additional profile before the network's own), `too_many_bindings`, `controller_changed` or `snapshot_changed` (the controller or its snapshot changed meanwhile: check again). Nothing changed.")
            .err("422", "`invalid`: an unknown edge or profile, `additional` on a group or tag, a `ctag` on a network or out of format. Nothing changed."),
            create_binding,
        )
        .route(
            Op::put(
                "/unifi/bindings/{id}",
                "updateUnifiBinding",
                "Change a binding's profile or ctag, and confirm it under the controller in force (a binding made under another generation applies only once confirmed)",
                T,
            )
                .query::<Reviewed>()
                .body::<BindingUpdate>()
                .ok::<BindingView>()
                .err("409", "`binding_exists`, `site_changed` (the edge serves another site now), and as `POST unifi/bindings` for the object in the current snapshot.")
                .err("422", "`invalid`: an unknown profile or a ctag out of format."),
            update_binding,
        )
        .route(
            Op::delete("/unifi/bindings/{id}", "deleteUnifiBinding", "Remove a binding", T)
                .query::<Reviewed>()
                .no_content()
                .err("409", "`snapshot_changed` (preview again) or `has_additional` (remove additional profiles first)."),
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
                "Ask the designated edge to write to the controller: rename a client, change an existing client's groups or device's tags among those bound to a profile (other memberships stay), or create a Picket:Profile:<profile> group or tag. Needs a recent complete read whose key may write. Answered once queued (202); follow it in GET unifi/writes",
                T,
            )
            .body::<WriteBody>()
            .ok::<WriteView>()
            .status("202")
            .err("409", "`controller_changed` (reload the inventory), `writes_disabled`, `read_only` (no complete read found a key that may write), `stale_read` (no recent complete read), `no_snapshot` (none within its maximum age), `unsupported` (the controller lacks client groups or device tags), `not_mapped` (a group or tag bound to no profile), `exists` (a group or tag of that name: bind it explicitly), `too_many_writes`, `changed` (the controller changed meanwhile). Nothing changed.")
            .err("422", "`invalid`: an unknown site, client, device, group, tag or profile, or a malformed op. Nothing changed."),
            create_write,
        )
        .route(
            Op::get(
                "/unifi/network-policies",
                "listUnifiNetworkPolicies",
                "Every integrated edge's networks (one edge's with edge) with their DNS redirection and destination access policy, what the edge last proved of them, the designated edge's NAT results and the NAT rules still to clean up; and a row for each network whose rules are left over from an edge, site or network gone",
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
                "Change one network's policy on one integrated edge, as read from GET unifi/network-policies (its site and controller generation): checked against the site's latest read and the controller, then saved as an edge change with the usual config checks. Every field off removes the policy. Any other policy is confirmed by this request for the site under the generation: a policy applies only as confirmed here, so one saved any other way, or left from another controller generation or site, stays suspended (the row's suspended says why) until it is sent here again",
                T,
            )
            .body::<NetworkPolicyBody>()
            .ok::<super::nat::PolicyRow>()
            .err("409", "`not_integrated`, `site_changed`, `no_controller`, `controller_changed` (read again), `no_snapshot`, `object_missing` (only off is taken for a network gone from the read), `network_disabled`, `network_routed`, and for manage `writes_disabled`, `read_only` or `unsupported`. Nothing changed.")
            .err("422", "`invalid`: an unknown edge or a malformed network id; or the edge's config checks (`too_many_redirects`, `networks_replace_interfaces`, …). Nothing changed."),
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
