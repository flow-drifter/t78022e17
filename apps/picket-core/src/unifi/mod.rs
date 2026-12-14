//! The UniFi integration on core (#729): the controller the designated edge reads, the
//! snapshots its complete reads leave, the bindings that map networks, client groups and device
//! tags to profiles, the assignment each integrated edge gets with its lease, and the controller
//! writes core asks the designated edge to make.
//!
//! - **Controller** (`unifi_controller`, [`api`]): one, read and written only by the designated
//!   edge, which gets it in its config ([`controller_config`]) with the API key as a
//!   `${secret:name}` reference sealed into its envelope. Core never calls the controller. Its
//!   generation changes with the console, key, trust or designated edge, and on removal: the
//!   snapshots and reads go, a read or write made under another generation is refused, and a
//!   binding made under another generation doesn't apply until an operator confirms it again.
//! - **Reads** ([`ingest`]): the designated edge posts each read (`POST /v1/unifi/inventory`). A
//!   complete read replaces the snapshot of each site it holds (`unifi_sites`) unless that site
//!   already has a read at least as new, or the read lost a capability the snapshot had; an
//!   incomplete or failed one updates status alone, so the last complete snapshot stays in force
//!   across failed and truncated reads and restarts. A read dated ahead of core is refused.
//! - **Bindings** (`unifi_bindings`): an object of an edge's site, by its controller id, mapped to
//!   a profile. Only an object an operator binds maps: never one by its name alone, so a
//!   same-name replacement isn't bound, and a rename keeps the binding.
//! - **Assignment** ([`build`]): what an integrated edge (`unifi.site` set) applies, worked out at
//!   each render from its site's snapshot and its bindings. Its lease ends `max_age_s` after the
//!   read it rests on ([`issue`]), the shorter of the lifetime when the read was stored and now:
//!   only a newer complete read renews it, never a restart, a longer `max_age_s` or a clock set
//!   back (a snapshot dated ahead of core's clock issues nothing).
//! - **Writes** ([`store`]): listed in the designated edge's manifest until it reports them, then
//!   verified by core when a complete read shows their effect.
//!
//! - **Topology** ([`topology`]): the designated edge's timestamped moves, joined with a
//!   record on its edge, device and time for queries and alerts.
//!
//! Profile selection from an assignment is `picket_api::unifi::effective`, which the edge applies
//! and core's views and previews call.

pub mod api;
mod icons;
pub mod ingest;
pub mod nat;
pub mod store;
pub mod topology;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::Timestamp;
use picket_api::unifi::{
    Adoption, Assignment, AssignmentLease, ClientAssignment, ControllerConfig, ControllerWrite,
    DeviceAssignment, NetworkAssignment, PROFILE_OBJECT_PREFIX, SiteInventory,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::Model;
use crate::config::model::EdgeDef;
use crate::error::CoreResult;
use crate::state::AppState;

/// How long a write waits for the designated edge before it is no longer sent (`expired`).
pub const WRITE_TTL_S: i64 = 15 * 60;
/// A snapshot older than this many refresh periods means reconciliation stopped
/// (`unifi_snapshot_stale`).
pub const STALE_REFRESHES: u64 = 3;
/// Most bindings in all.
pub const MAX_BINDINGS: usize = 4096;
/// How far ahead of core's clock a read or snapshot may be dated and still count.
pub const MAX_SKEW_S: i64 = 60;
/// The edge condition an integrated edge holds while its assignment maps a client's groups or a
/// device's tags to conflicting profiles.
pub const CONFLICT_CONDITION: &str = "unifi_assignment_conflict";
/// A conflict an edge newly reports asks the designated edge for a read at most this often.
pub const CONFLICT_RETRY_S: i64 = 10;
/// While conflicts persist, the designated edge is asked to read again at most this often.
pub const CONFLICT_REFRESH_S: i64 = 60;
/// How long a conflict refresh stays listed for the designated edge.
pub const CONFLICT_REFRESH_KEEP_S: i64 = 10 * 60;

/// An integrated edge without the controller hints that a read is due (a heartbeat's new
/// `unifi_hint`: a new or moved device, a new address, a refusal a read may lift): the designated
/// edge is asked for a read as for a newly reported conflict, within [`CONFLICT_RETRY_S`] of
/// the last request, so hints from many edges ask for one read. Nothing here waits on the
/// controller.
pub async fn hint_refresh(state: &AppState) {
    let at = state.clock.now();
    match state
        .db
        .write(move |c| {
            store::request_conflict_refresh(c, at, CONFLICT_RETRY_S).map_err(crate::error::CoreError::from)
        })
        .await
    {
        Ok(Some(edge)) => state.edges.publisher.trigger(Some(&edge)),
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "asking for a UniFi refresh on a hint failed"),
    }
}

/// An integrated edge's heartbeat: while it reports an assignment conflict, the designated edge
/// is asked for a read (`requests.controller_refresh`), so a membership change that resolves it
/// is seen soon. A conflict the edge didn't report before asks within [`CONFLICT_RETRY_S`], a
/// standing one every [`CONFLICT_REFRESH_S`]; every edge shares one request, so many conflicts
/// ask for one read. Nothing here waits on the controller.
pub async fn conflict_refresh(
    state: &AppState,
    had: &[picket_api::session::Condition],
    now: &[picket_api::session::Condition],
) {
    let keys = |l: &[picket_api::session::Condition]| -> BTreeSet<Option<String>> {
        l.iter()
            .filter(|c| c.kind == CONFLICT_CONDITION)
            .map(|c| c.key.clone())
            .collect()
    };
    let now_keys = keys(now);
    if now_keys.is_empty() {
        return;
    }
    let gap = if now_keys.is_subset(&keys(had)) {
        CONFLICT_REFRESH_S
    } else {
        CONFLICT_RETRY_S
    };
    let at = state.clock.now();
    match state
        .db
        .write(move |c| store::request_conflict_refresh(c, at, gap).map_err(crate::error::CoreError::from))
        .await
    {
        Ok(Some(edge)) => state.edges.publisher.trigger(Some(&edge)),
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "asking for a UniFi refresh on a conflict failed"),
    }
}

/// What a binding maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingKind {
    Network,
    ClientGroup,
    DeviceTag,
}

impl BindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::ClientGroup => "client_group",
            Self::DeviceTag => "device_tag",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Network, Self::ClientGroup, Self::DeviceTag]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// A stored binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub id: String,
    /// The controller generation it was made or last confirmed under.
    pub generation: String,
    pub edge: String,
    pub site: String,
    pub kind: BindingKind,
    pub object: String,
    pub profile: String,
    pub additional: bool,
    pub ctag: Option<String>,
    pub name_at_bind: String,
    pub created_at: String,
    pub updated_at: String,
}

/// The stored controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Controller {
    /// Opaque; compared for equality only.
    pub generation: String,
    pub edge: String,
    pub url: String,
    pub api_key_secret: String,
    pub trust_store: Option<String>,
    pub pin_sha256: Option<String>,
    pub writes: bool,
    pub refresh_s: u32,
    pub max_age_s: u64,
    pub updated_at: String,
}

/// A site's last complete read.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub site: String,
    pub read_id: String,
    pub observed_at: Timestamp,
    /// The read reported adoption state (`Capabilities::adoption`).
    pub adoption: bool,
    /// The controller's `max_age_s` when the read was stored.
    pub max_age_s: u64,
    pub inventory: Arc<SiteInventory>,
}

impl Snapshot {
    /// When assignments resting on it stop granting access: `max_age_s` after its read, the
    /// shorter of the lifetime when it was stored and `c`'s now.
    pub fn expires_at(&self, c: &Controller) -> i64 {
        self.observed_at
            .as_second()
            .saturating_add(crate::util::sat_i64(self.max_age_s.min(c.max_age_s)))
    }

    /// Dated ahead of `now` (core's clock was set back since): its age can't be told.
    pub fn ahead_of(&self, now: Timestamp) -> bool {
        self.observed_at.as_second() > now.as_second().saturating_add(MAX_SKEW_S)
    }
}

/// What renders read of the integration, once per pass.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// Why the controller cannot supply the required gateway block, if known.
    pub gateway_unavailable: Option<String>,
    /// When they were loaded.
    pub now: Timestamp,
    pub controller: Option<Controller>,
    /// By site.
    pub snapshots: BTreeMap<String, Snapshot>,
    pub bindings: Vec<Binding>,
    /// The listeners integrated edges reported for their redirects ([`nat::note_networks`]).
    pub nat_targets: nat::Targets,
    /// Every NAT rule Picket created that isn't gone ([`nat::load_rules`]).
    pub nat_rules: Vec<nat::RuleRow>,
    /// The network policies operators confirmed ([`nat::suspended`]).
    pub approvals: nat::Approvals,
}

/// An assignment issued to an edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub assignment: Assignment,
    pub bytes: Vec<u8>,
    pub lease: AssignmentLease,
    pub read_id: String,
    /// When the read completed, in full.
    pub observed_at: Timestamp,
}

/// The integration's in-memory state: parsed snapshots by site and read.
#[derive(Default)]
pub struct Runtime {
    parsed: std::sync::Mutex<BTreeMap<String, (String, Arc<SiteInventory>)>>,
    /// Per edge, the assignment and read last kept ([`keep_issued`]): a render that issues the
    /// same writes nothing.
    kept: std::sync::Mutex<BTreeMap<String, (String, String)>>,
}

impl Runtime {
    /// The parsed body of `site`'s snapshot `read_id`, parsing `body` only when it is a read not
    /// parsed before.
    fn parse(&self, site: &str, read_id: &str, body: &str) -> Option<Arc<SiteInventory>> {
        if let Ok(m) = self.parsed.lock()
            && let Some((r, inv)) = m.get(site)
            && r == read_id
        {
            return Some(inv.clone());
        }
        let inv: Arc<SiteInventory> = Arc::new(serde_json::from_str(body).ok()?);
        if let Ok(mut m) = self.parsed.lock() {
            m.insert(site.to_owned(), (read_id.to_owned(), inv.clone()));
        }
        Some(inv)
    }
}

/// The edge's site when it is integrated.
pub fn edge_site(def: &EdgeDef) -> Option<&str> {
    def.settings.unifi.site.as_deref()
}

/// The sites the designated edge reads: every integrated edge's.
pub fn controller_sites(model: &Model) -> Vec<String> {
    let set: BTreeSet<&str> = model.edges.values().filter_map(edge_site).collect();
    set.into_iter().map(str::to_owned).collect()
}

/// The controller as the designated edge reaches it (`EdgeConfig.unifi.controller`).
pub fn controller_config(c: &Controller, model: &Model) -> ControllerConfig {
    let store = c.trust_store.as_ref().and_then(|t| model.trust_stores.get(t));
    ControllerConfig {
        generation: c.generation.clone(),
        url: c.url.clone(),
        api_key: format!("{}{}}}", picket_lookup::secrets::SECRET_PREFIX, c.api_key_secret),
        // Set at render, from the secret's revision then (`edges::render`).
        api_key_revision: String::new(),
        trust_store: store.map(|s| s.pem.clone()),
        mozilla_roots: store.is_some_and(|s| s.mozilla_roots),
        pin_sha256: c.pin_sha256.clone(),
        writes: c.writes,
        refresh_s: c.refresh_s,
        sites: controller_sites(model),
    }
}

/// The secret a controller config references.
pub fn controller_secret(c: &ControllerConfig) -> Option<String> {
    c.api_key
        .strip_prefix(picket_lookup::secrets::SECRET_PREFIX)
        .and_then(|r| r.strip_suffix('}'))
        .map(str::to_owned)
}

/// Why a binding doesn't apply now, or `None` when it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingState {
    /// It applies.
    Active,
    /// The edge serves another site now (or none).
    SiteMismatch,
    /// No complete read of the site yet.
    NoSnapshot,
    /// The site's last complete read doesn't hold the object (deleted, or replaced by another
    /// object, even one of the same name: never bound automatically).
    ObjectMissing,
    /// The profile no longer exists.
    ProfileMissing,
    /// An additional network profile without the network's own profile.
    NeedsNetworkProfile,
    /// Made under another controller (generation): confirm it again (`PUT bindings/{id}`) for
    /// it to apply.
    ControllerChanged,
    /// A network the controller reports disabled, or a WAN.
    ObjectDisabled,
}

/// Whether `b` applies on `edge_site` with `snapshot`, `model`'s profiles and the controller
/// `generation` in force.
pub fn binding_state(
    b: &Binding,
    edge_site: Option<&str>,
    snapshot: Option<&Snapshot>,
    model: &Model,
    all: &[Binding],
    generation: Option<&str>,
) -> BindingState {
    if generation != Some(b.generation.as_str()) {
        return BindingState::ControllerChanged;
    }
    if edge_site != Some(b.site.as_str()) {
        return BindingState::SiteMismatch;
    }
    let Some(s) = snapshot else {
        return BindingState::NoSnapshot;
    };
    if object_name(&s.inventory, b.kind, &b.object).is_none() {
        return BindingState::ObjectMissing;
    }
    if b.kind == BindingKind::Network && !network_usable(&s.inventory, &b.object) {
        return BindingState::ObjectDisabled;
    }
    if !model.profiles.contains_key(&b.profile) {
        return BindingState::ProfileMissing;
    }
    if b.additional
        && !all.iter().any(|p| {
            p.edge == b.edge
                && p.site == b.site
                && p.generation == b.generation
                && p.kind == BindingKind::Network
                && p.object == b.object
                && !p.additional
                && model.profiles.contains_key(&p.profile)
        })
    {
        return BindingState::NeedsNetworkProfile;
    }
    BindingState::Active
}

/// The current name of a site's object, when the snapshot holds it.
pub fn object_name<'a>(inv: &'a SiteInventory, kind: BindingKind, id: &str) -> Option<&'a str> {
    match kind {
        BindingKind::Network => inv.networks.iter().find(|n| n.id == id).map(|n| n.name.as_str()),
        BindingKind::ClientGroup => inv.groups.iter().find(|g| g.id == id).map(|g| g.name.as_str()),
        BindingKind::DeviceTag => inv.tags.iter().find(|g| g.id == id).map(|g| g.name.as_str()),
    }
}

/// Whether the site's network `id` can carry a profile: enabled, and not a WAN.
pub fn network_usable(inv: &SiteInventory, id: &str) -> bool {
    inv.networks
        .iter()
        .any(|n| n.id == id && n.enabled && n.purpose != "wan")
}

/// A name that says the object is another profile's (`Picket:Profile:<other>`): flagged, never
/// acted on.
pub fn misleading_name(name: &str, profile: &str) -> bool {
    name.strip_prefix(PROFILE_OBJECT_PREFIX)
        .is_some_and(|p| p != profile)
}

/// Remote-user VPN and site-to-site networks: their clients arrive routed.
pub(crate) fn routed(purpose: &str) -> bool {
    matches!(purpose, "remote-user-vpn" | "site-vpn" | "vpn-client")
}

/// The assignment of an edge from its site's snapshot and its bindings (module docs). Only
/// active bindings count; unrelated memberships are left out.
pub fn build(
    snapshot: &Snapshot,
    bindings: &[Binding],
    edge: &str,
    model: &Model,
    generation: &str,
) -> Assignment {
    let inv = &snapshot.inventory;
    let mine: Vec<&Binding> = bindings
        .iter()
        .filter(|b| {
            b.edge == edge
                && binding_state(
                    b,
                    Some(&snapshot.site),
                    Some(snapshot),
                    model,
                    bindings,
                    Some(generation),
                ) == BindingState::Active
        })
        .collect();
    // A disabled network has no clients to serve: its clients are of an unknown network.
    let networks = inv
        .networks
        .iter()
        .filter(|n| n.purpose != "wan" && n.enabled)
        .map(|n| {
            let of = |additional: bool| {
                mine.iter()
                    .filter(move |b| {
                        b.kind == BindingKind::Network && b.object == n.id && b.additional == additional
                    })
                    .map(|b| b.profile.clone())
            };
            let profile = of(false).next();
            let mut additional: Vec<String> = of(true).filter(|p| Some(p) != profile.as_ref()).collect();
            additional.sort();
            additional.dedup();
            NetworkAssignment {
                id: n.id.clone(),
                subnets: n.subnets.clone(),
                ipv6_pd: n.ipv6_pd,
                routed: routed(&n.purpose),
                profile,
                additional,
            }
        })
        .collect();
    let mapped = |kind: BindingKind| -> BTreeMap<&str, (&str, Option<&str>)> {
        mine.iter()
            .filter(|b| b.kind == kind)
            .map(|b| (b.object.as_str(), (b.profile.as_str(), b.ctag.as_deref())))
            .collect()
    };
    let (groups, tags) = (mapped(BindingKind::ClientGroup), mapped(BindingKind::DeviceTag));
    // Membership as the groups list it (offline members too). A stored read's two sides agree
    // (`Inventory::check`), so a client's own list adds nothing.
    type Mapped = BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>;
    fn add(mac: &str, (profile, ctag): (&str, Option<&str>), into: &mut Mapped) {
        let e = into.entry(mac.to_owned()).or_default();
        e.0.insert(profile.to_owned());
        e.1.extend(ctag.map(str::to_owned));
    }
    let mut by_client = Mapped::new();
    for g in &inv.groups {
        if let Some(m) = groups.get(g.id.as_str()) {
            for mac in &g.members {
                add(mac, *m, &mut by_client);
            }
        }
    }
    let mut by_device = Mapped::new();
    for t in &inv.tags {
        if let Some(m) = tags.get(t.id.as_str()) {
            for mac in &t.members {
                add(mac, *m, &mut by_device);
            }
        }
    }
    let mut devices: Vec<DeviceAssignment> = inv
        .devices
        .iter()
        .map(|d| {
            let (profiles, ctags) = by_device.get(&d.mac).cloned().unwrap_or_default();
            DeviceAssignment {
                mac: d.mac.clone(),
                adoption: if snapshot.adoption {
                    d.adoption
                } else {
                    Adoption::Unknown
                },
                is_gateway: d.is_gateway,
                profiles: profiles.into_iter().collect(),
                ctags: ctags.into_iter().collect(),
            }
        })
        .collect();
    devices.sort_by(|a, b| a.mac.cmp(&b.mac));
    devices.dedup_by(|a, b| a.mac == b.mac);
    Assignment {
        site: snapshot.site.clone(),
        generation: generation.to_owned(),
        adoption_known: snapshot.adoption,
        networks,
        clients: by_client
            .into_iter()
            .map(|(mac, (profiles, ctags))| ClientAssignment {
                mac,
                profiles: profiles.into_iter().collect(),
                ctags: ctags.into_iter().collect(),
            })
            .collect(),
        devices,
    }
}

/// The assignment `def` gets now with its lease, or `None` when it isn't integrated, no
/// controller is set, or its site has no complete read yet (the edge then refuses integrated
/// access). An assignment past what an edge accepts is withheld alike.
pub fn issue(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Option<Issued> {
    let c = inputs.controller.as_ref()?;
    let site = edge_site(def)?;
    let snapshot = inputs.snapshots.get(site)?;
    if snapshot.ahead_of(inputs.now) {
        tracing::warn!(
            site,
            "the UniFi snapshot is dated ahead of core's clock; no assignment is issued"
        );
        return None;
    }
    let assignment = build(snapshot, &inputs.bindings, &def.id, model, &c.generation);
    let bytes = assignment.canonical_bytes();
    if let Err(e) = picket_api::edge_limits::check_object(&bytes) {
        tracing::warn!(edge = %def.id, error = %e, "the UniFi assignment is larger than an edge accepts");
        return None;
    }
    Some(Issued {
        lease: AssignmentLease {
            id: picket_api::ids::object_id(&bytes),
            observed_at: snapshot.observed_at.as_second(),
            expires_at: snapshot.expires_at(c),
        },
        assignment,
        bytes,
        read_id: snapshot.read_id.clone(),
        observed_at: snapshot.observed_at,
    })
}

/// Loads what a render pass needs.
pub async fn inputs(state: &AppState) -> CoreResult<Inputs> {
    let rows = state.db.read(store::load_inputs).await?;
    let mut snapshots = BTreeMap::new();
    for r in rows.snapshots {
        let Some(inventory) = state.unifi.parse(&r.site, &r.read_id, &r.body) else {
            tracing::warn!(site = %r.site, "a stored UniFi snapshot doesn't parse");
            continue;
        };
        snapshots.insert(
            r.site.clone(),
            Snapshot {
                site: r.site,
                read_id: r.read_id,
                observed_at: r.observed_at,
                adoption: r.adoption,
                max_age_s: r.max_age_s,
                inventory,
            },
        );
    }
    Ok(Inputs {
        // This release omits Gateway as a source and accepts inert API policies.
        // Other releases must still pass the helper's effective rule checks.
        gateway_unavailable: (rows.network_version.as_deref() == Some("11.1.61")).then(||
            "UniFi Network 11.1.61 does not apply Gateway to External blocks. Gateway Monitor and Enforce are unsupported. Client network policies and gateway DNS still work independently.".into()
        ),
        now: state.clock.now(),
        controller: rows.controller,
        snapshots,
        bindings: rows.bindings,
        nat_targets: rows.nat_targets,
        nat_rules: rows.nat_rules,
        approvals: rows.approvals,
    })
}

/// The edge's render inputs from the integration: its lease and assignment, the controller on
/// the designated edge, and the writes waiting for it.
pub fn edge_inputs(
    inputs: &Inputs,
    model: &Model,
    def: &EdgeDef,
) -> (Option<Arc<Issued>>, Option<ControllerConfig>) {
    let issued = issue(inputs, model, def).map(Arc::new);
    let controller = inputs
        .controller
        .as_ref()
        .filter(|c| c.edge == def.id)
        .map(|c| controller_config(c, model));
    (issued, controller)
}

/// The designated edge `def`'s right to write to the controller in force
/// (`requests.controller_authority`); `None` for any other edge.
pub fn authority(inputs: &Inputs, def: &EdgeDef) -> Option<picket_api::unifi::ControllerAuthority> {
    inputs
        .controller
        .as_ref()
        .filter(|c| c.edge == def.id)
        .map(|c| picket_api::unifi::ControllerAuthority {
            generation: c.generation.clone(),
            writes: c.writes,
        })
}

/// Keeps `issued` as `edge`'s current assignment (`unifi_assignments`, `unifi_edge_state`), before
/// any manifest names it.
pub async fn keep_issued(state: &AppState, edge: &str, issued: &Issued) -> CoreResult<()> {
    let key = (issued.lease.id.clone(), issued.read_id.clone());
    if state.unifi.kept.lock().is_ok_and(|k| k.get(edge) == Some(&key)) {
        return Ok(());
    }
    let (e, i) = (edge.to_owned(), issued.clone());
    let now = state.clock.now_ts();
    state
        .db
        .write(move |c| store::keep_issued(c, &e, &i, &now))
        .await?;
    if let Ok(mut k) = state.unifi.kept.lock() {
        k.insert(edge.to_owned(), key);
    }
    Ok(())
}

/// The writes listed for the designated edge (`requests.controller_writes`).
pub fn listed_writes(
    c: &rusqlite::Connection,
    edge: &str,
    now: Timestamp,
) -> rusqlite::Result<Vec<ControllerWrite>> {
    store::listed_writes(c, edge, now)
}

/// One round of the integration's alerts (from the edge watcher): `unifi_snapshot_stale` and
/// `unifi_snapshot_expired` per site an integrated edge serves.
pub async fn watch(state: &AppState, model: &Model) -> CoreResult<()> {
    use crate::alerts::{RaiseSpec, Severity};
    let (controller, times, open) = state
        .db
        .read(|c| {
            Ok::<_, crate::error::CoreError>((
                store::controller(c)?,
                store::site_times(c)?,
                store::open_snapshot_alerts(c)?,
            ))
        })
        .await?;
    let now = state.clock.now();
    let mut want: BTreeSet<String> = BTreeSet::new();
    if let Some(c) = &controller {
        for site in controller_sites(model) {
            // A snapshot dated ahead of core can't be aged: expired alike.
            let time = times
                .get(&site)
                .filter(|(o, _)| o.as_second() <= now.as_second().saturating_add(MAX_SKEW_S));
            let observed = time.map(|t| t.0);
            let age = observed.map(|o| u64::try_from((now - o).as_secs()).unwrap_or(0));
            let expired = time.is_none_or(|(_, max_age)| age.is_none_or(|a| a >= c.max_age_s.min(*max_age)));
            let stale = age.is_none_or(|a| a >= u64::from(c.refresh_s).saturating_mul(STALE_REFRESHES));
            let observed_s = observed.map(|o| crate::util::ts(&o));
            let detail =
                serde_json::json!({"site": site, "observed_at": observed_s, "max_age_s": c.max_age_s});
            let mut raise = |kind: &str, severity: Severity, title: String| {
                let key = format!("{kind}:{site}");
                want.insert(key.clone());
                (!open.contains(&key)).then(|| RaiseSpec::new(kind, severity, key, title, detail.clone()))
            };
            let spec = if expired {
                raise(
                    "unifi_snapshot_expired",
                    Severity::Critical,
                    format!(
                        "UniFi site {site}: no complete controller read within the maximum age; its edges refuse integrated access"
                    ),
                )
            } else if stale {
                raise(
                    "unifi_snapshot_stale",
                    Severity::Warning,
                    format!("UniFi site {site}: controller reconciliation has stopped"),
                )
            } else {
                None
            };
            if let Some(spec) = spec {
                state.alerts.raise(spec).await?;
            }
        }
    }
    for key in open.iter().filter(|k| !want.contains(*k)) {
        state
            .alerts
            .resolve(key, Some(serde_json::json!({"cleared": crate::util::ts(&now)})))
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
