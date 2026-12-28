//! The UniFi integration on core (#729): each edge's own controller, the snapshot
//! its complete reads leave, the bindings that map networks to profiles, Picket's own client groups
//! and device tags, the assignment the edge gets with its lease, and the controller writes core asks it
//! to make.
//!
//! - **Controller** (`unifi_controllers`, [`api`]): one per edge, set on the edge
//!   (`PUT unifi/controllers/{edge}`), and only a single-site controller such as a UniFi
//!   gateway's own Network application: the edge refuses a controller that lists more than one
//!   site (`multi_site_unsupported`). Only that edge reads and writes it; it gets it in its config
//!   ([`controller_config`]) with the API key as a `${secret:name}` reference sealed into its
//!   envelope. Core never calls the controller. Its
//!   generation changes with the console, key or trust: the edge's snapshot and reads go, a read or
//!   write made under another generation is refused, and a binding made under another generation
//!   doesn't apply until an operator confirms it again.
//! - **Reads** ([`ingest`]): the edge posts each read (`POST /v1/unifi/inventory`). A complete
//!   read replaces the edge's snapshot (`unifi_sites`) unless it already has a read at least as
//!   new, or the read lost a capability the snapshot had; an incomplete or failed one updates
//!   status alone, so the last complete snapshot stays in force across failed and truncated reads
//!   and restarts. A read dated ahead of core is refused.
//! - **Bindings** (`unifi_bindings`): a network of an edge's controller, by its id, mapped to a
//!   profile. Only a network an operator binds maps: never one by its name alone, so a
//!   same-name replacement isn't bound, and a rename keeps the binding.
//! - **Groups and tags** ([`objects`]): what maps a client or UniFi device to a profile. Picket
//!   makes them and owns their names, so there the name is the mapping.
//! - **Assignment** ([`build`]): what an edge applies, worked out at each render from
//!   its snapshot, its bindings and Picket's groups and tags. Its lease ends `max_age_s` after the read it rests on
//!   ([`issue`]), the shorter of the lifetime when the read was stored and now: only a newer
//!   complete read renews it, never a restart, a longer `max_age_s` or a clock set back (a
//!   snapshot dated ahead of core's clock issues nothing).
//! - **Writes** ([`store`]): listed in the edge's manifest until it reports them, then verified
//!   by core when a complete read shows their effect.
//! - **Memberships without a client** ([`orphans`]): an alert for each group member that two
//!   complete reads in a row found no client record of.
//!
//! - **Topology** ([`topology`]): each edge's timestamped moves, joined with a record on its
//!   edge, device and time for queries and alerts.
//!
//! Profile selection from an assignment is `picket_api::unifi::effective`, which the edge applies
//! and core's views call.

pub mod api;
mod icons;
pub mod ingest;
mod lost;
mod missing;
pub mod nat;
pub mod objects;
mod orphans;
pub(crate) mod pictures;
pub mod store;
pub mod topology;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use jiff::Timestamp;
use picket_api::edge_config::EdgeConfig;
use picket_api::unifi::{
    Adoption, Assignment, AssignmentLease, ClientAssignment, ControllerConfig, ControllerWrite,
    DeviceAssignment, NetworkAssignment, SiteInventory,
};
use picket_api::unifi_nat::Family;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::Model;
use crate::config::model::EdgeDef;
use crate::edges::publish::Published;
use crate::edges::render::EdgeState;
use crate::error::CoreResult;
use crate::state::AppState;

/// How long a write waits for its edge before it is no longer sent (`expired`).
pub const WRITE_TTL_S: i64 = 15 * 60;
/// A snapshot older than this many refresh periods means reconciliation stopped
/// (`unifi_snapshot_stale`).
pub const STALE_REFRESHES: u64 = 3;
/// Most bindings in all.
pub const MAX_BINDINGS: usize = 4096;
/// Grace window after a controller is created, replaced or renewed before a missing initial
/// snapshot raises `unifi_snapshot_expired`.
pub const INITIAL_SNAPSHOT_GRACE_S: u64 = 60;
/// How far ahead of core's clock a read or snapshot may be dated and still count.
pub const MAX_SKEW_S: i64 = 60;
/// Minimum margin before a previous lease ends when core switches to the current assignment while
/// a config is held ([`held_lease`]): two periodic renders.
pub const HANDOVER_MIN_S: i64 = 2 * crate::edges::publish::RENDER_EVERY.as_secs().cast_signed();
/// Maximum margin before a previous lease ends when core switches to the current assignment while
/// a config is held: covers the edge's reboot clock-floor allowance (15 minutes 15 seconds) plus
/// time for rendering, reconnection and delivery.
pub const HANDOVER_MAX_S: i64 = 20 * 60;

/// How long before a previous lease ends core switches to the current assignment while a config
/// is held: one fifth of the lease lifetime, clamped to `[HANDOVER_MIN_S, HANDOVER_MAX_S]`.
pub fn handover_margin_s(observed_at: i64, expires_at: i64) -> i64 {
    let lifetime = expires_at.saturating_sub(observed_at).max(0);
    (lifetime / 5).clamp(HANDOVER_MIN_S, HANDOVER_MAX_S)
}

/// The Unix second at which `previous` gives way to the current assignment under a controller
/// with `max_age_s` (accounting for any shortening of `max_age_s` since `previous` was issued).
pub fn handover_at(previous: &AssignmentLease, max_age_s: u64) -> i64 {
    let effective_expires = previous.expires_at.min(
        previous
            .observed_at
            .saturating_add(crate::util::sat_i64(max_age_s)),
    );
    effective_expires.saturating_sub(handover_margin_s(previous.observed_at, effective_expires))
}

/// Whether `applied` proves the edge is running the exact `issued` lease (not an earlier or
/// unrenewed lease that happens to carry the same assignment bytes/id).
pub fn lease_applied(applied: Option<&AssignmentLease>, issued: &AssignmentLease) -> bool {
    applied == Some(issued)
}
/// The edge condition an edge holds while a client is in several of Picket's Profile groups, or a
/// device has several such tags.
pub const CONFLICT_CONDITION: &str = "unifi_assignment_conflict";
/// A conflict an edge newly reports asks it for a read at most this often.
pub const CONFLICT_RETRY_S: i64 = 10;
/// While conflicts persist, the edge is asked to read again at most this often.
pub const CONFLICT_REFRESH_S: i64 = 60;
/// How long a conflict refresh stays listed for the edge.
pub const CONFLICT_REFRESH_KEEP_S: i64 = 10 * 60;

/// An edge's heartbeat: while it reports an assignment conflict, it is asked for a
/// read of its controller (`requests.controller_refresh`), so a membership change that resolves
/// it is seen soon. A conflict the edge didn't report before asks within [`CONFLICT_RETRY_S`], a
/// standing one every [`CONFLICT_REFRESH_S`], so many conflicts ask for one read. Nothing here
/// waits on the controller.
pub(crate) async fn conflict_refresh(
    state: &AppState,
    edge: &str,
    sid: u64,
    fingerprint: &str,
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
    let e = edge.to_owned();
    let fp = fingerprint.to_owned();
    let hub = state.edges.hub.clone();
    match state
        .db
        .write(move |c| {
            if !hub.is_current(&e, sid) || !crate::edges::status::key_holds(c, &e, &fp)? {
                return Ok(false);
            }
            store::request_conflict_refresh(c, &e, at, gap).map_err(crate::error::CoreError::from)
        })
        .await
    {
        Ok(true) => state.edges.publisher.trigger(Some(edge)),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "asking for a UniFi refresh on a conflict failed"),
    }
}

/// A stored binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub id: String,
    /// The controller generation it was made or last confirmed under.
    pub generation: String,
    pub edge: String,
    /// The network's controller id.
    pub object: String,
    pub profile: String,
    pub additional: bool,
    pub name_at_bind: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A stored controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Controller {
    /// Opaque; compared for equality only.
    pub generation: String,
    /// The edge it is the controller of.
    pub edge: String,
    pub url: String,
    pub api_key_secret: String,
    pub trust_store: Option<String>,
    pub pin_sha256: Option<String>,
    pub refresh_s: u32,
    pub max_age_s: u64,
    pub updated_at: String,
    /// A read of this controller generation reported more than one site; cleared only by an
    /// accepted complete read of a supported single-site controller.
    pub multi_site_refused: bool,
    /// The address the console was last proven at. While `url` is another one, no read has shown yet
    /// that the same console answers there.
    pub proven_url: String,
}

impl Controller {
    /// Whether the console that `url` reaches is the one this generation is of.
    pub fn proven(&self) -> bool {
        self.url == self.proven_url
    }

    /// Whether its edge may change anything on it now.
    pub fn writable(&self) -> bool {
        self.proven() && !self.multi_site_refused
    }
}

/// An edge's last complete read of its controller's site.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// The site's id, as read.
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
    /// When they were loaded.
    pub now: Timestamp,
    /// Each edge's controller, by edge.
    pub controllers: BTreeMap<String, Controller>,
    /// Each edge's snapshot, by edge.
    pub snapshots: BTreeMap<String, Snapshot>,
    pub bindings: Vec<Binding>,
    /// The listeners edges reported for their redirects ([`nat::note_targets`]).
    pub nat_targets: nat::Targets,
    /// Every NAT rule Picket created that isn't gone ([`nat::load_rules`]).
    pub nat_rules: Vec<nat::RuleRow>,
    /// The network policies operators confirmed ([`nat::suspended`]).
    pub approvals: nat::Approvals,
}

impl Inputs {
    /// `edge`'s controller, once it is connected.
    pub fn controller(&self, edge: &str) -> Option<&Controller> {
        self.controllers.get(edge)
    }

    /// The generation of `edge`'s controller.
    pub fn generation(&self, edge: &str) -> Option<&str> {
        self.controller(edge).map(|c| c.generation.as_str())
    }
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

/// The integration's in-memory state: parsed snapshots by edge and read.
#[derive(Default)]
pub struct Runtime {
    parsed: std::sync::Mutex<BTreeMap<String, (String, Arc<SiteInventory>)>>,
    /// Per edge, the assignment and read last kept ([`keep_issued`]): a render that issues the
    /// same writes nothing.
    kept: std::sync::Mutex<BTreeMap<String, (String, String)>>,
    /// The last [`known_devices`].
    known: std::sync::Mutex<Arc<KnownDevices>>,
    /// The edges whose last read core refused because its own clock isn't synchronised.
    clock_refused: std::sync::Mutex<BTreeSet<String>>,
    pictures: Arc<pictures::Asked>,
    missing: missing::Missing,
}

impl Runtime {
    fn note_clock_refusal(&self, edge: &str, refused: bool) {
        if let Ok(mut s) = self.clock_refused.lock() {
            if refused {
                s.insert(edge.to_owned());
            } else {
                s.remove(edge);
            }
        }
    }

    /// Whether core refused `edge`'s last read because its own clock isn't synchronised.
    pub fn clock_refused(&self, edge: &str) -> bool {
        self.clock_refused.lock().is_ok_and(|s| s.contains(edge))
    }

    /// The parsed body of `edge`'s snapshot `read_id`, parsing `body` only when it is a read not
    /// parsed before.
    fn parse(&self, edge: &str, read_id: &str, body: &str) -> Option<Arc<SiteInventory>> {
        if let Ok(m) = self.parsed.lock()
            && let Some((r, inv)) = m.get(edge)
            && r == read_id
        {
            return Some(inv.clone());
        }
        let inv: Arc<SiteInventory> = Arc::new(serde_json::from_str(body).ok()?);
        if let Ok(mut m) = self.parsed.lock() {
            m.insert(edge.to_owned(), (read_id.to_owned(), inv.clone()));
        }
        Some(inv)
    }
}

/// The controller as its edge reaches it (`EdgeConfig.unifi.controller`).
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
        refresh_s: c.refresh_s,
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
    /// No complete read of the edge's controller yet.
    NoSnapshot,
    /// The edge's last complete read doesn't hold the object (deleted, or replaced by another
    /// object, even one of the same name: never bound automatically).
    ObjectMissing,
    /// The profile no longer exists.
    ProfileMissing,
    /// An additional network profile without the network's own profile.
    NeedsNetworkProfile,
    /// Made under another controller (generation): confirm it again (an `upsert` with its `id`) for
    /// it to apply.
    ControllerChanged,
    /// A network the controller reports disabled, or a WAN.
    ObjectDisabled,
}

/// Whether `b` applies with its edge's `snapshot`, `model`'s profiles and the edge's controller
/// `generation` in force.
pub fn binding_state(
    b: &Binding,
    snapshot: Option<&Snapshot>,
    model: &Model,
    all: &[Binding],
    generation: Option<&str>,
) -> BindingState {
    if generation != Some(b.generation.as_str()) {
        return BindingState::ControllerChanged;
    }
    let Some(s) = snapshot else {
        return BindingState::NoSnapshot;
    };
    if network_name(&s.inventory, &b.object).is_none() {
        return BindingState::ObjectMissing;
    }
    if !network_usable(&s.inventory, &b.object) {
        return BindingState::ObjectDisabled;
    }
    if !((!b.additional && b.profile == picket_api::unifi::NONE_PROFILE)
        || model.profiles.contains_key(&b.profile))
    {
        return BindingState::ProfileMissing;
    }
    if b.additional
        && !all.iter().any(|p| {
            p.edge == b.edge
                && p.generation == b.generation
                && p.object == b.object
                && !p.additional
                && (p.profile == picket_api::unifi::NONE_PROFILE || model.profiles.contains_key(&p.profile))
        })
    {
        return BindingState::NeedsNetworkProfile;
    }
    BindingState::Active
}

/// The current name of a network of the site, when the snapshot holds it.
pub fn network_name<'a>(inv: &'a SiteInventory, id: &str) -> Option<&'a str> {
    inv.networks.iter().find(|n| n.id == id).map(|n| n.name.as_str())
}

/// Whether the site's network `id` can carry a profile: enabled, and not a WAN.
pub fn network_usable(inv: &SiteInventory, id: &str) -> bool {
    inv.networks
        .iter()
        .any(|n| n.id == id && n.enabled && n.purpose != "wan")
}

/// Remote-user VPN and site-to-site networks: their clients arrive routed.
pub(crate) fn routed(purpose: &str) -> bool {
    matches!(purpose, "remote-user-vpn" | "site-vpn" | "vpn-client")
}

/// The gateway's IPv4 addresses in the site's ordinary LANs, lowest first: the DNS of an IPsec tunnel is
/// redirected to one of them, as its interface has none.
pub fn lan_addresses(inv: &SiteInventory) -> Vec<IpAddr> {
    let lans = inv
        .networks
        .iter()
        .filter(|n| n.enabled && n.purpose == "corporate");
    let mut out: Vec<IpAddr> = lans
        .flat_map(|n| {
            n.subnets
                .iter()
                .filter_map(|s| picket_api::unifi::parse_subnet(s))
        })
        .map(|(a, _)| a.to_canonical())
        .filter(IpAddr::is_ipv4)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The assignment of an edge from its snapshot, its bindings and Picket's groups and tags (module
/// docs). Only active bindings count; unrelated memberships are left out. `target`: where a network's DNS
/// is redirected to now, which a tunnel's stays at while it can.
pub fn build(
    snapshot: &Snapshot,
    bindings: &[Binding],
    edge: &str,
    model: &Model,
    generation: &str,
    target: impl Fn(&str) -> Option<IpAddr>,
) -> Assignment {
    let inv = &snapshot.inventory;
    let addresses = lan_addresses(inv);
    let mine: Vec<&Binding> = bindings
        .iter()
        .filter(|b| {
            b.edge == edge
                && binding_state(b, Some(snapshot), model, bindings, Some(generation)) == BindingState::Active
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
                    .filter(move |b| b.object == n.id && b.additional == additional)
                    .map(|b| b.profile.clone())
            };
            let profile = of(false).next();
            let mut additional: Vec<String> = of(true).filter(|p| Some(p) != profile.as_ref()).collect();
            additional.sort();
            additional.dedup();
            let mut dns_targets = Vec::new();
            if n.tunnel.is_some() {
                dns_targets.clone_from(&addresses);
                let current = target(&n.id);
                dns_targets.sort_by_key(|a| Some(*a) != current);
            }
            NetworkAssignment {
                id: n.id.clone(),
                subnets: n.subnets.clone(),
                ipv6_pd: n.ipv6_pd,
                routed: routed(&n.purpose),
                tunnel: n.tunnel.clone(),
                dns_targets,
                profile,
                additional,
            }
        })
        .collect();
    // Membership as the groups list it (offline members too). A stored read's two sides agree
    // (`Inventory::check`), so a client's own list adds nothing.
    let mut by_device = objects::granted(&inv.tags, model);
    let mut devices: Vec<DeviceAssignment> = inv
        .devices
        .iter()
        .map(|d| {
            let given = by_device.remove(&d.mac).unwrap_or_default();
            DeviceAssignment {
                mac: d.mac.clone(),
                adoption: if snapshot.adoption {
                    d.adoption
                } else {
                    Adoption::Unknown
                },
                is_gateway: d.is_gateway,
                profiles: given.profiles.into_iter().collect(),
                allowed: given.allowed.into_iter().collect(),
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
        clients: objects::granted(&inv.groups, model)
            .into_iter()
            .map(|(mac, given)| ClientAssignment {
                mac,
                profiles: given.profiles.into_iter().collect(),
                allowed: given.allowed.into_iter().collect(),
            })
            .collect(),
        devices,
    }
}

/// The assignment `def` gets now with its lease, or `None` when it has no controller yet or its
/// controller has no complete read yet (the edge then refuses DNS). An assignment past what an
/// edge accepts is withheld alike.
pub fn issue(inputs: &Inputs, model: &Model, def: &EdgeDef) -> Option<Issued> {
    let c = inputs.controller(&def.id)?;
    let snapshot = inputs.snapshots.get(&def.id)?;
    if snapshot.ahead_of(inputs.now) {
        tracing::warn!(
            edge = %def.id,
            "the UniFi snapshot is dated ahead of core's clock; no assignment is issued"
        );
        return None;
    }
    let target = |network: &str| {
        let key = (def.id.clone(), network.to_owned(), Family::Ipv4);
        let (generation, target) = inputs.nat_targets.get(&key)?;
        (*generation == c.generation).then_some(target.ip())
    };
    let assignment = build(snapshot, &inputs.bindings, &def.id, model, &c.generation, target);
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
            read_id: Some(snapshot.read_id.clone()),
        },
        assignment,
        bytes,
        read_id: snapshot.read_id.clone(),
        observed_at: snapshot.observed_at,
    })
}

/// The profiles `assignment` names that `config` lacks: under that config its edge refuses the
/// DNS of every client they apply to.
pub fn lacking(assignment: &Assignment, config: &EdgeConfig) -> BTreeSet<String> {
    assignment
        .profiles()
        .filter(|p| !config.profiles.contains_key(*p))
        .map(str::to_owned)
        .collect()
}

/// The lease to send should core hold the config `current` gives the edge. An assignment that
/// names a profile this config lacks waits while the previous one can stay in use: nothing renews
/// that one, so it goes out only until [`handover_at`] before its lease ends. Past the lease the
/// edge would refuse every client, not only those of the missing profile, so the current one goes
/// out then.
pub async fn held_lease(
    state: &AppState,
    inputs: &Inputs,
    es: &EdgeState,
    current: Option<&Published>,
) -> Option<AssignmentLease> {
    let now = es.requests.assignment.clone();
    let (Some(issued), Some(p)) = (&es.unifi_issued, current) else {
        return now;
    };
    let (Some(c), Some(mut previous)) = (inputs.controller(&p.edge), p.manifest.assignment.clone()) else {
        return now;
    };
    // A lifetime shortened since holds for it too.
    let shortened = previous
        .observed_at
        .saturating_add(crate::util::sat_i64(c.max_age_s));
    previous.expires_at = previous.expires_at.min(shortened);
    if lacking(&issued.assignment, &p.config).is_empty()
        || inputs.now.as_second() >= handover_at(&previous, c.max_age_s)
    {
        return now;
    }
    let (edge, id) = (p.edge.clone(), previous.id.clone());
    let read = state
        .db
        .read(move |db| {
            let body = store::assignment_body(db, &edge, &id)?;
            Ok::<_, anyhow::Error>(match body {
                Some((b, _)) => Some(serde_json::from_slice::<Assignment>(&b)?),
                None => None,
            })
        })
        .await;
    let usable = match read {
        // One of a replaced controller, or that lacks a profile itself, is no better.
        Ok(sent) => sent.is_some_and(|a| {
            a.generation == issued.assignment.generation && lacking(&a, &p.config).is_empty()
        }),
        // The edge has it already; the next render looks again.
        Err(e) => {
            tracing::warn!(edge = %p.edge, error = %e, "reading the UniFi assignment last sent failed");
            true
        }
    };
    if usable { Some(previous) } else { now }
}

/// The edges' snapshots from their rows, each inventory parsed by `parse`. One that doesn't parse
/// is left out.
fn snapshots_of(
    rows: Vec<store::SnapshotRow>,
    parse: impl Fn(&store::SnapshotRow) -> Option<Arc<SiteInventory>>,
) -> BTreeMap<String, Snapshot> {
    let mut snapshots = BTreeMap::new();
    for r in rows {
        let Some(inventory) = parse(&r) else {
            tracing::warn!(edge = %r.edge, "a stored UniFi snapshot doesn't parse");
            continue;
        };
        snapshots.insert(
            r.edge,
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
    snapshots
}

/// A snapshot row's inventory, read from its body.
fn parse_body(r: &store::SnapshotRow) -> Option<Arc<SiteInventory>> {
    serde_json::from_str(&r.body).ok().map(Arc::new)
}

fn inputs_of(rows: store::InputRows, snapshots: BTreeMap<String, Snapshot>, now: jiff::Timestamp) -> Inputs {
    Inputs {
        now,
        controllers: rows
            .controllers
            .into_iter()
            .map(|c| (c.edge.clone(), c))
            .collect(),
        snapshots,
        bindings: rows.bindings,
        nat_targets: rows.nat_targets,
        nat_rules: rows.nat_rules,
        approvals: rows.approvals,
    }
}

/// Builds [`Inputs`] from rows already read from the database, through [`AppState`]'s parse cache.
pub(crate) fn inputs_from_rows(state: &AppState, mut rows: store::InputRows) -> Inputs {
    let snapshots = snapshots_of(std::mem::take(&mut rows.snapshots), |r| {
        state.unifi.parse(&r.edge, &r.read_id, &r.body)
    });
    // After parsing, so no snapshot's age is understated.
    inputs_of(rows, snapshots, state.clock.now_noted())
}

/// Builds [`Inputs`] from raw database rows at `now` without needing [`AppState`]'s parse cache
/// (used inside writer transactions such as `grants::recheck_pending_in`).
pub(crate) fn inputs_from_raw(mut rows: store::InputRows, now: jiff::Timestamp) -> Inputs {
    let snapshots = snapshots_of(std::mem::take(&mut rows.snapshots), parse_body);
    inputs_of(rows, snapshots, now)
}

/// Loads what a render pass needs.
pub async fn inputs(state: &AppState) -> CoreResult<Inputs> {
    let rows = state.db.read(store::load_inputs).await?;
    Ok(inputs_from_rows(state, rows))
}

/// Tested AP-mode UniFi OS devices under `edge`'s controller that are eligible for automated
/// `picket-unifi-guard` deployment and updates. Untested models are omitted, and `None` is
/// returned when controller authority is refused, adoption state is unknown, or the snapshot is
/// expired or dated ahead of core's clock so edges pause deploys without revoking pins or certificates.
pub fn ap_guard_targets(inputs: &Inputs, edge: &str) -> Option<Vec<picket_api::edge_config::ApGuardTarget>> {
    let controller = inputs.controller(edge)?;
    if !controller.writable() {
        return None;
    }
    let snapshot = inputs.snapshots.get(edge)?;
    if !snapshot.adoption
        || snapshot.ahead_of(inputs.now)
        || inputs.now.as_second() >= snapshot.expires_at(controller)
    {
        return None;
    }
    let mut targets: Vec<picket_api::edge_config::ApGuardTarget> = snapshot
        .inventory
        .devices
        .iter()
        .filter(|d| picket_api::unifi::is_tested_ap_guard_device(d))
        .filter_map(|d| {
            let ip = d.ips.iter().find_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })?;
            Some(picket_api::edge_config::ApGuardTarget {
                mac: d.mac.clone(),
                device_id: d.id.clone(),
                name: d.name.clone(),
                model: d.model.clone(),
                ip,
                connected: d.connected,
            })
        })
        .collect();
    targets.sort_by(|a, b| a.mac.cmp(&b.mac));
    targets.dedup_by(|a, b| a.mac == b.mac);
    targets.truncate(picket_api::edge_config::MAX_AP_GUARD_TARGETS);
    Some(targets)
}

/// A client or UniFi device an edge's controller lists with an ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct KnownDevice {
    /// The controller's ID of it: what device pages and filters take.
    pub id: String,
    /// The edge whose controller lists it.
    pub edge: String,
    pub mac: String,
    /// The controller's name for it, else a client's hostname.
    pub name: Option<String>,
    /// A gateway, switch or access point rather than a client: which of the two lists has its page.
    pub unifi_device: bool,
}

/// The clients and devices the edges' snapshots list with an ID now. Pages address a device by its
/// ID, and everything core stores names it by its MAC: this goes from one to the other.
#[derive(Debug, Default)]
pub struct KnownDevices {
    /// The read each edge's snapshot is, by edge.
    reads: BTreeMap<String, String>,
    list: Vec<KnownDevice>,
    /// (MAC, edge) → ID. A UniFi device's own ID, where the controller also keeps a client record
    /// of its MAC: either finds it.
    ids: BTreeMap<(String, String), String>,
    /// (edge, lowercase MAC) of every UniFi device (gateway, switch or access point), with an ID
    /// or without.
    equipment: BTreeSet<(String, String)>,
    /// The edges whose inventory leaves clients out: an ID it doesn't list may still be one of theirs.
    partly_listed: BTreeSet<String>,
}

impl KnownDevices {
    fn of(snapshots: &BTreeMap<String, Snapshot>) -> Self {
        let mut known = Self::default();
        let mut by_edge_id: BTreeMap<(String, String), KnownDevice> = BTreeMap::new();
        for (edge, snapshot) in snapshots {
            known.reads.insert(edge.clone(), snapshot.read_id.clone());
            let inv = &snapshot.inventory;
            if inv.clients_left_out > 0 {
                known.partly_listed.insert(edge.clone());
            }
            let clients = inv
                .clients
                .iter()
                .map(|c| (&c.id, &c.mac, c.name.as_ref().or(c.hostname.as_ref()), false));
            known.equipment.extend(
                inv.devices
                    .iter()
                    .map(|d| (edge.clone(), d.mac.to_ascii_lowercase())),
            );
            let devices = inv.devices.iter().map(|d| (&d.id, &d.mac, Some(&d.name), true));
            for (id, mac, name, unifi_device) in clients.chain(devices) {
                let Some(id) = id else { continue };
                known.ids.insert((mac.clone(), edge.clone()), id.clone());
                by_edge_id.insert(
                    (edge.clone(), id.clone()),
                    KnownDevice {
                        id: id.clone(),
                        edge: edge.clone(),
                        mac: mac.clone(),
                        name: name.filter(|n| !n.is_empty()).cloned(),
                        unifi_device,
                    },
                );
            }
        }
        known.list = by_edge_id.into_values().collect();
        known
    }

    pub fn list(&self) -> &[KnownDevice] {
        &self.list
    }

    /// The (edge, lowercase MAC) of every UniFi device the snapshots list.
    pub fn equipment(&self) -> impl Iterator<Item = &(String, String)> {
        self.equipment.iter()
    }

    /// Whether core holds a read of `edge`'s controller inventory.
    pub fn has_inventory(&self, edge: &str) -> bool {
        self.reads.contains_key(edge)
    }

    /// The MAC of the device with this ID.
    ///
    /// When `edge` is provided and lists `id`, returns that edge's MAC directly (disambiguating
    /// cross-gateway ID collisions). Otherwise resolves an unambiguous match across edges so a
    /// roaming device's controller ID can still filter records on another edge (`?device=...&edge=...`),
    /// but not if `edge`'s inventory leaves clients out: another edge's device may not be the one meant.
    /// Returns `Err(AmbiguousDevice)` if multiple edges map `id` to different MACs and `edge`
    /// does not disambiguate it.
    pub fn mac_for(&self, edge: Option<&str>, id: &str) -> Result<Option<&str>, AmbiguousDevice> {
        if let Some(edge) = edge
            && let Some(d) = self.list.iter().find(|d| d.edge == edge && d.id == id)
        {
            return Ok(Some(d.mac.as_str()));
        }
        if edge.is_some_and(|e| self.partly_listed.contains(e)) {
            return Ok(None);
        }
        let mut found: Option<&str> = None;
        for d in &self.list {
            if d.id == id {
                if let Some(prev) = found {
                    if prev != d.mac.as_str() {
                        return Err(AmbiguousDevice);
                    }
                } else {
                    found = Some(d.mac.as_str());
                }
            }
        }
        Ok(found)
    }

    /// The ID of the device with this MAC on `edge` (never falling back to another edge's ID), or
    /// when `edge` is `None` / empty / `"all"`, any edge that lists it. `None` for an address, or
    /// an unlisted MAC.
    pub fn id(&self, edge: Option<&str>, mac: Option<&str>) -> Option<String> {
        let mac = mac?;
        let edge = edge.filter(|e| !e.is_empty() && *e != "all");
        match edge {
            Some(e) => self.ids.get(&(mac.to_owned(), e.to_owned())).cloned(),
            None => {
                let ((m, _), id) = self.ids.range((mac.to_owned(), String::new())..).next()?;
                (m == mac).then_some(id.clone())
            }
        }
    }
}

/// The [`KnownDevices`] of the snapshots visible in `c`, reusing the cached instance when the
/// snapshot read IDs match and otherwise parsing directly from `c` without disturbing the live
/// caches.
pub fn known_devices_in(state: &AppState, c: &rusqlite::Connection) -> CoreResult<Arc<KnownDevices>> {
    let reads = store::snapshot_reads(c)?;
    if let Ok(k) = state.unifi.known.lock()
        && k.reads == reads
    {
        return Ok(k.clone());
    }
    let snapshots = snapshots_of(store::snapshots(c)?, |r| {
        state
            .unifi
            .parsed
            .lock()
            .ok()
            .and_then(|m| {
                m.get(&r.edge)
                    .filter(|(id, _)| id == &r.read_id)
                    .map(|(_, inv)| inv.clone())
            })
            .or_else(|| parse_body(r))
    });
    Ok(Arc::new(KnownDevices::of(&snapshots)))
}

/// Returned when an unscoped UniFi device ID matches devices on more than one gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmbiguousDevice;

/// The [`KnownDevices`] of the snapshots in force, worked out again only when one is replaced.
pub async fn known_devices(state: &AppState) -> CoreResult<Arc<KnownDevices>> {
    let reads = state
        .db
        .read(|c| store::snapshot_reads(c).map_err(crate::error::CoreError::from))
        .await?;
    if let Ok(k) = state.unifi.known.lock()
        && k.reads == reads
    {
        return Ok(k.clone());
    }
    let known = Arc::new(KnownDevices::of(&inputs(state).await?.snapshots));
    if let Ok(mut k) = state.unifi.known.lock() {
        *k = known.clone();
    }
    Ok(known)
}

/// The edge's render inputs from the integration: its lease and assignment, and its controller.
pub fn edge_inputs(
    inputs: &Inputs,
    model: &Model,
    def: &EdgeDef,
) -> (Option<Arc<Issued>>, Option<ControllerConfig>) {
    let issued = issue(inputs, model, def).map(Arc::new);
    let controller = inputs.controller(&def.id).map(|c| controller_config(c, model));
    (issued, controller)
}

/// `def`'s right to write to its controller in force (`requests.controller_authority`); `None`
/// for an edge without one yet, while a multi-site refusal holds, and until a read at a new address has
/// shown the same console.
pub fn authority(inputs: &Inputs, def: &EdgeDef) -> Option<picket_api::unifi::ControllerAuthority> {
    let c = inputs.controller(&def.id)?;
    if !c.writable() {
        return None;
    }
    Some(picket_api::unifi::ControllerAuthority {
        generation: c.generation.clone(),
        url: c.url.clone(),
    })
}

/// Keeps `issued` as `edge`'s current assignment (`unifi_assignments`, `unifi_edge_state`), before
/// any manifest names it, or that it has none.
pub async fn keep_issued(state: &AppState, edge: &str, issued: Option<&Issued>) -> CoreResult<()> {
    let key = issued
        .map(|i| (i.lease.id.clone(), i.read_id.clone()))
        .unwrap_or_default();
    if state.unifi.kept.lock().is_ok_and(|k| k.get(edge) == Some(&key)) {
        return Ok(());
    }
    let (e, i) = (edge.to_owned(), issued.cloned());
    let now = state.clock.now_ts();
    state
        .db
        .write(move |c| match &i {
            Some(i) => store::keep_issued(c, &e, i, &now),
            None => Ok(store::keep_none(c, &e)?),
        })
        .await?;
    if let Ok(mut k) = state.unifi.kept.lock() {
        k.insert(edge.to_owned(), key);
    }
    Ok(())
}

/// The writes listed for `edge` (`requests.controller_writes`).
pub fn listed_writes(
    c: &rusqlite::Connection,
    edge: &str,
    now: Timestamp,
) -> rusqlite::Result<Vec<ControllerWrite>> {
    store::listed_writes(c, edge, now)
}

fn in_initial_snapshot_grace(c: &Controller, now: Timestamp) -> bool {
    crate::util::parse_ts(&c.updated_at).is_some_and(|u| {
        let elapsed = (now - u).as_secs();
        let grace = i64::try_from(INITIAL_SNAPSHOT_GRACE_S.min(c.max_age_s)).unwrap_or(i64::MAX);
        elapsed >= 0 && elapsed < grace
    })
}

fn snapshot_alert_for_edge(
    c: &Controller,
    edge_name: &str,
    raw_time: Option<&(Timestamp, u64)>,
    open: &[(String, bool)],
    now: Timestamp,
    just_stepped: bool,
    want: &mut BTreeSet<String>,
) -> Option<crate::alerts::RaiseSpec> {
    use crate::alerts::{RaiseSpec, Severity};
    let edge = &c.edge;
    // Give a newly configured or replaced controller a short window to deliver its first
    // complete read before alerting `unifi_snapshot_expired`, without auto-resolving an alert
    // that is already open (e.g. when editing a failing controller), or settling one resolved by
    // hand.
    let is_open = |key: &str| open.iter().any(|(k, _)| k == key);
    let keep_open = |want: &mut BTreeSet<String>| {
        for kind in ["unifi_snapshot_expired", "unifi_snapshot_stale"] {
            want.extend(Some(format!("{kind}:{edge}")).filter(|key| is_open(key)));
        }
    };
    if raw_time.is_none() && in_initial_snapshot_grace(c, now) {
        keep_open(want);
        return None;
    }
    // A snapshot dated ahead of core can't be aged: expired alike.
    let time = raw_time.filter(|(o, _)| o.as_second() <= now.as_second().saturating_add(MAX_SKEW_S));
    let observed = time.map(|t| t.0);
    let age = observed.map(|o| u64::try_from((now - o).as_secs()).unwrap_or(0));
    let expired = time.is_none_or(|(_, max_age)| age.is_none_or(|a| a >= c.max_age_s.min(*max_age)));
    let stale = age.is_none_or(|a| a >= u64::from(c.refresh_s).saturating_mul(STALE_REFRESHES));
    let (kind, severity, title) = if expired {
        (
            "unifi_snapshot_expired",
            Severity::Critical,
            format!(
                "Edge {edge_name}: no complete UniFi controller read within the maximum age; it refuses DNS"
            ),
        )
    } else if stale {
        (
            "unifi_snapshot_stale",
            Severity::Warning,
            format!("Edge {edge_name}: UniFi controller reconciliation has stopped"),
        )
    } else {
        return None;
    };
    let key = format!("{kind}:{edge}");
    // Core's clock may be ahead for a moment, and every read look old. An edge that does refuse DNS
    // says so itself. One resolved by hand isn't open.
    if just_stepped && !open.iter().any(|(k, open)| *open && *k == key) {
        keep_open(want);
        return None;
    }
    want.insert(key.clone());
    let observed_s = observed.map(|o| crate::util::ts(&o));
    let detail = serde_json::json!({"edge": edge, "observed_at": observed_s, "max_age_s": c.max_age_s});
    Some(RaiseSpec::new(kind, severity, key, title, detail).edge(edge))
}

/// The alert for a UniFi Network application older than this release supports. A version that can't be read
/// raises none: a read that fails has an alert of its own.
fn version_alert(edge: &str, edge_name: &str, version: Option<&str>) -> Option<crate::alerts::RaiseSpec> {
    let have = crate::settings::parse_firmware_version(version?)?;
    let min = crate::settings::min_network_version()?;
    if have >= crate::settings::parse_firmware_version(&min)? {
        return None;
    }
    let version = version.unwrap_or_default();
    let spec = crate::alerts::RaiseSpec::new(
        "unifi_version_unsupported",
        crate::alerts::Severity::Warning,
        format!("unifi_version_unsupported:{edge}"),
        format!("Edge {edge_name}: UniFi Network {version} is older than Picket supports ({min} or later)"),
        serde_json::json!({
            "edge": edge, "version": version, "min": min,
            "steps": "Update the Network application in UniFi's Control Plane. A factory reset of the gateway \
                      brings back the older version it came with. Behind picket-unifi-guard UniFi offers no \
                      update: see \"Supported versions\" in docs/unifi-controller.md.",
        }),
    );
    Some(spec.edge(edge))
}

/// One round of the integration's checks (from the edge watcher): Picket's groups and tags are
/// reconciled ([`objects`]), and its alerts raised and resolved: `unifi_snapshot_stale` and
/// `unifi_snapshot_expired`, `unifi_profiles_lost` and `unifi_version_unsupported` per edge, and
/// `unifi_profile_object`.
///
/// Waits for clock synchronisation and rechecks snapshot times inside the transaction that raises
/// or resolves alerts so a concurrent read or unsynced clock cannot raise a false critical alert.
pub async fn watch(state: &AppState, model: &Model) -> CoreResult<()> {
    use crate::alerts::Changes;
    if !state.clock.synced() {
        return Ok(());
    }
    let object_alerts = objects::reconcile(state, model, &inputs(state).await?).await?;
    let edge_names: BTreeMap<String, String> = model
        .edges
        .iter()
        .map(|(id, e)| (id.clone(), e.name.clone()))
        .collect();
    let clock = state.clock.clone();
    let alerts = state.alerts.clone();
    let ch = state
        .db
        .write(move |db| {
            if !clock.synced() {
                return Ok::<_, crate::error::CoreError>(Changes::default());
            }
            let tx = db.transaction()?;
            let controllers = store::controllers(&tx)?;
            let times = store::site_times(&tx)?;
            let open = store::open_alerts(&tx)?;
            let (now, just_stepped) = (clock.now(), clock.just_stepped());
            let mut ch = Changes::default();
            let mut want: BTreeSet<String> = BTreeSet::new();
            for c in controllers.iter().filter(|c| edge_names.contains_key(&c.edge)) {
                let edge_name = edge_names.get(&c.edge).map_or(c.edge.as_str(), String::as_str);
                let time = times.get(&c.edge);
                if let Some(spec) =
                    snapshot_alert_for_edge(c, edge_name, time, &open, now, just_stepped, &mut want)
                {
                    alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                }
                let version = store::snapshot_version(&tx, &c.edge)?;
                let more = [
                    lost::alert(&tx, c, edge_name)?,
                    version_alert(&c.edge, edge_name, version.as_deref()),
                ];
                for spec in more.into_iter().flatten() {
                    want.insert(spec.dedupe_key.clone());
                    alerts.raise_or_refresh_in(&tx, &spec, &mut ch)?;
                }
            }
            // Open alerts come first, so new ones only take the room they leave. Failed changes have
            // room of their own, as untracked objects may stay for good. A problem without room is
            // wanted all the same: what is known of it doesn't end.
            let is_open: BTreeSet<&str> = open.iter().filter(|(_, o)| *o).map(|(k, _)| k.as_str()).collect();
            let (held, new): (Vec<_>, Vec<_>) = object_alerts
                .iter()
                .partition(|p| is_open.contains(p.alert.dedupe_key.as_str()));
            let mut raised: BTreeMap<(Option<&str>, bool), usize> = BTreeMap::new();
            for p in held.into_iter().chain(new) {
                let spec = &p.alert;
                if !want.insert(spec.dedupe_key.clone()) {
                    continue;
                }
                let n = raised
                    .entry((spec.edge_id.as_deref(), p.failed_change))
                    .or_default();
                if *n < objects::MAX_ALERTS || is_open.contains(spec.dedupe_key.as_str()) {
                    *n += 1;
                    alerts.raise_or_refresh_in(&tx, spec, &mut ch)?;
                }
            }
            let cleared = serde_json::json!({"cleared": crate::util::ts(&now)});
            // One resolved by hand settles too: nothing calls for it any more.
            for (key, _) in open.iter().filter(|(k, _)| !want.contains(k)) {
                alerts.resolve_in(&tx, key, Some(&cleared), &mut ch)?;
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok(ch)
        })
        .await?;
    state.alerts.announce(ch);
    Ok(())
}

#[cfg(test)]
mod tests;
