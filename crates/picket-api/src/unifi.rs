//! The UniFi integration (#729): what the designated edge reads from the controller and sends to
//! core ([`Inventory`]), the assignment core issues each integrated edge ([`Assignment`] with its
//! [`AssignmentLease`]), and the controller writes core asks the designated edge to make
//! ([`ControllerWrite`], answered by [`WriteResult`]).
//!
//! Ownership: UniFi owns membership, names and network boundaries; Picket owns the profile each
//! network, client group and device tag maps to (core's bindings) and the DNS decision. Only the
//! designated edge talks to the controller; nothing on the DNS path does.
//!
//! An assignment is complete or it isn't used: core builds one only from a complete controller
//! read, and an edge applies it whole. Its lease ends `max_age` after that read
//! ([`AssignmentLease::expires_at`]); an edge refuses integrated access once it ends or when it
//! can't tell (an unsynchronised clock), never falling back to broader permissions.

use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// Prefix of the name of a client group or device tag Picket creates for a profile:
/// `Picket:Profile:<profile id>`. The name is a label only: bindings hold the object's id, and an
/// existing object, whatever its name, maps only once an operator binds it.
pub const PROFILE_OBJECT_PREFIX: &str = "Picket:Profile:";

/// The name Picket gives a group or tag it creates for `profile`.
pub fn profile_object_name(profile: &str) -> String {
    format!("{PROFILE_OBJECT_PREFIX}{profile}")
}

/// Most sites one inventory carries.
pub const MAX_SITES: usize = 32;
/// Most networks per site.
pub const MAX_SITE_NETWORKS: usize = 256;
/// Most clients per site (active and known, including offline group members).
pub const MAX_SITE_CLIENTS: usize = 8192;
/// Most UniFi devices per site.
pub const MAX_SITE_DEVICES: usize = 1024;
/// Most client groups, and device tags, per site.
pub const MAX_SITE_GROUPS: usize = 512;
/// Most members read per group or tag.
pub const MAX_GROUP_MEMBERS: usize = 8192;
/// Most addresses per client or device.
pub const MAX_ADDRESSES: usize = 16;
/// Most subnets per network.
pub const MAX_SUBNETS: usize = 8;
/// Most bytes of a decoded inventory body core reads.
pub const MAX_INVENTORY_BYTES: usize = 32 << 20;
/// Most controller writes one manifest carries.
pub const MAX_CONTROLLER_WRITES: usize = 32;
/// Longest text field (names, aliases, hostnames, ids) kept from the controller.
pub const MAX_TEXT: usize = 128;

/// Shortest and longest assignment lifetime core accepts (`unifi_controller.max_age`).
pub const MIN_MAX_AGE_S: u64 = 15 * 60;
pub const MAX_MAX_AGE_S: u64 = 7 * 86_400;
/// Default assignment lifetime: a day without a complete controller read.
pub const DEFAULT_MAX_AGE_S: u64 = 86_400;
/// Default periodic reconciliation, also without any hint.
pub const DEFAULT_REFRESH_S: u32 = 300;
/// How soon a read is retried after one that left a client unresolved or failed.
pub const RETRY_S: u32 = 10;

// ---------------------------------------------------------------------------------------------
// The controller, as the designated edge reaches it (`EdgeConfig.unifi.controller`)

/// The controller the designated edge reads and writes. Rendered only into that edge's config, so
/// the API key's secret reaches only its envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ControllerConfig {
    /// `https://<host>[:port]`: the UniFi OS console; the Network application is under
    /// `/proxy/network`. HTTPS only.
    pub url: String,
    /// Always a `${secret:name}` reference to the API key.
    pub api_key: String,
    /// PEM certificates the controller's certificate chains to (a private CA), alone or beside
    /// Mozilla's with `mozilla_roots`. With neither this nor `pin_sha256`, the Mozilla roots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_store: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mozilla_roots: bool,
    /// Explicit trust in one certificate: the SHA-256 of the controller's leaf certificate (DER),
    /// 64 lowercase hex digits. A self-signed console certificate needs this or a trust store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_sha256: Option<String>,
    /// Picket may write to the controller (renames, memberships, groups it creates). Writes also
    /// need a key whose role permits them.
    pub writes: bool,
    /// Periodic reconciliation in seconds, whether or not a hint arrived.
    pub refresh_s: u32,
    /// The site ids to read (every integrated edge's site); empty reads none.
    pub sites: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Inventory: designated edge → core (`POST /v1/unifi/inventory`)

/// The role the controller grants the API key, read from the site list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    #[serde(rename = "readonly")]
    ReadOnly,
    #[default]
    Unknown,
}

/// What this controller and key support, found at the read (not assumed from a version).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Capabilities {
    /// Client groups (`network-members-groups`) read.
    pub groups: bool,
    /// Device tags (`rest/tag`) read.
    pub tags: bool,
    /// Devices report adoption state, so a pending device can be told from an adopted one.
    pub adoption: bool,
    /// The site port history timeline is readable.
    pub port_history: bool,
    /// The NAT rule endpoint is readable.
    pub nat: bool,
    /// The key's role on the sites read.
    pub role: Role,
    /// Writes are enabled in Picket and the role permits them.
    pub writes: bool,
}

/// Why a controller read or write failed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ControllerError {
    /// `unreachable`, `timeout`, `tls_untrusted`, `unauthorized` (401), `forbidden` (403),
    /// `not_found`, `incompatible` (an endpoint answered something this release can't read),
    /// `truncated` (a list over its bound), `no_secret` (the API key isn't available),
    /// `writes_disabled`, `read_only`, `invalid`, `mismatch` (a write's read-back differs),
    /// `http_<status>`.
    pub code: String,
    /// Short text, never a secret.
    pub detail: String,
}

impl ControllerError {
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

/// One controller read.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Inventory {
    /// Random per read; compares for equality only.
    pub read_id: String,
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub started_at: Timestamp,
    /// When the last request of the read completed: the time the read describes.
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub observed_at: Timestamp,
    /// Every required list of every site in `sites` was read in full. Core builds assignments
    /// only from complete reads; an incomplete one updates status alone.
    pub complete: bool,
    /// The Network application's version, when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub capabilities: Capabilities,
    pub sites: Vec<SiteInventory>,
    /// Why the read is incomplete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
}

/// Core's answer to `POST /v1/unifi/inventory` (`200`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct InventoryAck {
    pub read_id: String,
    /// The sites whose snapshot the read replaced: none for an incomplete read, a read core
    /// already had, or sites whose snapshot is as new already.
    pub stored: Vec<String>,
}

/// One site's lists.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SiteInventory {
    /// The site's `_id` (stable).
    pub id: String,
    /// The site's short name (`default`): the path segment of its API.
    pub name: String,
    /// Its display name.
    pub desc: String,
    pub networks: Vec<Network>,
    pub clients: Vec<ClientInfo>,
    pub devices: Vec<DeviceInfo>,
    /// Client groups.
    pub groups: Vec<Group>,
    /// Device tags.
    pub tags: Vec<Group>,
}

/// A network (VLAN) of the site.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Network {
    pub id: String,
    pub name: String,
    /// `corporate`, `guest`, `vlan-only`, `remote-user-vpn`, `site-vpn`, `wan`, …
    pub purpose: String,
    pub vlan: Option<u16>,
    /// The network's gateway address with its prefix (`192.168.1.1/24`), IPv4 then IPv6.
    pub subnets: Vec<String>,
    pub enabled: bool,
}

/// Where a client was attached at the read, as the controller reported it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Uplink {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub switch_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ap_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub essid: Option<String>,
}

/// A client (active, or known and saved).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ClientInfo {
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    /// The alias an operator gave it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub ips: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    pub wired: bool,
    /// In the active list at the read.
    pub active: bool,
    /// Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// Ids of the client groups it is a member of (all of them, mapped or not).
    pub groups: Vec<String>,
    pub uplink: Uplink,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oui: Option<String>,
}

/// Whether a UniFi device is adopted, as the controller says. A vendor guess never makes one
/// adopted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Adoption {
    Adopted,
    Pending,
    #[default]
    Unknown,
}

/// A UniFi device (gateway, switch, access point).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DeviceInfo {
    pub mac: String,
    pub name: String,
    pub model: String,
    /// The controller's type: `ugw`, `udm`, `usw`, `uap`, …
    #[serde(rename = "type")]
    pub kind: String,
    pub adoption: Adoption,
    pub connected: bool,
    pub is_gateway: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    pub ips: Vec<IpAddr>,
    /// The device's uplink, for topology.
    pub uplink: Uplink,
}

/// A client group or a device tag: an id, a name and member MACs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Assignment: core → integrated edge (`assignments/<fp>/<id>.json`, leased by the manifest)

/// The complete assignment of one integrated edge, built by core from the last complete read of
/// its site and its bindings. Its id is the BLAKE3 of its canonical bytes ([`Assignment::id`]): a
/// query record names it, and core keeps it for replay. It carries no freshness, nor the read it
/// came from: the lease does, so a later read that changes nothing renews the lease and keeps the
/// id.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Assignment {
    pub site: String,
    /// Devices report adoption ([`Capabilities::adoption`]); without it an adopted-looking
    /// device's assignment is refused.
    pub adoption_known: bool,
    pub networks: Vec<NetworkAssignment>,
    /// Clients with at least one mapped group, by MAC, sorted.
    pub clients: Vec<ClientAssignment>,
    /// Every UniFi device of the site, by MAC, sorted.
    pub devices: Vec<DeviceAssignment>,
}

/// A network and its profiles. A network without a profile is blocked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NetworkAssignment {
    pub id: String,
    /// The gateway address and prefix of each subnet (`192.168.1.1/24`).
    pub subnets: Vec<String>,
    /// Remote-user VPN or site-to-site: its clients arrive routed.
    pub routed: bool,
    pub profile: Option<String>,
    /// Profiles a client of the network may name (DoH path, DoT name) beside `profile`.
    pub additional: Vec<String>,
}

/// A client's mapped groups.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ClientAssignment {
    pub mac: String,
    /// The distinct profiles its mapped groups give, sorted; unrelated groups are left out.
    pub profiles: Vec<String>,
    /// `$ctag` values: the policy tags of its mapped groups, sorted.
    pub ctags: Vec<String>,
}

/// A UniFi device's state and mapped tags.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DeviceAssignment {
    pub mac: String,
    pub adoption: Adoption,
    pub is_gateway: bool,
    /// The distinct profiles its mapped tags give, sorted.
    pub profiles: Vec<String>,
    pub ctags: Vec<String>,
}

/// The manifest's reference to an edge's assignment, with its lease. Ends `max_age` after the
/// read it was built from; a later complete read renews it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AssignmentLease {
    /// BLAKE3 of the assignment's canonical bytes.
    pub id: String,
    /// When the read it rests on completed, Unix seconds.
    pub observed_at: i64,
    /// When it may no longer grant access, Unix seconds.
    pub expires_at: i64,
}

// ---------------------------------------------------------------------------------------------
// Controller writes: core → designated edge (manifest requests), answered in `applied`

/// Client group or device tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    #[default]
    ClientGroup,
    DeviceTag,
}

/// One write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteOp {
    /// Set a client's alias (empty clears it).
    RenameClient { mac: String, name: String },
    /// Add the client to and remove it from client groups, leaving its other memberships.
    SetClientGroups {
        mac: String,
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    /// Add the device to and remove it from device tags, leaving its other tags.
    SetDeviceTags {
        mac: String,
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    /// Create an empty group or tag with this name (`Picket:Profile:<profile>`).
    CreateGroup { kind: GroupKind, name: String },
}

/// A write core asks the designated edge to make. The id is the idempotency key: the edge makes
/// each once and reports it in `applied.controller_writes` until the manifest drops it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerWrite {
    pub id: String,
    /// The site's `_id`.
    pub site: String,
    pub op: WriteOp,
}

/// How far a write got on the controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteState {
    /// The controller accepted it; the read-back didn't confirm it (yet).
    Accepted,
    /// The read-back shows it.
    Verified,
    #[default]
    Failed,
}

/// The edge's answer to one write.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WriteResult {
    pub state: WriteState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
    /// The id of a group or tag it created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Unix seconds.
    pub at: i64,
}

// ---------------------------------------------------------------------------------------------
// Topology: designated edge → core (`POST /v1/unifi/topology`)

/// Most events one topology batch carries.
pub const MAX_TOPOLOGY_EVENTS: usize = 16_384;
/// Most gaps one batch reports.
pub const MAX_TOPOLOGY_GAPS: usize = 64;
/// How far back the designated edge reads the controller's history: the usual query-log window.
/// A longer interruption leaves an explicit gap.
pub const TOPOLOGY_BACKFILL_MS: i64 = 72 * 3_600_000;
/// How far each history read reaches back before the last one it delivered, so an event the
/// controller recorded late is still read; core drops the repeats by key.
pub const TOPOLOGY_OVERLAP_MS: i64 = 10 * 60_000;
/// Events per history page, and most pages per site and read: past them the oldest part of the
/// interval is left as a `truncated` gap rather than read without bound.
pub const HISTORY_PAGE: usize = 1000;
pub const MAX_HISTORY_PAGES: usize = 8;
/// Two snapshots at most this far apart cover the time between them.
pub const SNAPSHOT_GAP_MS: i64 = 15 * 60_000;
/// Events this close to a query (either way) can't be ordered against it: clocks differ.
pub const CLOCK_TOLERANCE_MS: i64 = 5_000;
/// Most devices an event-time context lists as sharing a port.
pub const MAX_NEIGHBOURS: usize = 16;
/// Most uplink hops an event-time context follows.
pub const MAX_PARENTS: usize = 4;

/// What a topology event says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TopologyKind {
    /// Seen here by a controller read.
    #[default]
    Observed,
    /// The controller's history: it connected here.
    Connected,
    /// The controller's history: it roamed to this access point.
    Roamed,
    /// It left: the history says it disconnected, or a read no longer lists it as active.
    Disconnected,
}

impl TopologyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Connected => "connected",
            Self::Roamed => "roamed",
            Self::Disconnected => "disconnected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Observed, Self::Connected, Self::Roamed, Self::Disconnected]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// Where an event comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TopologySource {
    /// A complete controller read (its active clients and devices).
    #[default]
    Snapshot,
    /// The controller's event history (port and wireless connects, roams, disconnects).
    History,
}

impl TopologySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::History => "history",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Snapshot, Self::History]
            .into_iter()
            .find(|k| k.as_str() == s)
    }
}

/// One timestamped change of where a client or UniFi device is attached.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TopologyEvent {
    /// Unique within the site: `h:<controller event id>` for history, `s:<read id>:<mac>` for a
    /// snapshot. Core keeps an event once by key, so an overlapping or repeated read adds nothing.
    pub key: String,
    /// When, in Unix milliseconds: the controller's event time, or the read's `observed_at`.
    pub at_ms: i64,
    pub mac: String,
    pub kind: TopologyKind,
    pub source: TopologySource,
    /// A UniFi device (switch, access point, gateway), whose uplink is its parent.
    pub device: bool,
    /// The controller's name for it (alias, else hostname, else device name) at the time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wired: Option<bool>,
    pub uplink: Uplink,
    /// Its addresses at the time (a snapshot's; history events carry none).
    pub ips: Vec<IpAddr>,
    /// The controller's time is ahead of the edge's by more than [`CLOCK_TOLERANCE_MS`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub clock_ahead: bool,
}

/// A time core can't account for: no event there can be trusted to be complete.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TopologyGap {
    pub from_ms: i64,
    pub to_ms: i64,
    /// `truncated` (more history than [`MAX_HISTORY_PAGES`] pages), `unsupported` (the controller
    /// has no readable history), `failed` (the history read failed), `backfill_bound` (the edge
    /// was away longer than [`TOPOLOGY_BACKFILL_MS`]).
    pub reason: String,
}

/// One site's topology since the last batch core acknowledged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Topology {
    /// Random per batch; compares for equality only.
    pub batch_id: String,
    pub site: String,
    /// The complete read whose active lists this batch's snapshot events come from, and its
    /// time: every client and device the read listed is as its last event says. `None` for a
    /// history-only batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_read: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_ms: Option<i64>,
    /// The interval the history in this batch covers in full: every change the controller
    /// recorded in it is here, or was in an earlier batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_from_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_to_ms: Option<i64>,
    pub gaps: Vec<TopologyGap>,
    pub events: Vec<TopologyEvent>,
}

/// Core's answer to `POST /v1/unifi/topology` (`200`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TopologyAck {
    pub batch_id: String,
    /// Events stored now.
    pub stored: u32,
    /// Events core already had (by key) or that repeat the device's state.
    pub duplicates: u32,
}

impl Topology {
    /// Checks the batch against this release's bounds and formats. An error names the first
    /// problem.
    pub fn check(&self) -> Result<(), String> {
        if !is_object_id(&self.batch_id) {
            return Err("batch_id: not an id".into());
        }
        if !is_object_id(&self.site) {
            return Err("site: not a controller id".into());
        }
        if self.snapshot_read.is_some() != self.snapshot_ms.is_some() {
            return Err("snapshot_read and snapshot_ms go together".into());
        }
        if let Some(r) = &self.snapshot_read
            && !is_object_id(r)
        {
            return Err("snapshot_read: not an id".into());
        }
        match (self.history_from_ms, self.history_to_ms) {
            (Some(f), Some(t)) if f > t => return Err("history: from after to".into()),
            (Some(_), Some(_)) | (None, None) => {}
            _ => return Err("history_from_ms and history_to_ms go together".into()),
        }
        if self.gaps.len() > MAX_TOPOLOGY_GAPS {
            return Err(format!("gaps: over {MAX_TOPOLOGY_GAPS}"));
        }
        for g in &self.gaps {
            if g.from_ms > g.to_ms || g.reason.is_empty() || !is_object_id(&g.reason) {
                return Err("gap: an interval with a reason".into());
            }
        }
        if self.events.len() > MAX_TOPOLOGY_EVENTS {
            return Err(format!("events: over {MAX_TOPOLOGY_EVENTS}"));
        }
        let text = |s: &Option<String>| {
            s.as_deref()
                .is_none_or(|s| s.len() <= MAX_TEXT && !s.chars().any(char::is_control))
        };
        for e in &self.events {
            if e.key.is_empty() || e.key.len() > 2 * MAX_TEXT || e.key.chars().any(char::is_control) {
                return Err("event.key: 1 to 256 bytes without control characters".into());
            }
            if !is_mac(&e.mac) {
                return Err(format!("event.mac: {:?} is not a lowercase MAC", e.mac));
            }
            if e.at_ms <= 0 {
                return Err("event.at_ms: not a time".into());
            }
            if !text(&e.name) || !text(&e.uplink.essid) {
                return Err(format!("event text: at most {MAX_TEXT} bytes"));
            }
            if e.network.as_deref().is_some_and(|n| !is_object_id(n)) {
                return Err("event.network: not a controller id".into());
            }
            for m in [&e.uplink.switch_mac, &e.uplink.ap_mac].into_iter().flatten() {
                if !is_mac(m) {
                    return Err(format!("event uplink: {m:?} is not a lowercase MAC"));
                }
            }
            if e.ips.len() > MAX_ADDRESSES {
                return Err(format!("event.ips: over {MAX_ADDRESSES}"));
            }
        }
        Ok(())
    }
}

impl Assignment {
    /// The canonical bytes an edge fetches (`assignments/<fp>/<id>.json`) and core stores.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        crate::ids::canonical_json(&serde_json::to_value(self).unwrap_or_default())
    }

    /// BLAKE3 of the canonical bytes (64 hex).
    pub fn id(&self) -> String {
        crate::ids::object_id(&self.canonical_bytes())
    }

    pub fn network(&self, id: &str) -> Option<&NetworkAssignment> {
        self.networks.iter().find(|n| n.id == id)
    }

    pub fn client(&self, mac: &str) -> Option<&ClientAssignment> {
        self.clients
            .binary_search_by(|c| c.mac.as_str().cmp(mac))
            .ok()
            .map(|i| &self.clients[i])
    }

    pub fn device(&self, mac: &str) -> Option<&DeviceAssignment> {
        self.devices
            .binary_search_by(|d| d.mac.as_str().cmp(mac))
            .ok()
            .map(|i| &self.devices[i])
    }

    /// The one network whose subnets hold `addr` (a routed client's trusted mapping); `None` when
    /// none or several do.
    pub fn network_for_addr(&self, addr: IpAddr) -> Option<&NetworkAssignment> {
        let mut found = self
            .networks
            .iter()
            .filter(|n| n.subnets.iter().any(|s| subnet_contains(s, addr)));
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }
}

/// `addr/len` with the address and prefix length (`192.168.1.1/24`).
pub fn parse_subnet(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    let addr: IpAddr = a.parse().ok()?;
    let len: u8 = l.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((addr, len))
}

/// Whether the subnet `s` (`192.168.1.1/24`) holds `addr`. A malformed subnet holds nothing.
pub fn subnet_contains(s: &str, addr: IpAddr) -> bool {
    let Some((net, len)) = parse_subnet(s) else {
        return false;
    };
    match (net, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

impl Inventory {
    /// Checks the read against this release's bounds and formats: what the designated edge may
    /// send and core accepts. An error names the first problem.
    pub fn check(&self) -> Result<(), String> {
        fn text(what: &str, s: &str) -> Result<(), String> {
            if s.len() > MAX_TEXT || s.chars().any(char::is_control) {
                return Err(format!(
                    "{what}: at most {MAX_TEXT} bytes without control characters"
                ));
            }
            Ok(())
        }
        fn id(what: &str, s: &str) -> Result<(), String> {
            if !is_object_id(s) {
                return Err(format!("{what}: {s:?} is not a controller id"));
            }
            Ok(())
        }
        fn mac(what: &str, s: &str) -> Result<(), String> {
            if !is_mac(s) {
                return Err(format!("{what}: {s:?} is not a lowercase MAC"));
            }
            Ok(())
        }
        fn bound(what: &str, n: usize, max: usize) -> Result<(), String> {
            if n > max {
                return Err(format!("{what}: {n} entries, over {max}"));
            }
            Ok(())
        }
        id("read_id", &self.read_id)?;
        if self.observed_at < self.started_at {
            return Err("observed_at: before started_at".into());
        }
        if let Some(v) = &self.version {
            text("version", v)?;
        }
        if let Some(e) = &self.error {
            text("error.code", &e.code)?;
            if e.detail.len() > 1024 {
                return Err("error.detail: over 1024 bytes".into());
            }
        }
        bound("sites", self.sites.len(), MAX_SITES)?;
        let mut sites = std::collections::BTreeSet::new();
        for s in &self.sites {
            id("site.id", &s.id)?;
            if !sites.insert(s.id.as_str()) {
                return Err(format!("site {:?} is listed twice", s.id));
            }
            text("site.name", &s.name)?;
            text("site.desc", &s.desc)?;
            bound("networks", s.networks.len(), MAX_SITE_NETWORKS)?;
            bound("clients", s.clients.len(), MAX_SITE_CLIENTS)?;
            bound("devices", s.devices.len(), MAX_SITE_DEVICES)?;
            bound("groups", s.groups.len(), MAX_SITE_GROUPS)?;
            bound("tags", s.tags.len(), MAX_SITE_GROUPS)?;
            for n in &s.networks {
                id("network.id", &n.id)?;
                text("network.name", &n.name)?;
                text("network.purpose", &n.purpose)?;
                bound("network.subnets", n.subnets.len(), MAX_SUBNETS)?;
                if let Some(bad) = n.subnets.iter().find(|x| parse_subnet(x).is_none()) {
                    return Err(format!(
                        "network.subnets: {bad:?} is not an address with its prefix"
                    ));
                }
            }
            for c in &s.clients {
                mac("client.mac", &c.mac)?;
                for t in [&c.name, &c.hostname, &c.oui, &c.network_id, &c.uplink.essid] {
                    text("client text", t.as_deref().unwrap_or(""))?;
                }
                bound("client.ips", c.ips.len(), MAX_ADDRESSES)?;
                bound("client.groups", c.groups.len(), MAX_SITE_GROUPS)?;
                for g in &c.groups {
                    id("client.groups", g)?;
                }
            }
            for d in &s.devices {
                mac("device.mac", &d.mac)?;
                text("device.name", &d.name)?;
                text("device.model", &d.model)?;
                text("device.type", &d.kind)?;
                bound("device.ips", d.ips.len(), MAX_ADDRESSES)?;
            }
            for g in s.groups.iter().chain(&s.tags) {
                id("group.id", &g.id)?;
                text("group.name", &g.name)?;
                bound("group.members", g.members.len(), MAX_GROUP_MEMBERS)?;
                if let Some(m) = g.members.iter().find(|m| !is_mac(m)) {
                    return Err(format!("group.members: {m:?} is not a lowercase MAC"));
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Profile selection: the rules an integrated edge applies, and core previews, from an assignment

/// A query's source as an integrated edge resolved it from trusted local ingress. A stale
/// controller location or a listener address alone never resolves one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// No verified local identity yet (no neighbour entry on the ingress link, an address on two
    /// links, a loopback source): refused pending verification.
    Unresolved,
    /// A client on a local link, with its verified link-layer address. `network`: the
    /// assignment's network of the ingress link; `None` when the link is none of them.
    Local { network: Option<&'a str>, mac: &'a str },
    /// A routed (or VPN) client without a device match. `network`: the one network whose subnets
    /// hold its address ([`Assignment::network_for_addr`]); `None` when none or several do.
    Routed { network: Option<&'a str> },
}

/// The profile chosen and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub profile: String,
    pub selected: crate::logs::Selected,
}

/// What a source may use: its ordinary DNS (and unnamed encrypted DNS) profile, and the profiles
/// it may name in a DoH path or DoT name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    pub ordinary: Result<Choice, crate::logs::Refusal>,
    /// Sorted; `Ok` is never empty.
    pub named: Result<(Vec<String>, crate::logs::Selected), crate::logs::Refusal>,
}

impl Effective {
    fn refused(r: crate::logs::Refusal) -> Self {
        Self {
            ordinary: Err(r),
            named: Err(r),
        }
    }

    fn one(profile: &str, ordinary: crate::logs::Selected, named: crate::logs::Selected) -> Self {
        Self {
            ordinary: Ok(Choice {
                profile: profile.to_owned(),
                selected: ordinary,
            }),
            named: Ok((vec![profile.to_owned()], named)),
        }
    }
}

/// The selection rules (#729):
///
/// | Source | Ordinary DNS | Named DoH or DoT |
/// |---|---|---|
/// | unresolved identity | refused | refused |
/// | adopted UniFi device (the gateway too) | its sole tag profile, or refused | only that profile |
/// | pending adoption, unknown adoption, conflicting tags | refused | refused |
/// | unknown network | refused | refused |
/// | client with one mapped group profile | that profile | only that profile |
/// | client with several | the network's if among them, else refused | only the group profiles |
/// | client without mapped groups, routed client | the network's, or refused | the network's and its additional ones |
///
/// Unresolved sources are refused before anything else, and UniFi devices are matched before
/// client rules apply. Unrelated memberships never reach an assignment, so they can't change the
/// result.
pub fn effective(a: &Assignment, source: Source<'_>) -> Effective {
    use crate::logs::{Refusal as R, Selected as S};
    let network = |id: Option<&str>| id.and_then(|i| a.network(i));
    let by_network = |n: &NetworkAssignment, sel: S| match &n.profile {
        None => Effective::refused(R::NetworkUnassigned),
        Some(p) => {
            let mut named: Vec<String> = std::iter::once(p.clone())
                .chain(n.additional.iter().cloned())
                .collect();
            named.sort();
            named.dedup();
            Effective {
                ordinary: Ok(Choice {
                    profile: p.clone(),
                    selected: sel,
                }),
                named: Ok((named, S::NamedNetwork)),
            }
        }
    };
    match source {
        Source::Unresolved => Effective::refused(R::UnresolvedIdentity),
        Source::Routed { network: id } => match network(id) {
            Some(n) => by_network(n, S::RoutedNetwork),
            None => Effective::refused(R::UnknownNetwork),
        },
        Source::Local { network: id, mac } => {
            if let Some(d) = a.device(mac) {
                if !a.adoption_known || d.adoption == Adoption::Unknown {
                    return Effective::refused(R::AdoptionUnknown);
                }
                if d.adoption == Adoption::Pending {
                    return Effective::refused(R::PendingAdoption);
                }
                return match d.profiles.as_slice() {
                    [] => Effective::refused(R::DeviceUntagged),
                    [p] => Effective::one(p, S::DeviceTag, S::NamedTag),
                    _ => Effective::refused(R::TagConflict),
                };
            }
            let Some(n) = network(id) else {
                return Effective::refused(R::UnknownNetwork);
            };
            match a.client(mac).map(|c| c.profiles.as_slice()) {
                None | Some([]) => by_network(n, S::NetworkProfile),
                Some([p]) => Effective::one(p, S::GroupProfile, S::NamedGroup),
                Some(several) => Effective {
                    ordinary: match &n.profile {
                        Some(p) if several.contains(p) => Ok(Choice {
                            profile: p.clone(),
                            selected: S::GroupsIncludeNetwork,
                        }),
                        _ => Err(R::GroupConflict),
                    },
                    named: Ok((several.to_vec(), S::NamedGroup)),
                },
            }
        }
    }
}

/// The profile for one query: `named` is the profile a DoH path or DoT name asks for, `None` for
/// ordinary DNS and unnamed encrypted DNS. A refusal answers REFUSED (ordinary DNS, DoT) or HTTP
/// 403 (named DoH).
pub fn select(
    a: &Assignment,
    source: Source<'_>,
    named: Option<&str>,
) -> Result<Choice, crate::logs::Refusal> {
    let e = effective(a, source);
    match named {
        None => e.ordinary,
        Some(want) => {
            let (list, selected) = e.named?;
            if list.iter().any(|p| p == want) {
                Ok(Choice {
                    profile: want.to_owned(),
                    selected,
                })
            } else {
                Err(crate::logs::Refusal::NamedNotPermitted)
            }
        }
    }
}

/// Whether `s` is a lowercase colon MAC (`aa:bb:cc:dd:ee:ff`).
pub fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

/// Whether `s` is an id the controller could have issued: 1–64 of `A-Za-z0-9_-`.
pub fn is_object_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_ops_round_trip() {
        let w = ControllerWrite {
            id: "w-0123456789ab".into(),
            site: "5f00aa".into(),
            op: WriteOp::SetClientGroups {
                mac: "aa:bb:cc:dd:ee:01".into(),
                add: vec!["g1".into()],
                remove: vec![],
            },
        };
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["op"]["set_client_groups"]["add"][0], "g1", "{v}");
        let back: ControllerWrite = serde_json::from_value(v).unwrap();
        assert_eq!(back, w);
        let c: WriteOp =
            serde_json::from_str(r#"{"create_group":{"kind":"device_tag","name":"Picket:Profile:kids"}}"#)
                .unwrap();
        assert_eq!(
            c,
            WriteOp::CreateGroup {
                kind: GroupKind::DeviceTag,
                name: profile_object_name("kids")
            }
        );
    }

    fn assignment() -> Assignment {
        let net = |id: &str, subnet: &str, profile: Option<&str>, additional: &[&str]| NetworkAssignment {
            id: id.into(),
            subnets: vec![subnet.into()],
            routed: false,
            profile: profile.map(Into::into),
            additional: additional.iter().map(|s| (*s).into()).collect(),
        };
        let client = |mac: &str, profiles: &[&str]| ClientAssignment {
            mac: mac.into(),
            profiles: profiles.iter().map(|s| (*s).into()).collect(),
            ctags: vec![],
        };
        let device = |mac: &str, adoption: Adoption, profiles: &[&str]| DeviceAssignment {
            mac: mac.into(),
            adoption,
            is_gateway: false,
            profiles: profiles.iter().map(|s| (*s).into()).collect(),
            ctags: vec![],
        };
        Assignment {
            site: "s1".into(),
            adoption_known: true,
            networks: vec![
                net("lan", "192.168.1.1/24", Some("home"), &["kids", "home"]),
                net("iot", "192.168.20.1/24", None, &[]),
                net("vpn", "10.8.0.1/24", Some("adults"), &[]),
                net("overlap", "10.8.0.1/16", Some("home"), &[]),
            ],
            clients: vec![
                client("aa:00:00:00:00:01", &["kids"]),
                client("aa:00:00:00:00:02", &["adults", "home"]),
                client("aa:00:00:00:00:03", &["adults", "kids"]),
            ],
            devices: vec![
                device("dd:00:00:00:00:01", Adoption::Adopted, &["infra"]),
                device("dd:00:00:00:00:02", Adoption::Adopted, &["infra", "home"]),
                device("dd:00:00:00:00:03", Adoption::Adopted, &[]),
                device("dd:00:00:00:00:04", Adoption::Pending, &["infra"]),
                device("dd:00:00:00:00:05", Adoption::Unknown, &["infra"]),
            ],
        }
    }

    #[test]
    fn selection_follows_the_table() {
        use crate::logs::{Refusal as R, Selected as S};
        let a = assignment();
        let local = |network: &'static str, mac: &'static str| Source::Local {
            network: Some(network),
            mac,
        };
        let pick = |src, named| select(&a, src, named).map(|c| (c.profile, c.selected));
        // No mapped groups: the network's profile; named: it and its additional profiles.
        assert_eq!(
            pick(local("lan", "cc:00:00:00:00:09"), None),
            Ok(("home".into(), S::NetworkProfile))
        );
        assert_eq!(
            pick(local("lan", "cc:00:00:00:00:09"), Some("kids")),
            Ok(("kids".into(), S::NamedNetwork))
        );
        assert_eq!(
            pick(local("lan", "cc:00:00:00:00:09"), Some("adults")),
            Err(R::NamedNotPermitted)
        );
        // An unassigned network is blocked, named requests too.
        assert_eq!(
            pick(local("iot", "cc:00:00:00:00:09"), None),
            Err(R::NetworkUnassigned)
        );
        assert_eq!(
            pick(local("iot", "cc:00:00:00:00:09"), Some("home")),
            Err(R::NetworkUnassigned)
        );
        // One group profile, wherever the client is.
        assert_eq!(
            pick(local("iot", "aa:00:00:00:00:01"), None),
            Ok(("kids".into(), S::GroupProfile))
        );
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:01"), Some("home")),
            Err(R::NamedNotPermitted)
        );
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:01"), Some("kids")),
            Ok(("kids".into(), S::NamedGroup))
        );
        // Several: the network's when among them, else refused; named: only the group profiles.
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:02"), None),
            Ok(("home".into(), S::GroupsIncludeNetwork))
        );
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:03"), None),
            Err(R::GroupConflict)
        );
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:03"), Some("adults")),
            Ok(("adults".into(), S::NamedGroup))
        );
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:02"), Some("kids")),
            Err(R::NamedNotPermitted)
        );
        // UniFi devices come before client rules, on any network.
        assert_eq!(
            pick(local("iot", "dd:00:00:00:00:01"), None),
            Ok(("infra".into(), S::DeviceTag))
        );
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:01"), Some("home")),
            Err(R::NamedNotPermitted)
        );
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:01"), Some("infra")),
            Ok(("infra".into(), S::NamedTag))
        );
        assert_eq!(pick(local("lan", "dd:00:00:00:00:02"), None), Err(R::TagConflict));
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:03"), None),
            Err(R::DeviceUntagged)
        );
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:04"), Some("infra")),
            Err(R::PendingAdoption)
        );
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:05"), None),
            Err(R::AdoptionUnknown)
        );
        // Unknown network and unresolved identity refuse, before any group applies.
        assert_eq!(
            pick(local("guest", "cc:00:00:00:00:09"), None),
            Err(R::UnknownNetwork)
        );
        assert_eq!(pick(Source::Unresolved, None), Err(R::UnresolvedIdentity));
        assert_eq!(pick(Source::Unresolved, Some("home")), Err(R::UnresolvedIdentity));
        // Routed clients: the network that alone holds the address.
        let routed = |ip: &str| Source::Routed {
            network: a.network_for_addr(ip.parse().unwrap()).map(|n| n.id.as_str()),
        };
        assert_eq!(
            pick(routed("192.168.1.77"), None),
            Ok(("home".into(), S::RoutedNetwork))
        );
        assert_eq!(
            pick(routed("10.8.0.5"), None),
            Err(R::UnknownNetwork),
            "two networks hold it"
        );
        assert_eq!(pick(routed("172.16.0.1"), None), Err(R::UnknownNetwork));
        // Without adoption reports, every device is refused.
        let mut no_adoption = a.clone();
        no_adoption.adoption_known = false;
        assert_eq!(
            select(&no_adoption, local("lan", "dd:00:00:00:00:01"), None),
            Err(R::AdoptionUnknown)
        );
    }

    #[test]
    fn subnets() {
        assert!(subnet_contains(
            "192.168.1.1/24",
            "192.168.1.200".parse().unwrap()
        ));
        assert!(!subnet_contains("192.168.1.1/24", "192.168.2.1".parse().unwrap()));
        assert!(subnet_contains("fd00::1/64", "fd00::abcd".parse().unwrap()));
        assert!(subnet_contains("0.0.0.0/0", "8.8.8.8".parse().unwrap()));
        assert!(!subnet_contains("fd00::1/64", "192.168.1.1".parse().unwrap()));
        assert!(parse_subnet("192.168.1.1/33").is_none());
        assert!(parse_subnet("192.168.1.1").is_none());
    }

    #[test]
    fn inventory_bounds() {
        let mut i = Inventory {
            read_id: "r1".into(),
            complete: true,
            sites: vec![SiteInventory {
                id: "s1".into(),
                networks: vec![Network {
                    id: "n1".into(),
                    subnets: vec!["192.168.1.1/24".into()],
                    ..Network::default()
                }],
                groups: vec![Group {
                    id: "g1".into(),
                    name: "Picket:Profile:kids".into(),
                    members: vec!["aa:bb:cc:dd:ee:01".into()],
                }],
                ..SiteInventory::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(i.check(), Ok(()));
        i.sites[0].groups[0].members.push("AA:BB:CC:DD:EE:02".into());
        assert!(i.check().unwrap_err().contains("MAC"));
        i.sites[0].groups[0].members.pop();
        i.sites.push(i.sites[0].clone());
        assert!(i.check().unwrap_err().contains("twice"));
        i.sites.pop();
        i.sites[0].networks[0].subnets[0] = "nope".into();
        assert!(i.check().is_err());
    }

    #[test]
    fn assignment_id_is_its_content() {
        let a = assignment();
        let mut b = a.clone();
        assert_eq!(a.id(), b.id());
        b.clients[0].ctags.push("school".into());
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn macs_and_ids() {
        assert!(is_mac("aa:bb:cc:dd:ee:0f"));
        assert!(!is_mac("AA:bb:cc:dd:ee:0f"));
        assert!(!is_mac("aa-bb-cc-dd-ee-0f"));
        assert!(is_object_id("5f2b8c0e1d"));
        assert!(!is_object_id("a/b"));
        assert!(!is_object_id(""));
    }

    #[test]
    fn inventory_parses_with_defaults() {
        let i: Inventory = serde_json::from_str(
            r#"{"read_id":"r1","started_at":"2026-12-13T10:00:00.000000Z","observed_at":"2026-12-13T10:00:01.000000Z",
                "complete":true,"sites":[{"id":"s1","name":"default","networks":[{"id":"n1","vlan":10}],
                "devices":[{"mac":"aa:bb:cc:dd:ee:01","type":"udm","adoption":"adopted"}]}],"future":1}"#,
        )
        .unwrap();
        assert!(i.complete);
        assert_eq!(i.sites[0].networks[0].vlan, Some(10));
        assert_eq!(i.sites[0].devices[0].adoption, Adoption::Adopted);
        assert_eq!(i.capabilities.role, Role::Unknown);
    }
}
