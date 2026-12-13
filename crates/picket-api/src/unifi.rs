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
/// its site and its bindings. Its id is the BLAKE3 of its canonical bytes: a query record names
/// it, and core keeps it for replay. It carries no freshness: the lease does.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Assignment {
    pub site: String,
    /// The read it was built from.
    pub read_id: String,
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
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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
            serde_json::from_str(r#"{"create_group":{"kind":"device_tag","name":"Picket:Profile:kids"}}"#).unwrap();
        assert_eq!(
            c,
            WriteOp::CreateGroup {
                kind: GroupKind::DeviceTag,
                name: profile_object_name("kids")
            }
        );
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
