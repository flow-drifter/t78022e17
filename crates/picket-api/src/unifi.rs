//! The UniFi integration (#729): what an edge reads from its own controller and sends
//! to core ([`Inventory`]), the assignment core issues it ([`Assignment`] with its
//! [`AssignmentLease`]), and the controller writes core asks it to make ([`ControllerWrite`],
//! answered by [`WriteResult`]).
//!
//! Each edge has its own controller, which has a single site (a UniFi gateway's
//! built-in Network application): a controller listing more than one site is refused
//! ([`MULTI_SITE`]).
//!
//! Ownership: UniFi owns membership, names and network boundaries; Picket owns the profile each
//! network maps to (core's bindings), the groups and tags it names for profiles ([`ObjectRole`]) and
//! the DNS decision. Only the
//! edge's controller worker talks to the controller; nothing on the DNS path does.
//!
//! An assignment is complete or it isn't used: core builds one only from a complete controller
//! read, and an edge applies it whole. Its lease ends `max_age` after that read
//! ([`AssignmentLease::expires_at`]); an edge refuses DNS once it ends or when it
//! can't tell (an unsynchronised clock), never falling back to broader permissions.

use std::collections::BTreeSet;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edge_limits::Shape;
use crate::time::Timestamp;

/// Reserved sentinel profile ID meaning "no ordinary/unnamed DNS default" (`Picket:Default:none`
/// on UniFi objects, or `profile: "none"` on a network's primary binding). Never a real profile ID
/// and never permitted as an `Allow` or `additional` profile.
pub const NONE_PROFILE: &str = "none";

/// What a client group or device tag of Picket's does for its members. Its whole meaning is its
/// name, the prefix and a profile's exact immutable id: `Picket:Default:kids` (or `Picket:Default:none`
/// to disable ordinary DNS while keeping explicit `Picket:Allow:<id>` permissions). Picket makes both
/// roles of both kinds for every profile on every controller, plus `Picket:Default:none`, and owns the
/// prefixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObjectRole {
    /// The member's default profile: plain DNS, unnamed DoH/DoT, and that profile by name (or
    /// `none` to refuse ordinary/unnamed DNS). Replaces a client's network's default and additional profiles.
    Profile,
    /// Also lets the member name the profile over DoH or DoT.
    Allow,
}

impl ObjectRole {
    pub const ALL: [Self; 2] = [Self::Profile, Self::Allow];

    pub fn prefix(self) -> &'static str {
        match self {
            Self::Profile => "Picket:Default:",
            Self::Allow => "Picket:Allow:",
        }
    }

    /// The name of `profile`'s group or tag.
    pub fn object_name(self, profile: &str) -> String {
        format!("{}{profile}", self.prefix())
    }

    /// The role `name` claims and the rest of it: a profile's id, when the object is Picket's.
    pub fn of(name: &str) -> Option<(Self, &str)> {
        Self::ALL
            .into_iter()
            .find_map(|r| name.strip_prefix(r.prefix()).map(|p| (r, p)))
    }
}

/// The names of the groups or tags that give `profile` and `allowed`.
pub fn access_names(profile: Option<&str>, allowed: &[String]) -> Vec<String> {
    let allow = allowed.iter().map(|p| ObjectRole::Allow.object_name(p));
    let own = profile.map(|p| ObjectRole::Profile.object_name(p));
    own.into_iter().chain(allow).collect()
}

/// Whether `list` gives `mac` exactly [`access_names`]: in one of each name, and in no other of
/// Picket's.
pub fn gives_access(list: &[Group], mac: &str, names: &[String]) -> bool {
    let mut held = list.iter().filter(|g| g.members.iter().any(|m| m == mac));
    let others = |g: &Group| ObjectRole::of(&g.name).is_some() && !names.contains(&g.name);
    names.iter().all(|n| held.clone().any(|g| &g.name == n)) && !held.any(others)
}

/// The `$ctag` value of every query `profile` answers: `picket_<profile>`, each `-` as `_`, since a
/// rule's tag takes only `a-z`, `0-9` and `_`. A profile id has no `_`, so no two profiles share one,
/// and the prefix keeps them apart from the tags published lists use (`device_phone`).
pub fn profile_ctag(profile: &str) -> String {
    format!("picket_{}", profile.replace('-', "_"))
}

/// The error code of a read of a controller that lists more than one site: only single-site
/// controllers are supported.
pub const MULTI_SITE: &str = "multi_site_unsupported";
/// The code of core's `503` to an upload it can't date, because its own clock isn't synchronised.
pub const CLOCK_UNSYNCED: &str = "clock_unsynced";
/// Most networks per site.
pub const MAX_SITE_NETWORKS: usize = 256;
/// Most clients per site (active and known, including offline group members).
pub const MAX_SITE_CLIENTS: usize = 8192;
/// Most UniFi devices per site.
pub const MAX_SITE_DEVICES: usize = 1024;
/// Most client groups, and device tags, per site: Picket's own two for each of the most profiles an
/// edge takes, and the administrator's.
pub const MAX_SITE_GROUPS: usize = 2 * crate::edge_limits::PROFILES + 512;
/// Most members read per group or tag.
pub const MAX_GROUP_MEMBERS: usize = 8192;
/// Most addresses per client or device.
pub const MAX_ADDRESSES: usize = 16;
/// Most subnets per network.
pub const MAX_SUBNETS: usize = 8;
/// Most networks of another site behind one tunnel, and behind all of a site's tunnels.
pub const MAX_TUNNEL_RANGES: usize = picket_helper_api::TUNNEL_NETS;
pub const MAX_SITE_TUNNEL_RANGES: usize = 1024;
/// Most bytes of a decoded inventory body core reads.
pub const MAX_INVENTORY_BYTES: usize = 32 << 20;
/// The JSON of an inventory. Nothing an edge reads from a controller comes near: the client groups and
/// the device tags it reads take at most 8 MiB each and so name at most 1.3 million MACs (a group's
/// members go once with the group and once with each client), and everything else of a site at its
/// bounds is under half a million values and some 33,000 objects. A read past it can't be cut to fit,
/// since a list with a part missing would take permissions away.
pub const INVENTORY_SHAPE: Shape = Shape {
    values: 2 << 20,
    objects: 40 << 10,
    depth: 16,
};
/// The JSON of a topology batch, or of a cleanup's list of NAT rules. A batch at every bound
/// [`Topology::check`] sets has some 575,000 values and 33,000 objects.
pub const TOPOLOGY_SHAPE: Shape = Shape {
    values: 640 << 10,
    ..INVENTORY_SHAPE
};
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
// The controller, as its edge reaches it (`EdgeConfig.unifi.controller`)

/// The controller an edge reads and writes. Rendered only into that edge's config, so
/// the API key's secret reaches only its envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ControllerConfig {
    /// The controller's generation: a new one each time the console, its key or its trust
    /// changes. Another address keeps it while core has yet to see which console answers there
    /// ([`ControllerAuthority::url`]). Opaque, compared for equality only. A read carries the generation
    /// it was made under ([`Inventory::generation`]) and a write the one it was asked under
    /// ([`ControllerWrite::generation`]): neither crosses into another.
    pub generation: String,
    /// `https://<host>[:port]`: the UniFi OS console; the Network application is under
    /// `/proxy/network`. HTTPS only.
    pub url: String,
    /// Always a `${secret:name}` reference to the API key.
    pub api_key: String,
    /// The revision of the API key's secret this config was made for. Secrets reach the edge
    /// apart from its config, so the edge uses the key only while the envelope it holds carries
    /// this revision: a key meant for a newer config is never sent to the controller an older
    /// one names (a config core holds back, or one the edge failed to activate). Empty: the key
    /// had no value when the config was made, and the edge uses none.
    pub api_key_revision: String,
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
    /// Periodic reconciliation in seconds, whether or not a hint arrived.
    pub refresh_s: u32,
}

// ---------------------------------------------------------------------------------------------
// Inventory: edge → core (`POST /v1/unifi/inventory`)

/// What this controller supports, found at the read (not assumed from a version).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Capabilities {
    /// Client groups (`network-members-groups`) read.
    pub groups: bool,
    /// Device tags (`device-tags`) read.
    pub tags: bool,
    /// Devices report adoption state, so a pending device can be told from an adopted one.
    pub adoption: bool,
    /// The site port history timeline is readable.
    pub port_history: bool,
    /// The NAT rule endpoint is readable.
    pub nat: bool,
}

/// Why a controller read or write failed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ControllerError {
    /// `unreachable`, `timeout`, `no_reply` (a write went out and no reply came: it may have
    /// been made), `tls_untrusted`, `unauthorized` (401), `forbidden` (403, or a
    /// key that can only read),
    /// `not_found`, `incompatible` (an endpoint answered something this release can't read),
    /// `truncated` (a list over its bound), `no_secret` (the API key isn't available),
    /// `multi_site_unsupported` (the controller lists more than one site),
    /// `not_granted`, `invalid`, `mismatch` (a write's read-back differs),
    /// `client_known` (a write for a client without a record found one),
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
    /// The controller generation the read was made under ([`ControllerConfig::generation`]).
    /// Core stores a read only under the generation in force when it arrives.
    pub generation: String,
    /// The address it was read at ([`ControllerConfig::url`]): core takes only a read of the address
    /// in force.
    pub url: String,
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub started_at: Timestamp,
    /// When the last request of the read completed: the time the read describes.
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub observed_at: Timestamp,
    /// Whether the reporting edge's wall clock was NTP-synchronised when the read started.
    /// When `false`, core timestamps the read with its own clock rather than trusting the edge's
    /// unsynchronised wall clock.
    pub clock_synced: bool,
    /// Every required list of the controller's site was read in full. Core builds assignments
    /// only from complete reads; an incomplete one updates status alone.
    pub complete: bool,
    /// The Network application's version, when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub capabilities: Capabilities,
    /// The controller's one site; set in every complete read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<SiteInventory>,
    /// Why the read is incomplete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControllerError>,
}

/// Core's answer to `POST /v1/unifi/inventory` (`200`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct InventoryAck {
    pub read_id: String,
    /// The read replaced the edge's snapshot: not for an incomplete read, a read core already
    /// had, or when the snapshot is as new already.
    pub stored: bool,
    /// Why core can't tell whose console a complete read is of: it counts as incomplete then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unclear: Option<ControllerError>,
    /// The pictures core would like from the console, at most [`MAX_WANTED_PICTURES`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pictures: Vec<WantedPicture>,
}

/// Most pictures core asks for at once.
pub const MAX_WANTED_PICTURES: usize = 20;
/// Most bytes of a picture.
pub const MAX_PICTURE_BYTES: usize = 96 << 10;

/// A picture core has none of, or wants checked again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WantedPicture {
    /// The device model it is of.
    pub model: String,
    /// The one core has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<PictureVersion>,
}

/// Which picture it is on the console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PictureVersion {
    /// The console's file, whose name changes with the picture.
    pub file: String,
    pub etag: String,
}

/// What the edge found of the pictures core asked for (`POST /v1/unifi/pictures`). One the edge
/// couldn't ask the console for is left out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Pictures {
    /// The controller generation they were asked for and fetched under.
    pub generation: String,
    pub pictures: Vec<PictureReport>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PictureReport {
    /// [`WantedPicture::model`]
    pub model: String,
    pub found: FoundPicture,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FoundPicture {
    Png {
        version: PictureVersion,
        /// Base64.
        data: String,
    },
    /// The one core has is still the console's.
    Unchanged,
    /// The console has none.
    None,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One site's lists.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SiteInventory {
    /// The id Picket keeps for the site: its `_id`, or the one it had before UniFi gave it a new one.
    pub id: String,
    /// The site's `_id` now. When it changes, core wants the recorded gateway connected.
    pub current_id: String,
    /// The site's short name (`default`): the path segment of its API.
    pub name: String,
    /// Its display name.
    pub desc: String,
    pub networks: Vec<Network>,
    /// Every active client and every member of a client group, and of the others the ones seen last,
    /// up to [`MAX_SITE_CLIENTS`].
    pub clients: Vec<ClientInfo>,
    /// How many more clients UniFi has: offline, and in no client group. A client that isn't listed
    /// may be one of them, so its absence never says that UniFi doesn't know it.
    #[serde(skip_serializing_if = "is_zero")]
    pub clients_left_out: u32,
    pub devices: Vec<DeviceInfo>,
    /// Client groups.
    pub groups: Vec<Group>,
    /// Device tags.
    pub tags: Vec<Group>,
}

/// A VPN whose DNS Picket redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Vpn {
    /// The gateway's own WireGuard server: its peers are on an interface with the gateway's address.
    WireguardServer,
    /// A route-based IPsec tunnel to another site.
    IpsecSite,
}

/// Where the devices of another site come from: a tunnel's interface has no IPv4 address that would tell.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Tunnel {
    /// The tunnel's interface on the gateway (`vti64`).
    pub interface: String,
    /// The site's networks, as address and prefix.
    pub remote: Vec<String>,
}

impl Tunnel {
    /// The site's networks, as address and prefix length.
    pub fn ranges(&self) -> impl Iterator<Item = (IpAddr, u8)> {
        self.remote.iter().filter_map(|r| parse_subnet(r))
    }

    pub fn holds(&self, ip: IpAddr) -> bool {
        self.ranges().any(|r| overlap(r, (ip, 128)))
    }
}

/// A network (VLAN) of the site.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Network {
    pub id: String,
    pub name: String,
    /// `corporate`, `guest`, `vlan-only`, `remote-user-vpn`, `site-vpn`, `wan`, …
    pub purpose: String,
    /// Which VPN it is, if it is one whose DNS Picket redirects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<Vpn>,
    /// Of a route-based IPsec tunnel to another site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Tunnel>,
    pub vlan: Option<u16>,
    /// The network's gateway address with its prefix (`192.168.1.1/24`), IPv4 then IPv6.
    pub subnets: Vec<String>,
    /// The LAN receives a delegated IPv6 prefix. The serving edge must verify it on the link.
    pub ipv6_pd: bool,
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
    /// The switch port's label as the switch's port table named it at the read (an operator's
    /// name, else the controller's default); controller history events carry none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_name: Option<String>,
}

/// A client (active, or known and saved).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ClientInfo {
    /// The controller's `_id` of its record, which addresses its page; `None` when the controller
    /// gave none. Everything else keys by MAC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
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
    /// Only its groups list it: it is in neither the saved nor the active client list. Its groups
    /// still give it their profiles. `GET unifi/clients` leaves these out, so its schema does too.
    #[schemars(skip)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub group_only: bool,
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
    /// SHA-256 of the local thumbnail, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// The controller's `_id` of its record, which addresses its page; `None` when the controller
    /// gave none. Everything else keys by MAC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub mac: String,
    pub name: String,
    pub model: String,
    /// The controller's type: `ugw`, `udm`, `usw`, `uap`, …
    #[serde(rename = "type")]
    pub kind: String,
    pub adoption: Adoption,
    pub connected: bool,
    pub is_gateway: bool,
    /// CPU architecture reported by `stat/device` (e.g. `aarch64`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    pub ips: Vec<IpAddr>,
    /// The device's uplink, for topology.
    pub uplink: Uplink,
}

/// UniFi OS AP-mode models tested for automated `picket-unifi-guard` deployment.
/// Unsupported models are skipped by both Core and Edge.
pub const TESTED_AP_GUARD_MODELS: [&str; 1] = ["UX"];

/// Deterministic external-health report name for an AP guard keyed by its MAC address.
pub fn ap_guard_report_name(mac: &str) -> String {
    let compact: String = mac
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|b| (b as char).to_ascii_lowercase())
        .collect();
    format!("picket-unifi-guard-ap-{compact}")
}

/// Single source of truth for whether a UniFi device is an adopted, tested AP-mode UniFi OS
/// target for automated `picket-unifi-guard` deployment and updates. Offline adopted APs remain
/// included (with `connected = false` on `ApGuardTarget`) so edges keep their host-key pins,
/// certificates, and health reports across reboots or brief disconnects.
pub fn is_tested_ap_guard_device(d: &DeviceInfo) -> bool {
    d.adoption == Adoption::Adopted
        && !d.is_gateway
        && d.kind == "udm"
        && d.architecture.as_deref() == Some("aarch64")
        && TESTED_AP_GUARD_MODELS.contains(&d.model.as_str())
        && d.ips.iter().any(IpAddr::is_ipv4)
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
// Assignment: core → edge (`assignments/<fp>/<id>.json`, leased by the manifest)

/// The complete assignment of one edge, built by core from the last complete read of
/// its site and its bindings. Its id is the BLAKE3 of its canonical bytes ([`Assignment::id`]): a
/// query record names it, and core keeps it for replay. It carries no freshness, nor the read it
/// came from: the lease does, so a later read that changes nothing renews the lease and keeps the
/// id.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Assignment {
    pub site: String,
    /// The controller generation it was built under ([`ControllerConfig::generation`]): a new
    /// controller reusing the site and object ids still issues another id, so a record's
    /// assignment never names a revision of another controller.
    pub generation: String,
    /// Devices report adoption ([`Capabilities::adoption`]); without it an adopted-looking
    /// device's assignment is refused.
    pub adoption_known: bool,
    pub networks: Vec<NetworkAssignment>,
    /// Clients in at least one of Picket's groups, by MAC, sorted.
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
    /// The LAN receives a delegated IPv6 prefix. The serving edge must verify it on the link.
    pub ipv6_pd: bool,
    /// Remote-user VPN or site-to-site: its clients arrive routed.
    pub routed: bool,
    /// Another site's network: its clients come through this tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Tunnel>,
    /// With `tunnel`, the gateway's addresses its DNS can be redirected to, the preferred one first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_targets: Vec<IpAddr>,
    pub profile: Option<String>,
    /// Profiles a client of the network may name (DoH path, DoT name) beside `profile`.
    pub additional: Vec<String>,
}

/// What a client's Picket groups give it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ClientAssignment {
    pub mac: String,
    /// The profiles of its [`ObjectRole::Profile`] groups, sorted: one, unless someone put it in
    /// several.
    pub profiles: Vec<String>,
    /// The profiles of its [`ObjectRole::Allow`] groups, sorted.
    pub allowed: Vec<String>,
}

/// A UniFi device's state and what its Picket tags give it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DeviceAssignment {
    pub mac: String,
    pub adoption: Adoption,
    pub is_gateway: bool,
    /// As a client's, from its tags.
    pub profiles: Vec<String>,
    pub allowed: Vec<String>,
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
    /// The complete controller read this assignment was built from, so an edge in the same boot
    /// can verify freshness with `CLOCK_BOOTTIME` before NTP sync completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_id: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Controller writes: core → edge (manifest requests), answered in `applied`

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
    /// Set a UniFi device's name. Empty clears it, and the controller then shows its model's.
    RenameDevice { mac: String, name: String },
    /// Give a client or UniFi device these profiles through Picket's groups or tags: it is in those of
    /// them, and in no other that Picket's names claim. Its other memberships stay.
    SetProfiles {
        kind: GroupKind,
        mac: String,
        #[serde(default)]
        profile: Option<String>,
        /// The profiles it may name besides.
        #[serde(default)]
        allowed: Vec<String>,
    },
    /// Take a client the controller has no saved or active record of out of client group `group`,
    /// any group: a membership left behind (`client_known` once there is a record).
    RemoveMember { mac: String, group: String },
    /// Create an empty group or tag with this name, one of Picket's.
    CreateGroup { kind: GroupKind, name: String },
    /// Move the members of `from` into `keep`, then delete `from`: two groups or tags that both
    /// have this name.
    MergeGroups {
        kind: GroupKind,
        name: String,
        keep: String,
        from: String,
    },
    /// Delete the group or tag `id`, whatever its members, while it still has this name.
    DeleteGroup {
        kind: GroupKind,
        id: String,
        name: String,
    },
}

impl WriteOp {
    /// Whether `site` as read shows the effect of this write.
    pub fn confirmed_by(&self, site: &SiteInventory) -> bool {
        let list = |kind: GroupKind| match kind {
            GroupKind::ClientGroup => &site.groups,
            GroupKind::DeviceTag => &site.tags,
        };
        match self {
            Self::RenameClient { mac, name } => site
                .clients
                .iter()
                .any(|c| c.mac == *mac && c.name.as_deref().unwrap_or("") == name),
            // Without a name the controller lists its model's, so any name shows one cleared.
            Self::RenameDevice { mac, name } => site
                .devices
                .iter()
                .any(|d| d.mac == *mac && (name.is_empty() || d.name == *name)),
            Self::SetProfiles {
                kind,
                mac,
                profile,
                allowed,
            } => gives_access(list(*kind), mac, &access_names(profile.as_deref(), allowed)),
            Self::RemoveMember { mac, group } => !site
                .groups
                .iter()
                .any(|g| g.id == *group && g.members.contains(mac)),
            Self::CreateGroup { kind, name } => list(*kind).iter().any(|g| g.name == *name),
            Self::MergeGroups { kind, from: id, .. } | Self::DeleteGroup { kind, id, .. } => {
                !list(*kind).iter().any(|g| g.id == *id)
            }
        }
    }
}

/// What core lets an edge do to its controller now (`requests.controller_authority`).
/// It travels with the requests, apart from the config: a config core holds back, or one the
/// edge fails to activate, keeps the controller it names, but never the right to write to it.
/// The edge writes only while this names the generation and the address of the config it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerAuthority {
    /// The controller generation in force ([`ControllerConfig::generation`]).
    pub generation: String,
    /// The address the console was proven at ([`ControllerConfig::url`]): a generation outlives a
    /// change of only the address.
    pub url: String,
}

/// A write core asks an edge to make on its controller. The id is the idempotency key: the edge makes
/// each once and reports it in `applied.controller_writes` until the manifest drops it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerWrite {
    pub id: String,
    /// The controller generation it was asked under ([`ControllerConfig::generation`]): the edge
    /// makes it only with that controller.
    pub generation: String,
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
// Topology: edge → core (`POST /v1/unifi/topology`)

/// Most events one topology batch carries.
pub const MAX_TOPOLOGY_EVENTS: usize = 16_384;
/// Most gaps one batch reports.
pub const MAX_TOPOLOGY_GAPS: usize = 64;
/// How far back an edge reads the controller's history: the usual query-log window.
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
/// How long the controller's active lists can lag its history: a read within this time after a
/// port or connect event may still show the device's old place, or not show it yet.
pub const PORT_LAG_MS: i64 = 15 * 60_000;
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
    /// The controller's history: its event list (wireless connects, roams, disconnects) and
    /// wired port timeline (keys `p:…`).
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
    /// Unique within the site: `h:<controller event id>` for the event list, `p:<entry id>` (or
    /// one built from the entry) for the port timeline, `s:<read id>:<mac>` for a snapshot. Core keeps an event once by key, so an overlapping or repeated read adds nothing.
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
    /// `truncated` (more history than [`MAX_HISTORY_PAGES`] pages, or a port timeline window
    /// still full at its narrowest), `unsupported` (the controller has no readable event list),
    /// `forbidden` (its event list is refused), `ports_unsupported`, `ports_forbidden` or
    /// `ports_unrecognised` (its wired port timeline is missing, refused or in a format this
    /// release can't read), `failed` (the history read failed), `backfill_bound` (the edge was
    /// away longer than [`TOPOLOGY_BACKFILL_MS`]).
    pub reason: String,
}

/// One site's topology since the last batch core acknowledged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Topology {
    /// Random per batch; compares for equality only.
    pub batch_id: String,
    /// The controller generation the batch was read under ([`ControllerConfig::generation`]).
    /// Core stores a batch only under the generation in force when it arrives, and keeps each
    /// generation's history apart, so a new controller reusing site and MAC ids never joins
    /// another's.
    pub generation: String,
    pub site: String,
    /// The complete read whose active lists this batch's snapshot events come from, and its
    /// time: every client and device the read listed is as its last event says. `None` for a
    /// history-only batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_read: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_ms: Option<i64>,
    /// Every MAC the snapshot's read listed as an active client or connected device, sorted,
    /// on a full snapshot (after a restart, on changing controller generation or when the
    /// last full snapshot is an hour old). Core marks as disconnected at
    /// `snapshot_ms` each MAC it holds as connected that this list leaves out, except one whose
    /// last change is a history event within [`PORT_LAG_MS`] before the read, which the read may
    /// not show yet. `None` when the snapshot events are a diff (they carry the departures).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_macs: Option<Vec<String>>,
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
        if !is_object_id(&self.generation) {
            return Err("generation: not an id".into());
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
        if let Some(macs) = &self.snapshot_macs {
            if self.snapshot_ms.is_none() {
                return Err("snapshot_macs: only with a snapshot".into());
            }
            if macs.len() > MAX_TOPOLOGY_EVENTS {
                return Err(format!("snapshot_macs: over {MAX_TOPOLOGY_EVENTS}"));
            }
            if let Some(m) = macs.iter().find(|m| !is_mac(m)) {
                return Err(format!("snapshot_macs: {m:?} is not a lowercase MAC"));
            }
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
        self.check_events()
    }

    fn check_events(&self) -> Result<(), String> {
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
            if !text(&e.name) || !text(&e.uplink.essid) || !text(&e.uplink.port_name) {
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
    /// The networks with a tunnel, by index, whose interface another one names too or of whose ranges another
    /// network has addresses. Nothing tells whose a query is then, so these sites' DNS is refused.
    pub fn ambiguous_tunnels(&self) -> BTreeSet<usize> {
        let each = || self.networks.iter().enumerate();
        let behind = |n: &NetworkAssignment| n.tunnel.iter().flat_map(Tunnel::ranges).collect::<Vec<_>>();
        let tunnels: Vec<_> = each()
            .flat_map(|(i, n)| behind(n).into_iter().map(move |r| (i, r)))
            .collect();
        let own = each().flat_map(|(i, n)| n.subnets.iter().filter_map(move |s| Some((i, parse_subnet(s)?))));
        let held: Vec<_> = own.chain(tunnels.iter().copied()).collect();
        let interface = |i: usize| self.networks[i].tunnel.as_ref().map(|t| &t.interface);
        let shared = |i: usize, r| {
            let same = |&(o, h)| o != i && (overlap(r, h) || interface(o) == interface(i));
            held.iter().any(same)
        };
        tunnels
            .iter()
            .filter(|&&(i, r)| shared(i, r))
            .map(|&(i, _)| i)
            .collect()
    }

    /// Every real profile it names (excluding the reserved `none` sentinel), repeated as often as
    /// it names it.
    pub fn profiles(&self) -> impl Iterator<Item = &str> {
        self.networks
            .iter()
            .flat_map(|n| n.profile.iter().chain(&n.additional))
            .chain(
                self.clients
                    .iter()
                    .flat_map(|c| c.profiles.iter().chain(&c.allowed)),
            )
            .chain(
                self.devices
                    .iter()
                    .flat_map(|d| d.profiles.iter().chain(&d.allowed)),
            )
            .map(String::as_str)
            .filter(|p| *p != NONE_PROFILE)
    }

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

    /// The assignment's sole gateway row: none when it lists none or several.
    pub fn gateway(&self) -> Option<&DeviceAssignment> {
        let mut rows = self.devices.iter().filter(|d| d.is_gateway);
        let first = rows.next()?;
        rows.next().is_none().then_some(first)
    }
}

/// Whether two networks, each an address and its prefix length, have an address in common.
pub fn overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    let len = u32::from(a.1.min(b.1));
    match (a.0.to_canonical(), b.0.to_canonical()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => (x.to_bits() ^ y.to_bits()).leading_zeros() >= len,
        (IpAddr::V6(x), IpAddr::V6(y)) => (x.to_bits() ^ y.to_bits()).leading_zeros() >= len,
        _ => false,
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
fn unique<'a>(what: &str, ids: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for i in ids {
        if !seen.insert(i) {
            return Err(format!("{what} {i:?} is listed twice"));
        }
    }
    Ok(())
}
fn bound(what: &str, n: usize, max: usize) -> Result<(), String> {
    if n > max {
        return Err(format!("{what}: {n} entries, over {max}"));
    }
    Ok(())
}

/// Whether an inventory's JSON is within what core reads: [`MAX_INVENTORY_BYTES`] and
/// [`INVENTORY_SHAPE`]. Says which it is over.
pub fn inventory_fits(json: &[u8]) -> Result<(), String> {
    if json.len() > MAX_INVENTORY_BYTES {
        return Err(format!("{} bytes, over {MAX_INVENTORY_BYTES}", json.len()));
    }
    INVENTORY_SHAPE.check(json).map(|_| ()).map_err(|e| e.to_string())
}

impl Inventory {
    /// Checks the read against this release's bounds and formats: what an edge may
    /// send and core accepts. An error names the first problem.
    pub fn check(&self) -> Result<(), String> {
        id("read_id", &self.read_id)?;
        id("generation", &self.generation)?;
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
        if !self.complete && self.error.is_none() {
            return Err("error: an incomplete read says why".into());
        }
        if self.complete && self.site.is_none() {
            return Err("site: a complete read holds the controller's site".into());
        }
        if let Some(s) = &self.site {
            id("site.id", &s.id)?;
            self.check_site(s)?;
            check_members(s)?;
            check_memberships(s)?;
        }
        Ok(())
    }

    fn check_site(&self, s: &SiteInventory) -> Result<(), String> {
        text("site.name", &s.name)?;
        text("site.desc", &s.desc)?;
        bound("networks", s.networks.len(), MAX_SITE_NETWORKS)?;
        bound("clients", s.clients.len(), MAX_SITE_CLIENTS)?;
        bound("devices", s.devices.len(), MAX_SITE_DEVICES)?;
        bound("groups", s.groups.len(), MAX_SITE_GROUPS)?;
        bound("tags", s.tags.len(), MAX_SITE_GROUPS)?;
        // In a complete read, a list read without its capability must be empty: an absent
        // list is never read as one without members. (An incomplete read's capabilities
        // weren't all found; core keeps only its status.)
        if self.complete
            && !self.capabilities.groups
            && (!s.groups.is_empty() || s.clients.iter().any(|c| !c.groups.is_empty()))
        {
            return Err("groups: listed without the groups capability".into());
        }
        if self.complete && !self.capabilities.tags && !s.tags.is_empty() {
            return Err("tags: listed without the tags capability".into());
        }
        unique("network", s.networks.iter().map(|n| n.id.as_str()))?;
        unique("client", s.clients.iter().map(|c| c.mac.as_str()))?;
        unique("device", s.devices.iter().map(|d| d.mac.as_str()))?;
        unique("group", s.groups.iter().map(|g| g.id.as_str()))?;
        unique("tag", s.tags.iter().map(|g| g.id.as_str()))?;
        let ranges = s
            .networks
            .iter()
            .filter_map(|n| Some(n.tunnel.as_ref()?.remote.len()))
            .sum();
        bound("networks.tunnel.remote", ranges, MAX_SITE_TUNNEL_RANGES)?;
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
            if let Some(t) = &n.tunnel {
                text("network.tunnel.interface", &t.interface)?;
                bound("network.tunnel.remote", t.remote.len(), MAX_TUNNEL_RANGES)?;
                if t.ranges().count() != t.remote.len() {
                    return Err("network.tunnel.remote: not an address with its prefix".into());
                }
            }
        }
        Ok(())
    }
}

fn check_members(s: &SiteInventory) -> Result<(), String> {
    for c in &s.clients {
        mac("client.mac", &c.mac)?;
        for t in [
            &c.name,
            &c.hostname,
            &c.oui,
            &c.network_id,
            &c.uplink.essid,
            &c.uplink.port_name,
        ] {
            text("client text", t.as_deref().unwrap_or(""))?;
        }
        bound("client.ips", c.ips.len(), MAX_ADDRESSES)?;
        bound("client.groups", c.groups.len(), MAX_SITE_GROUPS)?;
        for g in &c.groups {
            id("client.groups", g)?;
        }
        if let Some(n) = &c.network_id {
            id("client.network_id", n)?;
        }
        if let Some(i) = &c.id {
            id("client.id", i)?;
        }
    }
    for d in &s.devices {
        mac("device.mac", &d.mac)?;
        if let Some(i) = &d.id {
            id("device.id", i)?;
        }
        text("device.name", &d.name)?;
        text("device.model", &d.model)?;
        text("device.type", &d.kind)?;
        text("device.port_name", d.uplink.port_name.as_deref().unwrap_or(""))?;
        bound("device.ips", d.ips.len(), MAX_ADDRESSES)?;
    }
    for g in s.groups.iter().chain(&s.tags) {
        id("group.id", &g.id)?;
        text("group.name", &g.name)?;
        bound("group.members", g.members.len(), MAX_GROUP_MEMBERS)?;
        if let Some(m) = g.members.iter().find(|m| !is_mac(m)) {
            return Err(format!("group.members: {m:?} is not a lowercase MAC"));
        }
        unique("group member", g.members.iter().map(String::as_str))?;
    }
    Ok(())
}

fn check_memberships(s: &SiteInventory) -> Result<(), String> {
    // A client's groups are exactly the groups that list it, and every member is a
    // client: the two sides of a membership agree, so neither can grant what the other
    // took away.
    let mut by_member: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for g in &s.groups {
        for m in &g.members {
            by_member.entry(m.as_str()).or_default().insert(g.id.as_str());
        }
    }
    let empty = BTreeSet::new();
    for c in &s.clients {
        let listed: std::collections::BTreeSet<&str> = c.groups.iter().map(String::as_str).collect();
        if listed.len() != c.groups.len() || &listed != by_member.get(c.mac.as_str()).unwrap_or(&empty) {
            return Err(format!(
                "client {:?}: its groups and the groups' members disagree",
                c.mac
            ));
        }
    }
    let clients: std::collections::BTreeSet<&str> = s.clients.iter().map(|c| c.mac.as_str()).collect();
    if let Some(m) = by_member.keys().find(|m| !clients.contains(*m)) {
        return Err(format!("group member {m:?} is not a client of the site"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Profile selection: the rules an edge applies, and core previews, from an assignment

/// A query's source as an edge resolved it from trusted local ingress. A stale
/// controller location or a listener address alone never resolves one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// No verified local identity yet (no neighbour entry on the ingress link, an address on two
    /// links, a loopback source): refused pending verification.
    Unresolved,
    /// A client on a local link, with its verified link-layer address. `network`: the
    /// assignment's network of the ingress link; `None` when the link is none of them.
    Local { network: Option<&'a str>, mac: &'a str },
    /// A routed (or VPN) client without a device match. `network`: the one routed network whose
    /// subnets hold its address; `None` when none or several do.
    Routed { network: Option<&'a str> },
}

/// Who a source is under one assignment, borrowed from it: what [`rights`] decides on. The edge
/// builds it from its own lookups on the query path, core from [`Source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who<'a> {
    /// Refused before any permission: no verified identity, or no one network.
    Refused(crate::logs::Refusal),
    /// A UniFi device, matched by its verified MAC (on any network).
    Device(&'a DeviceAssignment),
    /// A client on `network`; `groups` what its Picket groups give it, when it is in any.
    /// `routed`: a client without a link-layer identity, admitted only on a routed network.
    Client {
        network: &'a NetworkAssignment,
        groups: Option<&'a ClientAssignment>,
        routed: bool,
    },
}

/// The profiles a source may name in a DoH path or DoT name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named<'a> {
    /// Its network's profile and additional ones, for a client without a profile of its own.
    network: Option<(&'a str, &'a [String])>,
    /// Those of its own Profile and Allow groups or tags.
    own: [&'a [String]; 2],
    /// Why its own permit one ([`NamedGroup`](crate::logs::Selected::NamedGroup) or
    /// [`NamedTag`](crate::logs::Selected::NamedTag)).
    by: crate::logs::Selected,
}

impl<'a> Named<'a> {
    fn iter(&self) -> impl Iterator<Item = (&'a str, crate::logs::Selected)> {
        let by = self.by;
        self.network
            .into_iter()
            .flat_map(|(p, add)| std::iter::once(p).chain(add.iter().map(String::as_str)))
            .map(|p| (p, crate::logs::Selected::NamedNetwork))
            .chain(self.own.into_iter().flatten().map(move |p| (p.as_str(), by)))
            .filter(|(p, _)| *p != NONE_PROFILE)
    }

    /// `want` when it is one of them, with why.
    pub fn permits(&self, want: &str) -> Option<(&'a str, crate::logs::Selected)> {
        self.iter().find(|(p, _)| *p == want)
    }

    /// Every profile it permits, sorted and distinct (for previews; allocates).
    pub fn list(&self) -> Vec<String> {
        let set: std::collections::BTreeSet<&str> = self.iter().map(|(p, _)| p).collect();
        set.into_iter().map(str::to_owned).collect()
    }
}

/// What a source may use, borrowed from the assignment: its ordinary DNS (and unnamed encrypted
/// DNS) profile and the profiles it may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights<'a> {
    pub ordinary: Result<(&'a str, crate::logs::Selected), crate::logs::Refusal>,
    pub named: Result<Named<'a>, crate::logs::Refusal>,
}

impl<'a> Rights<'a> {
    fn refused(r: crate::logs::Refusal) -> Self {
        Self {
            ordinary: Err(r),
            named: Err(r),
        }
    }

    /// A known source's rights: it may name what its own groups or tags and its network give, and
    /// is refused as its ordinary DNS is when they give nothing.
    fn own(
        profiles: &'a [String],
        allowed: &'a [String],
        by: crate::logs::Selected,
        network: Option<(&'a str, &'a [String])>,
        ordinary: Result<(&'a str, crate::logs::Selected), crate::logs::Refusal>,
    ) -> Self {
        let named = Named {
            network,
            own: [profiles, allowed],
            by,
        };
        Self {
            ordinary,
            named: match (named.iter().next(), ordinary) {
                (None, Err(r)) => Err(r),
                _ => Ok(named),
            },
        }
    }

    /// The profile for one query: `named` the one a DoH path or DoT name asks for, `None` for
    /// ordinary DNS and unnamed encrypted DNS.
    pub fn choose(
        &self,
        named: Option<&str>,
    ) -> Result<(&'a str, crate::logs::Selected), crate::logs::Refusal> {
        match named {
            None => self.ordinary,
            Some(want) => self
                .named?
                .permits(want)
                .ok_or(crate::logs::Refusal::NamedNotPermitted),
        }
    }
}

/// The selection rules (#729), the one place they are written: the edge applies them on the
/// query path (nothing allocated) and core previews and replays them.
///
/// | Source | Ordinary DNS | Named DoH or DoT |
/// |---|---|---|
/// | unresolved identity, unknown network | refused | refused |
/// | pending or unknown adoption | refused | refused |
/// | adopted UniFi device, the gateway too | its Profile tag's, or refused | its Profile and Allow tags' |
/// | client with a Profile group | that profile | its Profile and Allow groups' |
/// | client without one | the network's, or refused | the network's and its additional ones, and its Allow groups' |
/// | several Profile groups or tags | refused | as above |
/// | routed client without a device match | a routed network's, as above; on another network refused | the same |
///
/// Unresolved sources are refused before anything else, and UniFi devices are matched before
/// client rules apply. Unrelated memberships never reach an assignment, so they can't change the
/// result. The gateway's row is for a query the gateway itself sent: a resolver there may
/// forward any LAN client's query, so a source is the gateway only once the edge has verified
/// its origin from the sending socket's owner (otherwise it refuses it as
/// [`Refusal::GatewayUnverified`](crate::logs::Refusal), or as `SharedResolver` when that owner
/// serves DNS itself).
pub fn rights<'a>(a: &Assignment, who: Who<'a>) -> Rights<'a> {
    use crate::logs::{Refusal as R, Selected as S};
    match who {
        Who::Refused(r) => Rights::refused(r),
        Who::Device(d) => {
            if !a.adoption_known || d.adoption == Adoption::Unknown {
                return Rights::refused(R::AdoptionUnknown);
            }
            if d.adoption == Adoption::Pending {
                return Rights::refused(R::PendingAdoption);
            }
            Rights::own(
                &d.profiles,
                &d.allowed,
                S::NamedTag,
                None,
                match d.profiles.as_slice() {
                    [] => Err(R::DeviceUntagged),
                    [p] if p == NONE_PROFILE => Err(R::DefaultNone),
                    [p] => Ok((p.as_str(), S::DeviceTag)),
                    _ => Err(R::TagConflict),
                },
            )
        }
        Who::Client {
            network: n, routed, ..
        } if routed && !n.routed => Rights::refused(R::UnresolvedIdentity),
        Who::Client {
            network: n,
            groups,
            routed,
        } => {
            let (profiles, allowed): (&[String], &[String]) =
                groups.map_or((&[], &[]), |g| (&g.profiles, &g.allowed));
            let (network, ordinary) = match (profiles, n.profile.as_deref()) {
                ([], None) => (None, Err(R::NetworkUnassigned)),
                ([], Some(p)) if p == NONE_PROFILE => {
                    (Some((p, n.additional.as_slice())), Err(R::DefaultNone))
                }
                ([], Some(p)) => {
                    let why = if routed {
                        S::RoutedNetwork
                    } else {
                        S::NetworkProfile
                    };
                    (Some((p, n.additional.as_slice())), Ok((p, why)))
                }
                ([p], _) if p == NONE_PROFILE => (None, Err(R::DefaultNone)),
                ([p], _) => (None, Ok((p.as_str(), S::GroupProfile))),
                _ => (None, Err(R::GroupConflict)),
            };
            Rights::own(profiles, allowed, S::NamedGroup, network, ordinary)
        }
    }
}

/// [`Who`] from core's view of a source.
pub fn who<'a>(a: &'a Assignment, source: Source<'_>) -> Who<'a> {
    use crate::logs::Refusal as R;
    match source {
        Source::Unresolved => Who::Refused(R::UnresolvedIdentity),
        Source::Routed { network } => match network.and_then(|i| a.network(i)) {
            Some(n) => Who::Client {
                network: n,
                groups: None,
                routed: true,
            },
            None => Who::Refused(R::UnknownNetwork),
        },
        Source::Local { network, mac } => {
            if let Some(d) = a.device(mac) {
                if d.is_gateway && a.gateway().is_none() {
                    return Who::Refused(R::GatewayUnverified);
                }
                return Who::Device(d);
            }
            match network.and_then(|i| a.network(i)) {
                Some(n) => Who::Client {
                    network: n,
                    groups: a.client(mac),
                    routed: false,
                },
                None => Who::Refused(R::UnknownNetwork),
            }
        }
    }
}

/// The profile chosen and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub profile: String,
    pub selected: crate::logs::Selected,
}

/// What a source may use, owned (core's previews): [`Rights`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    pub ordinary: Result<Choice, crate::logs::Refusal>,
    /// Sorted; `Ok` is never empty.
    pub named: Result<Vec<String>, crate::logs::Refusal>,
}

/// [`rights`] for `source`, owned.
pub fn effective(a: &Assignment, source: Source<'_>) -> Effective {
    let r = rights(a, who(a, source));
    Effective {
        ordinary: r.ordinary.map(|(p, selected)| Choice {
            profile: p.to_owned(),
            selected,
        }),
        named: r.named.map(|n| n.list()),
    }
}

/// The profile for one query ([`Rights::choose`]). A refusal answers REFUSED (ordinary DNS,
/// DoT) or HTTP 403 (named DoH).
pub fn select(
    a: &Assignment,
    source: Source<'_>,
    named: Option<&str>,
) -> Result<Choice, crate::logs::Refusal> {
    rights(a, who(a, source))
        .choose(named)
        .map(|(p, selected)| Choice {
            profile: p.to_owned(),
            selected,
        })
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

    fn topology() -> Topology {
        Topology {
            batch_id: "b1".into(),
            generation: "g1".into(),
            site: "5f00aa".into(),
            snapshot_read: Some("r1".into()),
            snapshot_ms: Some(2_000),
            snapshot_macs: Some(vec!["aa:bb:cc:dd:ee:01".into()]),
            history_from_ms: Some(1_000),
            history_to_ms: Some(1_000),
            gaps: vec![TopologyGap {
                from_ms: 500,
                to_ms: 500,
                reason: "failed".into(),
            }],
            events: vec![TopologyEvent {
                key: "h:1".into(),
                at_ms: 1,
                mac: "aa:bb:cc:dd:ee:01".into(),
                name: Some("n".repeat(MAX_TEXT)),
                network: Some("5f00bb".into()),
                uplink: Uplink {
                    switch_mac: Some("aa:bb:cc:dd:ee:02".into()),
                    ..Uplink::default()
                },
                ips: vec!["192.0.2.1".parse().unwrap(); MAX_ADDRESSES],
                ..TopologyEvent::default()
            }],
        }
    }

    /// Core stores what an edge reports only if every part of the batch is in bounds.
    #[test]
    fn a_topology_batch_is_checked_whole() {
        assert_eq!(topology().check(), Ok(()));
        let mut full = topology();
        full.events[0].key = "k".repeat(2 * MAX_TEXT);
        full.events = vec![full.events[0].clone(); MAX_TOPOLOGY_EVENTS];
        full.gaps = vec![full.gaps[0].clone(); MAX_TOPOLOGY_GAPS];
        full.snapshot_macs = Some(vec!["aa:bb:cc:dd:ee:01".into(); MAX_TOPOLOGY_EVENTS]);
        assert_eq!(full.check(), Ok(()));
        // Nothing `check` takes is over what core counts before it parses a batch.
        for e in &mut full.events {
            (e.clock_ahead, e.wired) = (true, Some(true));
            (e.name, e.network) = (Some("n".into()), Some("n".into()));
            e.uplink = Uplink {
                switch_mac: Some("aa:bb:cc:dd:ee:02".into()),
                port: Some(1),
                ap_mac: Some("aa:bb:cc:dd:ee:03".into()),
                essid: Some("e".into()),
                port_name: Some("p".into()),
            };
        }
        let json = serde_json::to_vec(&full).unwrap();
        let values = TOPOLOGY_SHAPE.check(&json).unwrap().values;
        assert!(values > 570_000, "{values}");
        assert!(json.len() <= MAX_INVENTORY_BYTES);
        let refused = |change: &dyn Fn(&mut Topology), says: &str| {
            let mut t = topology();
            change(&mut t);
            let e = t.check().expect_err(says);
            assert!(e.contains(says), "{e:?} should say {says:?}");
        };
        refused(&|t| t.batch_id = "a b".into(), "batch_id");
        refused(&|t| t.generation = "a b".into(), "generation");
        refused(&|t| t.site = "a b".into(), "site");
        refused(&|t| t.snapshot_read = Some("a b".into()), "snapshot_read");
        refused(&|t| t.snapshot_read = None, "go together");
        refused(
            &|t| (t.snapshot_read, t.snapshot_ms) = (None, None),
            "only with a snapshot",
        );
        refused(
            &|t| t.snapshot_macs = Some(vec!["AA:BB:CC:DD:EE:01".into()]),
            "snapshot_macs",
        );
        refused(
            &|t| t.snapshot_macs = Some(vec!["aa:bb:cc:dd:ee:01".into(); MAX_TOPOLOGY_EVENTS + 1]),
            "snapshot_macs: over",
        );
        refused(&|t| t.history_to_ms = Some(999), "from after to");
        refused(&|t| t.history_to_ms = None, "go together");
        refused(
            &|t| t.gaps = vec![t.gaps[0].clone(); MAX_TOPOLOGY_GAPS + 1],
            "gaps: over",
        );
        refused(&|t| t.gaps[0].to_ms = 499, "gap");
        refused(&|t| t.gaps[0].reason = String::new(), "gap");
        refused(&|t| t.gaps[0].reason = "a b".into(), "gap");
        refused(
            &|t| t.events = vec![t.events[0].clone(); MAX_TOPOLOGY_EVENTS + 1],
            "events: over",
        );
        refused(&|t| t.events[0].key = String::new(), "event.key");
        refused(&|t| t.events[0].key = "k".repeat(2 * MAX_TEXT + 1), "event.key");
        refused(&|t| t.events[0].key = "a\nb".into(), "event.key");
        refused(&|t| t.events[0].mac = "AA:BB:CC:DD:EE:01".into(), "event.mac");
        refused(&|t| t.events[0].at_ms = 0, "event.at_ms");
        refused(
            &|t| t.events[0].name = Some("n".repeat(MAX_TEXT + 1)),
            "event text",
        );
        refused(&|t| t.events[0].uplink.essid = Some("a\nb".into()), "event text");
        refused(
            &|t| t.events[0].uplink.port_name = Some("a\nb".into()),
            "event text",
        );
        refused(&|t| t.events[0].network = Some("a b".into()), "event.network");
        refused(
            &|t| t.events[0].uplink.switch_mac = Some("x".into()),
            "event uplink",
        );
        refused(&|t| t.events[0].uplink.ap_mac = Some("x".into()), "event uplink");
        refused(
            &|t| t.events[0].ips.push("192.0.2.2".parse().unwrap()),
            "event.ips",
        );
    }

    /// An edge whose config lacks any of these can't serve the assignment whole.
    #[test]
    fn an_assignment_names_the_profiles_it_allows_too() {
        let own = |p: &str, a: &str| (vec![p.to_owned()], vec![a.to_owned()]);
        let ((cp, ca), (dp, da)) = (own("kids", "guests"), own("infra", "iot"));
        let a = Assignment {
            clients: vec![ClientAssignment {
                profiles: cp,
                allowed: ca,
                ..ClientAssignment::default()
            }],
            devices: vec![DeviceAssignment {
                profiles: dp,
                allowed: da,
                ..DeviceAssignment::default()
            }],
            ..Assignment::default()
        };
        assert_eq!(
            a.profiles().collect::<Vec<_>>(),
            ["kids", "guests", "infra", "iot"]
        );
    }

    #[test]
    fn write_ops_round_trip() {
        let w = ControllerWrite {
            id: "w-0123456789ab".into(),
            generation: "g1".into(),
            site: "5f00aa".into(),
            op: WriteOp::SetProfiles {
                kind: GroupKind::ClientGroup,
                mac: "aa:bb:cc:dd:ee:01".into(),
                profile: Some("kids".into()),
                allowed: vec![],
            },
        };
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["op"]["set_profiles"]["profile"], "kids", "{v}");
        let back: ControllerWrite = serde_json::from_value(v).unwrap();
        assert_eq!(back, w);
        let c: WriteOp =
            serde_json::from_str(r#"{"create_group":{"kind":"device_tag","name":"Picket:Default:kids"}}"#)
                .unwrap();
        assert_eq!(
            c,
            WriteOp::CreateGroup {
                kind: GroupKind::DeviceTag,
                name: ObjectRole::Profile.object_name("kids")
            }
        );
    }

    fn assignment() -> Assignment {
        let net = |id: &str, subnet: &str, profile: Option<&str>, additional: &[&str]| NetworkAssignment {
            id: id.into(),
            subnets: vec![subnet.into()],
            ipv6_pd: false,
            routed: id != "lan" && id != "iot",
            profile: profile.map(Into::into),
            additional: additional.iter().map(|s| (*s).into()).collect(),
            ..Default::default()
        };
        let client = |mac: &str, profiles: &[&str]| ClientAssignment {
            mac: mac.into(),
            profiles: profiles.iter().map(|s| (*s).into()).collect(),
            allowed: vec![],
        };
        let device = |mac: &str, adoption: Adoption, profiles: &[&str]| DeviceAssignment {
            mac: mac.into(),
            adoption,
            is_gateway: false,
            profiles: profiles.iter().map(|s| (*s).into()).collect(),
            allowed: vec![],
        };
        Assignment {
            site: "s1".into(),
            generation: "g1".into(),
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
                ClientAssignment {
                    allowed: vec!["adults".into()],
                    ..client("aa:00:00:00:00:04", &["kids"])
                },
                ClientAssignment {
                    allowed: vec!["adults".into()],
                    ..client("aa:00:00:00:00:05", &[])
                },
            ],
            devices: vec![
                device("dd:00:00:00:00:01", Adoption::Adopted, &["infra"]),
                device("dd:00:00:00:00:02", Adoption::Adopted, &["infra", "home"]),
                device("dd:00:00:00:00:03", Adoption::Adopted, &[]),
                device("dd:00:00:00:00:04", Adoption::Pending, &["infra"]),
                device("dd:00:00:00:00:05", Adoption::Unknown, &["infra"]),
                DeviceAssignment {
                    is_gateway: true,
                    ..device("dd:00:00:00:00:06", Adoption::Adopted, &["infra"])
                },
                DeviceAssignment {
                    allowed: vec!["kids".into()],
                    ..device("dd:00:00:00:00:07", Adoption::Adopted, &["infra"])
                },
                DeviceAssignment {
                    allowed: vec!["kids".into()],
                    ..device("dd:00:00:00:00:08", Adoption::Adopted, &[])
                },
            ],
        }
    }

    /// `none` is no profile: ordinary DNS is refused, whether a network, a group or a tag says it.
    #[test]
    fn the_none_profile_refuses_ordinary_dns() {
        let mut a = assignment();
        a.networks[0].profile = Some(NONE_PROFILE.into());
        a.clients[0].profiles = vec![NONE_PROFILE.into()];
        a.devices[0].profiles = vec![NONE_PROFILE.into()];
        for mac in ["cc:00:00:00:00:09", "aa:00:00:00:00:01", "dd:00:00:00:00:01"] {
            let source = Source::Local {
                network: Some("lan"),
                mac,
            };
            assert_eq!(
                select(&a, source, None).map(|c| c.profile),
                Err(crate::logs::Refusal::DefaultNone),
                "{mac}"
            );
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
        // No Picket groups: the network's profile; named: it and its additional profiles.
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
        // Several Profile groups: plain DNS is refused, though one is the network's; named: only
        // theirs.
        assert_eq!(
            pick(local("lan", "aa:00:00:00:00:02"), None),
            Err(R::GroupConflict)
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
        // An Allow group adds a profile to name: to the client's own, or to its network's.
        let named = |src| effective(&a, src).named;
        let own = local("lan", "aa:00:00:00:00:04");
        assert_eq!(pick(own, None), Ok(("kids".into(), S::GroupProfile)));
        assert_eq!(pick(own, Some("adults")), Ok(("adults".into(), S::NamedGroup)));
        assert_eq!(named(own), Ok(vec!["adults".into(), "kids".into()]));
        let networks = local("lan", "aa:00:00:00:00:05");
        assert_eq!(pick(networks, None), Ok(("home".into(), S::NetworkProfile)));
        assert_eq!(
            pick(networks, Some("adults")),
            Ok(("adults".into(), S::NamedGroup))
        );
        assert_eq!(
            named(networks),
            Ok(vec!["adults".into(), "home".into(), "kids".into()])
        );
        // On a blocked network only what is allowed, and only by name.
        let blocked = local("iot", "aa:00:00:00:00:05");
        assert_eq!(pick(blocked, None), Err(R::NetworkUnassigned));
        assert_eq!(named(blocked), Ok(vec!["adults".into()]));
        // UniFi devices come before client rules, on any network, and follow the same rules but
        // for the network's profile.
        let device = local("lan", "dd:00:00:00:00:07");
        assert_eq!(pick(device, None), Ok(("infra".into(), S::DeviceTag)));
        assert_eq!(pick(device, Some("kids")), Ok(("kids".into(), S::NamedTag)));
        let untagged = local("lan", "dd:00:00:00:00:08");
        assert_eq!(pick(untagged, None), Err(R::DeviceUntagged));
        assert_eq!(named(untagged), Ok(vec!["kids".into()]));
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
        // Routed clients: the routed network the edge placed them on.
        assert_eq!(
            pick(
                Source::Routed {
                    network: Some("overlap")
                },
                None
            ),
            Ok(("home".into(), S::RoutedNetwork))
        );
        assert_eq!(
            pick(Source::Routed { network: None }, None),
            Err(R::UnknownNetwork),
            "no one routed network holds the address"
        );
        assert_eq!(
            pick(Source::Routed { network: Some("lan") }, None),
            Err(R::UnresolvedIdentity),
            "a LAN client needs its link-layer identity"
        );
        // The gateway, for a query it sent itself: its tag profile, like any device.
        assert_eq!(
            pick(local("lan", "dd:00:00:00:00:06"), Some("infra")),
            Ok(("infra".into(), S::NamedTag))
        );
        // Previews list what a named request may use.
        let e = effective(&a, local("lan", "cc:00:00:00:00:09"));
        assert_eq!(e.named, Ok(vec!["home".into(), "kids".into()]));
        let e = effective(&a, local("lan", "aa:00:00:00:00:03"));
        assert_eq!(e.ordinary, Err(R::GroupConflict));
        assert_eq!(e.named, Ok(vec!["adults".into(), "kids".into()]));
        // Without adoption reports, every device is refused.
        let mut no_adoption = a.clone();
        no_adoption.adoption_known = false;
        assert_eq!(
            select(&no_adoption, local("lan", "dd:00:00:00:00:01"), None),
            Err(R::AdoptionUnknown)
        );
    }

    #[test]
    fn networks_overlap_when_one_holds_the_other() {
        let net = |s: &str| parse_subnet(s).unwrap();
        for (a, b, want) in [
            ("10.50.0.0/16", "10.50.3.0/24", true),
            ("10.50.3.0/24", "10.48.0.0/12", true),
            ("10.50.0.0/16", "10.51.0.0/16", false),
            ("192.168.1.1/24", "192.168.1.200/32", true),
            ("192.168.1.0/25", "192.168.1.128/25", false),
            ("0.0.0.0/0", "203.0.113.0/24", true),
            ("fd00::/64", "fd00::5/128", true),
            ("::/0", "10.0.0.0/8", false),
        ] {
            assert_eq!(
                (overlap(net(a), net(b)), overlap(net(b), net(a))),
                (want, want),
                "{a} {b}"
            );
        }
        let t = Tunnel {
            interface: "vti64".into(),
            remote: vec!["203.0.113.0/24".into()],
        };
        assert!(t.holds("203.0.113.9".parse().unwrap()) && !t.holds("203.0.112.9".parse().unwrap()));
    }

    #[test]
    fn subnets() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(parse_subnet("192.168.1.1/24"), Some((ip("192.168.1.1"), 24)));
        assert_eq!(parse_subnet("0.0.0.0/0"), Some((ip("0.0.0.0"), 0)));
        assert_eq!(parse_subnet("fd00::1/64"), Some((ip("fd00::1"), 64)));
        assert_eq!(parse_subnet("::/128"), Some((ip("::"), 128)));
        assert!(parse_subnet("fd00::1/129").is_none());
        assert!(parse_subnet("192.168.1.1/33").is_none());
        assert!(parse_subnet("192.168.1.1").is_none());
    }

    #[test]
    fn inventory_bounds() {
        let mut i = Inventory {
            read_id: "r1".into(),
            generation: "gen1".into(),
            complete: true,
            capabilities: Capabilities {
                groups: true,
                ..Capabilities::default()
            },
            site: Some(SiteInventory {
                id: "s1".into(),
                networks: vec![Network {
                    id: "n1".into(),
                    subnets: vec!["192.168.1.1/24".into()],
                    ..Network::default()
                }],
                clients: vec![ClientInfo {
                    mac: "aa:bb:cc:dd:ee:01".into(),
                    groups: vec!["g1".into()],
                    ..ClientInfo::default()
                }],
                groups: vec![Group {
                    id: "g1".into(),
                    name: "Picket:Default:kids".into(),
                    members: vec!["aa:bb:cc:dd:ee:01".into()],
                }],
                ..SiteInventory::default()
            }),
            ..Inventory::default()
        };
        assert_eq!(i.check(), Ok(()));
        fn site(i: &mut Inventory) -> &mut SiteInventory {
            i.site.as_mut().unwrap()
        }
        // Both sides of a membership agree, or the read is refused: a stale side never adds
        // a membership the other removed.
        let mut stale = i.clone();
        site(&mut stale).groups[0].members.clear();
        assert!(
            stale.check().unwrap_err().contains("disagree"),
            "{:?}",
            stale.check()
        );
        let mut stale = i.clone();
        site(&mut stale).clients[0].groups.clear();
        assert!(stale.check().unwrap_err().contains("disagree"));
        let mut orphan = i.clone();
        site(&mut orphan).groups[0]
            .members
            .push("aa:bb:cc:dd:ee:09".into());
        assert!(orphan.check().is_err(), "a member that isn't a client");
        let mut dup = i.clone();
        let n = site(&mut dup).networks[0].clone();
        site(&mut dup).networks.push(n);
        assert!(dup.check().unwrap_err().contains("twice"));
        let mut dup = i.clone();
        let c = site(&mut dup).clients[0].clone();
        site(&mut dup).clients.push(c);
        assert!(dup.check().unwrap_err().contains("twice"));
        let mut no_groups = i.clone();
        no_groups.capabilities.groups = false;
        assert!(no_groups.check().unwrap_err().contains("capability"));
        let mut no_generation = i.clone();
        no_generation.generation.clear();
        assert!(no_generation.check().is_err());
        let mut silent = i.clone();
        silent.complete = false;
        assert!(silent.check().is_err(), "an incomplete read says why");
        let mut siteless = i.clone();
        siteless.site = None;
        assert!(siteless.check().is_err(), "a complete read holds the site");
        let refused = |change: &dyn Fn(&mut Inventory), says: &str| {
            let mut x = i.clone();
            change(&mut x);
            let e = x.check().expect_err(says);
            assert!(e.contains(says), "{e:?} should say {says:?}");
        };
        // Each side of a membership needs the capability it was read with.
        refused(
            &|x| {
                x.capabilities.groups = false;
                site(x).clients[0].groups.clear();
            },
            "capability",
        );
        refused(&|x| site(x).tags = vec![Group::default()], "capability");
        refused(&|x| site(x).clients[0].mac = "AA:BB:CC:DD:EE:01".into(), "MAC");
        refused(&|x| site(x).name = "n".repeat(MAX_TEXT + 1), "site.name");
        refused(&|x| site(x).desc = "a\nb".into(), "site.desc");
        refused(
            &|x| site(x).networks = vec![Network::default(); MAX_SITE_NETWORKS + 1],
            "networks",
        );
        let mut longest = i.clone();
        site(&mut longest).name = "n".repeat(MAX_TEXT);
        assert_eq!(longest.check(), Ok(()));
        site(&mut i).groups[0].members.push("AA:BB:CC:DD:EE:02".into());
        assert!(i.check().unwrap_err().contains("MAC"));
        site(&mut i).groups[0].members.pop();
        site(&mut i).networks[0].subnets[0] = "nope".into();
        assert!(i.check().is_err());
    }

    #[test]
    fn assignment_id_is_its_content() {
        let a = assignment();
        let mut b = a.clone();
        assert_eq!(a.id(), b.id());
        b.clients[0].profiles.push("school".into());
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn multiple_gateways_refuse_local_origin_selection() {
        let mut a = assignment();
        let gw1 = "dd:00:00:00:00:01";
        let gw2 = "dd:00:00:00:00:02";
        let sw = "dd:00:00:00:00:03";
        a.devices = vec![
            DeviceAssignment {
                mac: gw1.into(),
                adoption: Adoption::Adopted,
                is_gateway: true,
                profiles: vec!["infra".into()],
                allowed: vec!["ops".into()],
            },
            DeviceAssignment {
                mac: sw.into(),
                adoption: Adoption::Adopted,
                is_gateway: false,
                profiles: vec!["infra".into()],
                allowed: vec![],
            },
        ];
        // A single gateway selects its own tag profile.
        let one = effective(
            &a,
            Source::Local {
                network: None,
                mac: gw1,
            },
        );
        assert_eq!(
            one.ordinary,
            Ok(Choice {
                profile: "infra".into(),
                selected: crate::logs::Selected::DeviceTag,
            })
        );
        assert_eq!(one.named, Ok(vec!["infra".into(), "ops".into()]));

        // Two gateway rows prevent unique local-origin selection: both gateways are refused,
        // while non-gateway devices keep their tag profile.
        a.devices.insert(
            1,
            DeviceAssignment {
                mac: gw2.into(),
                adoption: Adoption::Adopted,
                is_gateway: true,
                profiles: vec!["infra".into()],
                allowed: vec!["ops".into()],
            },
        );
        for gw in [gw1, gw2] {
            let eff = effective(
                &a,
                Source::Local {
                    network: None,
                    mac: gw,
                },
            );
            assert_eq!(eff.ordinary, Err(crate::logs::Refusal::GatewayUnverified));
            assert_eq!(eff.named, Err(crate::logs::Refusal::GatewayUnverified));
        }
        let non_gw = effective(
            &a,
            Source::Local {
                network: None,
                mac: sw,
            },
        );
        assert_eq!(
            non_gw.ordinary,
            Ok(Choice {
                profile: "infra".into(),
                selected: crate::logs::Selected::DeviceTag,
            })
        );
    }

    #[test]
    fn a_profiles_tag_is_one_a_rule_can_name() {
        assert_eq!(profile_ctag("kids"), "picket_kids");
        assert_eq!(profile_ctag("young-kids"), "picket_young_kids");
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
                "complete":true,"site":{"id":"s1","name":"default","networks":[{"id":"n1","vlan":10}],
                "devices":[{"mac":"aa:bb:cc:dd:ee:01","type":"udm","adoption":"adopted"}]},"future":1}"#,
        )
        .unwrap();
        assert!(i.complete);
        let site = i.site.as_ref().unwrap();
        assert_eq!(site.networks[0].vlan, Some(10));
        assert_eq!(site.devices[0].adoption, Adoption::Adopted);
    }

    #[test]
    fn tested_ap_guard_device_filter_restricts_to_supported_models() {
        let base = DeviceInfo {
            id: Some("dev-1".into()),
            mac: "02:00:00:00:00:53".into(),
            name: "Office AP".into(),
            model: "UX".into(),
            kind: "udm".into(),
            architecture: Some("aarch64".into()),
            ips: vec!["192.0.2.53".parse().unwrap()],
            is_gateway: false,
            adoption: Adoption::Adopted,
            connected: true,
            ..Default::default()
        };
        assert!(is_tested_ap_guard_device(&base));
        assert_eq!(
            ap_guard_report_name(&base.mac),
            "picket-unifi-guard-ap-020000000053"
        );

        // Untested AP / switch models are excluded.
        for model in ["U6-Pro", "U7-Pro", "UAP6MP", "USW-Lite-8-PoE", "UDMA6A8"] {
            let mut d = base.clone();
            d.model = model.into();
            assert!(!is_tested_ap_guard_device(&d), "model {model} must be excluded");
        }
        // Gateways, non-aarch64, unadopted, disconnected, or IPv4-less devices are excluded.
        let mut gw = base.clone();
        gw.is_gateway = true;
        assert!(!is_tested_ap_guard_device(&gw));

        let mut uap = base.clone();
        uap.kind = "uap".into();
        assert!(!is_tested_ap_guard_device(&uap));

        let mut mips = base.clone();
        mips.architecture = Some("mips".into());
        assert!(!is_tested_ap_guard_device(&mips));

        // Offline adopted UX stays eligible so edges keep its pin/certificate/report across reboots.
        let mut offline = base.clone();
        offline.connected = false;
        assert!(is_tested_ap_guard_device(&offline));

        let mut unadopted = base.clone();
        unadopted.adoption = Adoption::Pending;
        assert!(!is_tested_ap_guard_device(&unadopted));

        let mut no_ipv4 = base.clone();
        no_ipv4.ips = vec!["2001:db8::53".parse().unwrap()];
        assert!(!is_tested_ap_guard_device(&no_ipv4));
    }
}
