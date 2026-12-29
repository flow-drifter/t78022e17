//! The WebSocket control session (api.md §3): `{"type": "<type>", "data": {…}}` in text frames,
//! carrying `hello`, `welcome`, `changed` and `heartbeat`, and `diag_request`/`diag_reply` for
//! the edge's diagnostic lines ([`crate::diag`], #418).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::edge_limits::Shape;
use crate::histogram::Histogram;
use crate::logs::Versions;
use crate::reason::Reason;
use crate::time::Timestamp;

/// Largest session message core reads, in bytes.
pub const MAX_MESSAGE: usize = 1 << 20;
/// The JSON of a session message. One with every list at the most core keeps of it has some 106,000
/// values and 7,000 objects, in at most 9 levels.
pub const MESSAGE_SHAPE: Shape = Shape {
    values: 160 << 10,
    objects: 16 << 10,
    depth: 16,
};

/// A session message envelope. Unknown types are kept as `Unknown` so newer peers don't break
/// older ones.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum SessionMessage {
    Hello(Box<Hello>),
    Welcome(Welcome),
    Changed(Changed),
    Heartbeat(Box<Heartbeat>),
    DiagRequest(crate::diag::Request),
    DiagReply(Box<crate::diag::Reply>),
    ProxyProbeRequest(Box<ProxyProbeRequest>),
    ProxyProbeReply(ProxyProbeReply),
    /// core → edge: acknowledges verified NAT repair incidents recorded in Core's alert log so
    /// the edge may clear them from durable `state.json`.
    AckNatRepairs(Vec<NatRepairAck>),
    Unknown,
}

/// Core's acknowledgement of one verified [`crate::unifi_nat::NatRepair`] incident.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRepairAck {
    pub key: String,
    pub detected_at: String,
}

impl<'de> Deserialize<'de> for SessionMessage {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            data: serde_json::Value,
        }
        let raw = Raw::deserialize(de)?;
        let data = if raw.data.is_null() {
            serde_json::Value::Object(Default::default())
        } else {
            raw.data
        };
        let err = serde::de::Error::custom;
        Ok(match raw.kind.as_str() {
            "hello" => Self::Hello(Box::new(serde_json::from_value(data).map_err(err)?)),
            "welcome" => Self::Welcome(serde_json::from_value(data).map_err(err)?),
            "changed" => Self::Changed(serde_json::from_value(data).map_err(err)?),
            "heartbeat" => Self::Heartbeat(Box::new(serde_json::from_value(data).map_err(err)?)),
            "diag_request" => Self::DiagRequest(serde_json::from_value(data).map_err(err)?),
            "diag_reply" => Self::DiagReply(Box::new(serde_json::from_value(data).map_err(err)?)),
            "proxy_probe_request" => {
                Self::ProxyProbeRequest(Box::new(serde_json::from_value(data).map_err(err)?))
            }
            "proxy_probe_reply" => Self::ProxyProbeReply(serde_json::from_value(data).map_err(err)?),
            "ack_nat_repairs" => Self::AckNatRepairs(serde_json::from_value(data).map_err(err)?),
            _ => Self::Unknown,
        })
    }
}

/// edge → core, first message of every session.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hello {
    /// The edge's wall clock when it sent the hello. Core reads each condition's `since` against
    /// it (as a heartbeat's against its `ts`), so an edge clock that is off, as before it
    /// synchronises, doesn't age a condition on core's.
    #[serde(with = "crate::time::micros")]
    pub ts: Timestamp,
    pub edge_version: String,
    /// `aarch64` or `x86_64`.
    pub arch: String,
    pub os: String,
    pub kernel: String,
    /// First line of `/usr/lib/version` (≤ 128 bytes), when it can be read.
    pub firmware: Option<String>,
    pub mem_total: Option<u64>,
    pub mem_available: Option<u64>,
    /// Lookup module IDs available to synchronous providers: every module the edge can run. Core
    /// authorizes a synchronous provider on this edge only for a module listed here; a hello
    /// without the list lists none.
    pub lookup_modules: Vec<String>,
    pub updates_enabled: bool,
    pub have: Have,
    pub boot: String,
    /// Starts since the edge's last session with core.
    pub starts: u32,
    pub conditions: Vec<Condition>,
    pub applied: Applied,
    pub update: Option<UpdateOutcome>,
    /// The release this edge won't install, because an update to it failed in a way that blocks it.
    /// Another offered release clears it.
    pub blocked_release: Option<String>,
    /// For each managed TLS listener that holds a certificate: the `SHA256:` fingerprint
    /// ([`crate::ids::cert_fingerprint`]) of the LAN CA root that signed the certificate it
    /// serves now. Core shows each TLS listener as on the current root, on another,
    /// or with none from it (core.md §11 `lanca.zones`); it trusts only the current root.
    pub cert_roots: BTreeMap<String, String>,
    /// The network interfaces the edge's kernel lists (#125); `None` from a release that doesn't
    /// report them, or before the edge has read its tables for the first time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interfaces: Option<InterfaceReport>,
    /// Latest local and AP external health check summaries (`/run/picket-health/*.json` and
    /// managed AP guard check-ins), bounded to [`MAX_EXTERNAL_HEALTH`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_health: Vec<ExternalHealthEntry>,
}

/// The edge's network interfaces and their addresses, as its kernel lists them (rtnetlink),
/// for core to show when an interface or address is chosen (#125). It is what the edge found,
/// never what a config asks for: nothing in a listener changes because of it.
///
/// Sent whole in `hello`, and in a heartbeat when it differs from what the edge last sent on
/// that session and again every [`INTERFACES_RESEND`] (core may have lost one); a heartbeat
/// without it says the last report still holds.
///
/// Bounded so it stays a small part of a session message ([`MAX_INTERFACES`],
/// [`MAX_INTERFACE_ADDRESSES`], [`MAX_REPORT_ADDRESSES`]: under 64 KiB of JSON at the bounds).
/// It names the device's networks, so core shows it only in an edge's status and never puts it
/// in exports, events or metric labels.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceReport {
    /// When the edge first read its tables as reported here.
    #[serde(with = "crate::time::micros")]
    pub since: Timestamp,
    /// False while the edge can't read its tables: `items` is then what it last read (empty if
    /// it never could).
    pub available: bool,
    /// By name; at most [`MAX_INTERFACES`].
    pub items: Vec<Interface>,
    /// The edge has more interfaces, or an interface more addresses, than the report carries.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Most external health entries carried in a hello or heartbeat (64 managed AP guards + up to
/// 16 local gateway health checks).
pub const MAX_EXTERNAL_HEALTH: usize = 80;

/// Status of one external health check report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExternalHealthStatus {
    #[default]
    Ok,
    Repaired,
    Failed,
    Stale,
    Invalid,
}

impl ExternalHealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Repaired => "repaired",
            Self::Failed => "failed",
            Self::Stale => "stale",
            Self::Invalid => "invalid",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "repaired" => Some(Self::Repaired),
            "failed" => Some(Self::Failed),
            "stale" => Some(Self::Stale),
            "invalid" => Some(Self::Invalid),
            _ => None,
        }
    }
}

/// Summary of one external health report (local gateway guard or managed AP guard) reported to
/// core for positive OK/version visibility alongside condition alerts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct ExternalHealthEntry {
    pub name: String,
    pub status: ExternalHealthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub checked_at_unix: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
}

/// Outcome state of one edge-executed AP guard deploy/update attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApGuardDeployState {
    #[default]
    Deployed,
    Failed,
}

/// Result of the edge's most recent AP guard deploy/update for one AP MAC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct ApGuardResult {
    pub state: ApGuardDeployState,
    pub version: String,
    pub blake3: String,
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
/// Most interfaces one report carries (README §2 Bounded).
pub const MAX_INTERFACES: usize = 128;
/// The conditions core keeps of a hello or heartbeat. Of a longer list it cuts the kinds with the
/// most entries, so a kind with few always comes through.
pub const MAX_CONDITIONS: usize = 256;
/// Most addresses one interface carries in a report.
pub const MAX_INTERFACE_ADDRESSES: usize = 16;
/// Most addresses one report carries over all its interfaces.
pub const MAX_REPORT_ADDRESSES: usize = 512;
/// A session sends its report again this often, changed or not.
pub const INTERFACES_RESEND: std::time::Duration = std::time::Duration::from_secs(600);

/// One network interface.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Interface {
    pub name: String,
    /// The kernel's interface index.
    pub index: u32,
    /// Administratively up (`IFF_UP`).
    pub up: bool,
    /// Up with a carrier (`IFF_LOWER_UP`): traffic can pass.
    pub carrier: bool,
    /// `loopback`, `ethernet`, or the kernel's kind of a virtual link (`bridge`, `vlan`,
    /// `wireguard`, …); `other` when the kernel names none.
    pub kind: String,
    /// The hardware address, lower-case `aa:bb:cc:dd:ee:ff`, when it has a 6-byte one.
    pub mac: Option<String>,
    /// Addresses with their prefix length (`192.168.1.1/24`, `fd00::1/64`), sorted.
    pub addresses: Vec<String>,
}

/// The receipt sent with a manifest, also on a conditional GET that returns 304.
pub const RELEASE_RECEIPT: &str = "picket-release-receipt";

/// What the edge keeps on disk, active first then previous, plus what it is fetching.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Have {
    pub config: Vec<String>,
    pub bundles: BTreeMap<String, Vec<String>>,
    pub verdict_sets: BTreeMap<String, Vec<String>>,
    /// The installed release version.
    pub release: Option<String>,
    pub in_progress: InProgress,
    /// ETag of the newest config object the edge has fetched.
    pub fetched: Option<String>,
    /// Receipt for the latest verified offer or withdrawal. The same bytes
    /// can be offered again after the edge was given a different release.
    pub release_receipt: Option<i64>,
    /// How far the edge is with the newest config object (#119); `None` from a release that
    /// doesn't report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activation: Option<ActivationStatus>,
    /// What the edge serves now (the heartbeat's `versions`) was published by an attempt that hasn't
    /// completed, so it can still be undone.
    pub unfinished_attempt: bool,
    /// The secrets envelope whose values the edge's lookup providers use now (decision record
    /// 0131); empty while they use none. Its revisions say which version of each secret the edge
    /// uses (#169). A list, so a later release can report the stored ones after it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// The key core seals this edge's secrets envelope to. Sent over the authenticated session,
    /// so core takes it as the approved edge's own; `None` while the edge has no usable key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets_key: Option<EdgeSecretsKey>,
    /// The UniFi assignment lease the edge applies now (#729); `None` while it applies none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment: Option<crate::unifi::AssignmentLease>,
}

/// An edge's hybrid secrets key, public half (decision record 0131).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EdgeSecretsKey {
    /// BLAKE3 of the X25519 (32 B) and ML-KEM-768 (1,184 B) public key bytes, as an object id.
    pub id: String,
    /// The X25519 public key (32 bytes), base64 without padding.
    pub x25519: String,
    /// The ML-KEM-768 encapsulation key (1,184 bytes), base64 without padding.
    pub mlkem768: String,
}

/// How far the edge is with the newest config object it knows of (#119). Written by the edge's
/// convergence loop alone: a fetch that only confirms the object (304) changes nothing here. The
/// one exception is `reverting`: the activator reports it while a revert runs or is pending
/// (#153 §3.7), whatever state the loop last wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct ActivationStatus {
    /// The config object the edge is converging on: the newest it fetched, or the one core
    /// answered with that it had to refuse. `None` before the first fetch.
    pub target: Option<String>,
    pub state: ActivationState,
    /// Since when `state` holds for `target`.
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub since: Timestamp,
    /// The bundle and verdict-set steps of the attempt under way.
    pub steps: Option<ActivationSteps>,
    /// The last failure, while the cause may still hold: with `retrying`, `blocked` and
    /// `reverting`, and with `activating` until a new object's first attempt has shown whether the
    /// same part fails.
    pub failure: Option<ActivationFailure>,
    /// What the running object names but the edge hasn't loaded: `applied` isn't "all loaded".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_loaded: Vec<NotLoadedPart>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivationState {
    /// `target` runs.
    #[default]
    Applied,
    /// An attempt is under way or about to start, and none has failed for this object.
    Activating,
    /// The last attempt failed; the next one starts at `failure.retry_at`.
    Retrying,
    /// `target` can't run until core sends another object or, when core lost a file it needs, has
    /// that file again (the edge asks at `failure.retry_at`).
    Blocked,
    /// An attempt failed after it published part of an object, and the edge is going back to the
    /// state that attempt started from (#153 §3.7), filtering with states of the attempt
    /// meanwhile: from the failure until the edge is back (`activation_reverted`), and on while a
    /// revert that stopped is pending (a leftover) until a later attempt completes. `failure` is
    /// the last failure; `since` is when the revert began.
    Reverting,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct ActivationSteps {
    pub done: u32,
    pub total: u32,
}

/// A failed activation attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct ActivationFailure {
    /// `config`, `bundle`, `verdict_set`, `firewall` or `assignment` (the UniFi assignment `head`).
    pub component: String,
    /// The bundle or the verdict set's provider.
    pub id: Option<String>,
    /// The head that failed.
    pub head: Option<String>,
    /// The part of the head (`shards/3`, `cold_shards/0`, `set`, …).
    pub part: Option<String>,
    /// `fetch`, `verify`, `load`, `budget`, `store`, `build`, `firewall`, `parse`, or `killed`:
    /// the edge didn't live through attempts on this object's config and heads (#56), so it
    /// waits before the next (`retrying`) or, after three, refuses them until core sends others
    /// (`blocked`).
    pub stage: String,
    pub reason: Reason,
    /// Attempts that failed on this component at this head, over every config object since
    /// `since` (an object's id changes with each flush request or release offer).
    pub attempts: u32,
    /// The first of them.
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub since: Timestamp,
    /// The last.
    #[serde(with = "crate::time::micros")]
    #[schemars(with = "String")]
    pub at: Timestamp,
    /// When the next attempt starts or, with `blocked`, core is next asked for the file it lost.
    /// `None` when neither is due.
    #[serde(with = "crate::time::micros_opt")]
    #[schemars(with = "Option<String>")]
    pub retry_at: Option<Timestamp>,
}

/// A part the running object names that isn't loaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct NotLoadedPart {
    /// `bundle` (its cold part) or `verdict_set`.
    pub component: String,
    pub id: String,
    /// `storage_unavailable` (no usable SSD), `pending` (not loaded yet), or the last failure
    /// loading it (`<stage>: <reason>`).
    pub reason: Reason,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InProgress {
    pub config: Option<String>,
    pub bundles: BTreeMap<String, Vec<String>>,
    pub verdict_sets: BTreeMap<String, Vec<String>>,
    /// A secrets envelope the edge has fetched but doesn't use yet (it can't open it, or its
    /// lookup providers haven't taken it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets: Option<String>,
}

/// core → edge, reply to `hello`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Welcome {
    pub core_version: String,
    pub edge_id: String,
    pub edge_name: String,
    #[serde(with = "crate::time::micros")]
    pub server_time: Timestamp,
}

/// core → edge: the edge's config object changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changed {
    pub etag: String,
}

/// edge → core every 30 s. Counters and histograms are running totals since the process
/// started; gauges are values at `ts`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Heartbeat {
    #[serde(with = "crate::time::micros")]
    pub ts: Timestamp,
    pub boot: String,
    pub up_ms: u64,
    pub metrics: Metrics,
    pub spool: SpoolInfo,
    pub logs: LogsInfo,
    pub rss: Option<u64>,
    /// The memory the bundle budget accounts for now (`bundle_budget_mib`, #153 §5.2): active
    /// bundles, running and retired verdict directories, replaced parts held past their deadline
    /// and a staged group, for comparing with `rss` (#56). `None` from an edge that doesn't say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_mem: Option<u64>,
    pub mem_available: Option<u64>,
    pub cpu_ms: CpuMs,
    pub cgroup_mem: CgroupMem,
    pub disk: Disk,
    pub fw: Option<FwStats>,
    pub versions: Option<Versions>,
    pub ready_version: Option<String>,
    pub have: Have,
    pub conditions: Vec<Condition>,
    pub applied: Applied,
    pub update: Option<UpdateOutcome>,
    /// The release this edge won't install, because an update to it failed in a way that blocks it.
    /// Another offered release clears it.
    pub blocked_release: Option<String>,
    /// As in [`Hello::cert_roots`], at the time of the heartbeat.
    pub cert_roots: BTreeMap<String, String>,
    /// The interface report, only when it changed since the edge last sent it on this session
    /// ([`InterfaceReport`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interfaces: Option<InterfaceReport>,
    /// The host the edge runs on (UI need A-15); left out by an edge that doesn't report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<HostInfo>,
    /// Where the edge's diagnostic lines go now, and how many were lost (#248); left out by an
    /// edge that doesn't report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diag_log: Option<DiagLog>,
    /// The edge's UniFi network policies as applied (#729): ingress, DNS
    /// interception and destination access per family, and each redirect's target.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unifi_networks: Vec<crate::unifi_nat::NetworkStatus>,
    /// Latest local and AP external health check summaries (status + version), bounded to
    /// [`MAX_EXTERNAL_HEALTH`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_health: Vec<ExternalHealthEntry>,
    /// Local Picket Guard installation and health status observed on the gateway independently
    /// of UniFi controller access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardStatus>,
    /// Active DNS, DoT and DoH listener endpoints on the gateway.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_endpoints: Vec<DnsEndpoint>,
    /// What became of the names a network sensor sent and the gateway's reader saw, in totals; left
    /// out while there is neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor: Option<SensorStats>,
    /// The reader of connection names on the gateway; left out while it is switched off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_reader: Option<NameReaderStatus>,
}

/// The reader of connection names on the gateway (`docs/decisions/0330-names-seen-by-a-sensor.md`).
/// `names` and `dropped` count since the edge started or the reader was switched on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct NameReaderStatus {
    /// Why it isn't working: `accounting_off` (the kernel doesn't count the packets of connections),
    /// `helper` (the firewall helper doesn't answer), `helper_disabled` (it was disabled by hand),
    /// `not_running` (the reader doesn't run or keeps stopping), or a text. Null while it works.
    pub reason: Option<String>,
    /// Names it read.
    pub names: u64,
    /// Of those, the ones not judged, as too many came at once.
    pub dropped: u64,
    /// Packets it has read since it last started. Brought up to date only when another one comes.
    pub packets: u64,
    /// How often since then the kernel had no room for more packets.
    pub lost: u64,
}

/// Why the reader of connection names isn't working.
pub mod name_reader_reason {
    /// The kernel doesn't count the packets of connections.
    pub use picket_helper_api::names::ACCOUNTING_OFF;
    /// The firewall helper was disabled by hand.
    pub use picket_helper_api::names::DISABLED;
    /// The firewall helper doesn't answer.
    pub const HELPER: &str = "helper";
    /// It doesn't run, hasn't shown that it is alive, or keeps stopping.
    pub const NOT_RUNNING: &str = "not_running";
}

/// What became of the names a network sensor sent since the edge started
/// (`docs/decisions/0330-names-seen-by-a-sensor.md`). It holds no names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct SensorStats {
    /// When the last batch came.
    #[serde(with = "crate::time::micros_opt")]
    #[schemars(with = "Option<String>")]
    pub last_at: Option<Timestamp>,
    pub received: u64,
    /// Connections to a name Picket blocks for the client.
    pub blocked: u64,
    /// Of those, the ones no event tells of: too many names, for the device or in all.
    pub left_out: u64,
    /// Connections that couldn't be judged, by reason.
    pub uncertain: BTreeMap<String, u64>,
    /// Entries that can't be read or hold no DNS name.
    pub invalid: u64,
    /// Entries too old, or ahead of the edge's clock.
    pub late: u64,
    /// Requests without the sensor's token.
    pub refused: u64,
    /// Seconds until blocks are reported after the edge's start; 0 once they are.
    pub settling_s: u64,
}

impl SensorStats {
    pub fn uncertain(&mut self, why: &str) {
        *self.uncertain.entry(why.to_owned()).or_default() += 1;
    }
}

/// Installation and health state of `picket-unifi-guard` on a UniFi gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardState {
    /// Guard is installed and its latest self-test report is fresh and passing.
    Ok,
    /// Guard is installed and its latest self-test report repaired drift.
    Repaired,
    /// Guard is installed and its latest self-test report failed.
    Failed,
    /// Guard is confirmed not installed on the gateway by an independent local host probe.
    NotInstalled,
    /// Guard installation or health could not be verified (missing, stale, unreadable or startup
    /// report alone, or host probe unavailable).
    #[default]
    Unknown,
}

impl GuardState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Repaired => "repaired",
            Self::Failed => "failed",
            Self::NotInstalled => "not_installed",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "repaired" => Some(Self::Repaired),
            "failed" => Some(Self::Failed),
            "not_installed" => Some(Self::NotInstalled),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Typed Picket Guard status reported by `picket-edge` in heartbeats and exposed by Core.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct GuardStatus {
    pub state: GuardState,
    /// Result of the independent local installation probe (`Some(true)` installed,
    /// `Some(false)` confirmed absent, `None` unknown).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed: Option<bool>,
    /// Guard operating mode (`enforce` or `monitor`), when known from a fresh report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Guard release version, when known from a fresh report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Last completed self-test time (RFC 3339 UTC), when known from a fresh report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    /// Short summary from the latest fresh report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Cumulative repair count from the latest fresh report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repair_count: Option<u64>,
    /// Time of the most recent repair (RFC 3339 UTC), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_repair_at: Option<String>,
    /// Most recent repaired issues (bounded).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub repaired_issues: Vec<String>,
    /// Current self-test failures (bounded).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

/// One DNS, DoT or DoH listener endpoint reported by an edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DnsEndpoint {
    pub id: String,
    pub proto: crate::edge_config::ListenerProto,
    pub bind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    pub bound: bool,
}

/// Where the edge's diagnostic lines go (heartbeat `diag_log`, #248): its own, and those
/// picket-edge-helper and picket-edge-update relay to it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct DiagLog {
    pub destination: DiagDestination,
    /// Why not the SSD, set exactly when `destination` is `journal`: `not_configured` (no
    /// `ssd_dir`), `not_routed` (the service runs on a terminal, which keeps its lines),
    /// `not_checked` (the SSD hasn't been checked since start), an `ssd_unavailable` reason
    /// (`unmounted`, `stale_mount`, `no_marker`, `foreign`, `not_writable`, `low_space`,
    /// `stalled`) or a `diag_off_ssd` reason (`dir_refused`, `floor`, `write_error`, `backlog`).
    pub reason: Option<String>,
    /// Lines lost since the edge started: the journal (stderr) refused them too, after the SSD
    /// did or while lines go there.
    pub lost: u64,
}

/// The file the edge's diagnostic lines go to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagDestination {
    /// `<ssd_dir>/logs/edge.log`.
    Ssd,
    /// stderr: the system journal (on UniFi, the eMMC).
    #[default]
    Journal,
}

/// The host a process runs on ([`crate::host`]): each value left out when it can't be read,
/// never zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostInfo {
    /// `MemTotal`, bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total: Option<u64>,
    /// CPU ticks spent busy (not idle or waiting for I/O) since the host started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_busy_ticks: Option<u64>,
    /// All CPU ticks since the host started; the busy share is the ratio of two readings'
    /// differences.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_total_ticks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    /// The process's cgroup memory limit, bytes; left out with no limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_mem_limit: Option<u64>,
    /// Time the process's cgroup was throttled, microseconds, running total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_cpu_throttled_us: Option<u64>,
    /// Disk-backed swap size, bytes (non-zram entries in `/proc/swaps`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_disk_size: Option<u64>,
    /// Disk-backed swap used, bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_disk_used: Option<u64>,
    /// Zram swap virtual size, bytes (`/dev/zram*` entries in `/proc/swaps`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_zram_size: Option<u64>,
    /// Zram swap virtual used, bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_zram_used: Option<u64>,
    /// Physical RAM consumed by zram compressed pages, bytes (`mem_used_total` in
    /// `/sys/block/zram*/mm_stat`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zram_mem_used: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Metrics {
    pub queries: u64,
    pub by_decision: ByDecision,
    pub rejected: u64,
    pub refused: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub stale_served: u64,
    pub latency_us: Histogram,
    pub panics: u64,
    pub fw_ack_late: u64,
    /// Answers the firewall ensure point replaced by SERVFAIL, by cause
    /// ([`crate::logs::FwRefusal`]: `set_full`, `address_changed`, `helper_error`,
    /// `helper_unreachable`, `ack_timeout`; every cause is present). Running totals.
    pub fw_servfail: BTreeMap<String, u64>,
    /// By upstream id; a member of a group with a route (#66) is `<upstream>@<group>`, its
    /// route's own counters.
    pub upstream: BTreeMap<String, UpstreamMetrics>,
    pub lookups: BTreeMap<String, LookupMetrics>,
    pub cold: BTreeMap<String, ColdMetrics>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ByDecision {
    pub allow: u64,
    pub block: u64,
    pub rewrite: u64,
    pub refused: u64,
    pub servfail: u64,
}

/// Core -> edge on-demand proxy reachability probe request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProbeRequest {
    pub id: String,
    pub proxy_id: String,
    pub proxy: crate::edge_config::Proxy,
}

/// Outcome of an edge or core proxy reachability probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProbeState {
    Reachable,
    Unreachable,
    /// The probe could not be executed or completed (busy queue, timeout waiting for a reply,
    /// missing credentials/route build error), distinct from a failed connection to the proxy.
    Unavailable,
    Skipped,
    Disabled,
    Offline,
}

/// Edge -> core reply to [`ProxyProbeRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProbeReply {
    pub id: String,
    pub state: ProxyProbeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Backoff / health state of one lookup provider instance (core or an edge).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LookupClientState {
    #[default]
    Active,
    RateLimited,
    Refused,
    BreakerOpen,
    InvalidCredentials,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamMetrics {
    pub queries: u64,
    pub hedges: u64,
    pub rtt_ms: Histogram,
    pub errors: u64,
    pub invalid: BTreeMap<String, u64>,
    /// Records the scrub removed from this upstream's valid answers, by reason.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub scrubbed: BTreeMap<String, u64>,
    /// Present when this sender currently skips this upstream because no usable route exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_reason: Option<String>,
}

/// Most lookup providers one heartbeat reports (`metrics.lookups`); core cuts a longer list. The
/// edge reports its active providers first, then the totals of dropped ones while there is room.
pub const MAX_LOOKUP_PROVIDERS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LookupMetrics {
    pub calls: u64,
    pub call_ms: Histogram,
    pub timeouts: u64,
    pub late: u64,
    pub errors: u64,
    pub rejected: u64,
    /// Access refusals (HTTP 403, unmatched DNS REFUSED).
    pub refused: u64,
    /// Credential failures (HTTP 401, missing secret).
    pub auth_errors: u64,
    /// Gauge: 1 while the breaker is open.
    pub breaker_open: u64,
    pub paused: u64,
    pub cache_hits: u64,
    pub set_hits: u64,
    pub cache_misses: u64,
    pub evictions: u64,
    /// Gauge.
    pub entries: u64,
    /// Gauge.
    pub bytes: u64,
    /// Gauge: provider calls in flight when the heartbeat was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inflight: Option<u64>,
    /// Current backoff or credential state on this sender.
    pub state: LookupClientState,
    /// Seconds until the next probe or retry on this sender while backed off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
    /// Active cache generation for this provider on this sender.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_generation: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ColdMetrics {
    pub blocks: u64,
    pub unchecked: u64,
    pub page_reads: u64,
    /// Queries that waited over 250 ms for the bundle's cold reads: the drive is slow, though names
    /// are refused only after 1.5 s.
    pub slow: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpoolInfo {
    pub bytes: u64,
    #[serde(with = "crate::time::micros_opt")]
    pub oldest_ts: Option<Timestamp>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogsInfo {
    /// By reason: `buffer_full`, `evicted`, `too_old`, `rejected`, `unreadable`.
    pub dropped: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuMs {
    pub edge: Option<u64>,
    pub helper: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CgroupMem {
    pub unit: Option<u64>,
    pub helper_rss: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Disk {
    pub data_dir: Option<DiskUse>,
    pub ssd_dir: Option<DiskUse>,
    /// `ssd_dir.used` by what holds it; null with it (#248).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssd_parts: Option<SsdParts>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskUse {
    pub used: Option<u64>,
    pub free: Option<u64>,
    /// The file system's size, bytes (A-15).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Space the file system keeps from unprivileged writers (free blocks not available),
    /// bytes (A-15).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserved: Option<u64>,
    /// The free space the spool and the diagnostic logs leave here, max(1 GiB, 1 % of `size`),
    /// bytes: below it they stop writing to this file system (#248).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
}

/// Picket's bytes on the SSD by directory (heartbeat `disk.ssd_parts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SsdParts {
    pub bundles: u64,
    pub spool: u64,
    pub verdicts: u64,
    /// The service's own diagnostic log files (`logs/`).
    pub logs: u64,
}

/// Entry count and capacity of one timed firewall set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FwSetStats {
    pub entries: u64,
    pub max: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FwStats {
    /// Fill of each timed firewall set, keyed by set name (`picket4`, `picket6`, `picket-g4`, `picket-g6`).
    pub sets: BTreeMap<String, FwSetStats>,
    pub rejects: u64,
    pub mon_rejects: u64,
}

/// One condition holding now (api.md §3). A condition missing from a received list has cleared.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(with = "crate::time::micros")]
    pub since: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

/// MemAvailable under which an edge holds `memory_low` (core.md §9), and how far above it the
/// value must come back to clear it. One definition for the edge, which holds the condition,
/// and core, which draws the level (its alert-kind catalogue).
pub const MEMORY_LOW_BYTES: u64 = 512 << 20;
pub const MEMORY_LOW_HYSTERESIS: u64 = 32 << 20;

/// Condition kinds (api.md §3).
pub mod condition_kind {
    /// The reader of connection names is switched on but hasn't worked steadily for two minutes. Detail
    /// `{"reason": …}` ([`super::NameReaderStatus::reason`]).
    pub const NAME_READER_DOWN: &str = "name_reader_down";
    /// The edge can't write `state.json`: requested changes to UniFi and new redirect rules wait, and
    /// a restart starts with what it stored last. Detail `{"reason": …}`: `no_room`, `read_only` or `write_failed`.
    pub const STATE_NOT_SAVED: &str = "state_not_saved";
    /// The edge can't read what the updater wrote about the last updates, so it installs none.
    pub const UPDATE_RESULT_UNREAD: &str = "update_result_unread";
    pub const UPSTREAM_DOWN: &str = "upstream_down";
    pub const REDIRECT_MISSING: &str = "redirect_missing";
    pub const HELPER_UNREACHABLE: &str = "helper_unreachable";
    pub const UNIFI_CONFLICT: &str = "unifi_conflict";
    pub const LISTENER_FAILED: &str = "listener_failed";
    pub const SSD_UNAVAILABLE: &str = "ssd_unavailable";
    pub const MEMORY_LOW: &str = "memory_low";
    pub const FW_SET_FULL: &str = "fw_set_full";
    pub const SPOOL_EVICTING: &str = "spool_evicting";
    pub const HELPER_DISABLED: &str = "helper_disabled";
    pub const FW_LAYOUT_UNKNOWN: &str = "fw_layout_unknown";
    pub const FW_CATCH_ALL: &str = "fw_catch_all";
    pub const FW_DRIFT: &str = "fw_drift";
    pub const FIRMWARE_CHECK_FAILED: &str = "firmware_check_failed";
    /// Cold lookups of a bundle (the key) go unchecked now; detail `{"reason": …}`:
    /// `storage_unavailable`, `page_file_bad`, `read_error`, `slow` or `busy` (#120).
    pub const COLD_UNCHECKED: &str = "cold_unchecked";
    /// The edge can't use the secrets core sent it, or the ones it stored (decision record
    /// 0131); detail `{"reason": …}`: `key_lost` (its secrets key was missing at start, so the
    /// stored envelopes can't be opened; a new key was made), `key_unreadable` (the key file
    /// can't be read; nothing is replaced), `unopened` (core's newest envelope doesn't open with
    /// the edge's key), `fetch` (it can't be fetched), with `envelope` when one is concerned.
    pub const SECRETS_UNAVAILABLE: &str = "secrets_unavailable";
    /// The edge's previous run was killed for want of memory (#56): the kernel's out-of-memory
    /// killer, the unit's `MemoryMax` included. Held for an hour from the start that found it.
    /// Detail `{at, source, during?}`: `at`, when the edge found it (the start after); `source`,
    /// how it knows (`systemd`: the unit's result was `oom-kill`; `cgroup` or `vmstat`: the
    /// kernel's count of such kills grew during an activation attempt the edge didn't finish);
    /// `during`, the config of that attempt, when there was one.
    pub const OOM_KILLED: &str = "oom_killed";
    /// The edge can't start with the config it has stored, so it runs none and answers no DNS until
    /// that one runs after all or core sends one that does. Detail after crashes at start:
    /// `{crashes, cause, config, at}`: `config`, the stored one; `at`, when the last crash was found.
    /// When the config can't run: `{reason, config}`.
    pub const START_FALLBACK: &str = "start_fallback";
    /// The SSD passes its checks but the edge's diagnostics can't be written to
    /// `<ssd_dir>/logs`, so they go to stderr (journald, the eMMC on UniFi) instead. Detail
    /// `{"reason": …}`: `dir_refused` (`logs/` or `edge.log` is a symlink, someone else's, or
    /// open to others), `floor` (the SSD is down to its free-space floor), `write_error`, or
    /// `backlog` (lines come faster than the SSD takes them, e.g. a stalled write, and the
    /// overflow goes to stderr; seen by the edge's once-a-minute SSD check). Cleared once lines
    /// reach the SSD again (for `backlog`, after a check interval with no line turned away),
    /// or when the SSD stops passing (`ssd_unavailable` says so).
    pub const DIAG_OFF_SSD: &str = "diag_off_ssd";
    /// A proxy the edge's config routes through can't be reached from the edge (TCP or its TLS
    /// fails, #66): key the proxy id; detail `{"error": …}`. Set by a connection that failed to
    /// reach the proxy, and cleared by the next one that reached it (an answer, or a refusal of
    /// the credentials or the destination), or when the config no longer names the proxy.
    pub const PROXY_UNREACHABLE: &str = "proxy_unreachable";
    /// The SSD passes its checks but the spool writes a class's segments to `data_dir` (the eMMC
    /// on UniFi) instead (#248): key the class (`security`, `bulk`). Detail `{"reason": …}`: `no_room` (evicting can't make room for it
    /// above the SSD's free-space floor, or the free space can't be read) or `write_error`. Set
    /// by the class's write that reached `data_dir`; cleared by its next one that reaches the
    /// SSD, once the spool holds none of the class's records on `data_dir` (checked each minute),
    /// or while the SSD doesn't pass (`ssd_unavailable` says so).
    pub const SPOOL_OFF_SSD: &str = "spool_off_ssd";
    /// The edge keeps its bundle files on internal storage instead of the SSD, or should (#2337).
    /// Key `copy`: detail `{"state": "in_use"}` while it runs from the copy as its SSD is down, or
    /// `{"state": "incomplete", "reason": …}` while a file a restart needs is missing there, or
    /// `"ssd_incomplete"` while one is missing on an SSD that passes its checks. Key
    /// `update`, detail `{"reason": …}`: a new configuration waits because its files don't fit, and
    /// the running one goes on. Reasons: `no_room`, `write_limit` (the day's writes are spent), else
    /// the step that failed, such as `fetch`.
    pub const BUNDLES_OFF_SSD: &str = "bundles_off_ssd";
    /// The edge can't answer DNS (#729): key `missing` (no assignment
    /// yet), `expired` (its lease ended), `clock_ahead` (it seems to have ended, but by the
    /// time since boot its read is not that old: the clock is `ahead_s` ahead) or `unverifiable` (the clock isn't
    /// synchronised, so the lease can't be checked). Detail
    /// `{"assignment": id?, "expires_at": s?, "ahead_s": s?}`.
    pub const UNIFI_ASSIGNMENT: &str = "unifi_assignment";
    /// The edge's controller read or write failed (#729): key the error code
    /// (`unauthorized`, `tls_untrusted`, …); detail `{"detail": …}`.
    pub const UNIFI_CONTROLLER: &str = "unifi_controller";
    /// A client's assignment conflicts (#729): key `group:<mac>` (groups map to several
    /// profiles, none the network's) or `tag:<mac>` (a device's tags do).
    pub const UNIFI_ASSIGNMENT_CONFLICT: &str = "unifi_assignment_conflict";
    /// The edge's port-53 NAT work on its controller needs attention (#729): key `conflict` (an
    /// administrator's rule also handles the network's port 53), `cleanup_pending` (a rule
    /// Picket created couldn't be removed yet, or can't be proven gone), `failed`, `unverified`
    /// (accepted, read-back differs), `missing` (not created yet), `unsupported`. Detail `{"keys": [...]}`: the intent keys or rule
    /// markers, at most 16.
    pub const UNIFI_NAT: &str = "unifi_nat";
    /// A local external health drop-in file under `/run/picket-health/*.json` reported a failure,
    /// became stale past its `max_age_secs`, or could not be parsed. Key is the drop-in check name;
    /// cleared once the drop-in reports `"ok"` or is removed.
    pub const EXTERNAL_HEALTH_FAILED: &str = "external_health_failed";
    /// A local external health drop-in file under `/run/picket-health/*.json` reported that its
    /// last check automatically repaired drift (`"status": "repaired"`). Key is the drop-in check
    /// name; cleared once a subsequent check reports `"ok"` or the file is removed.
    pub const EXTERNAL_HEALTH_REPAIRED: &str = "external_health_repaired";
    /// Automated AP guard deploy or update to a supported AP failed. Key is the AP MAC address;
    /// cleared once a deploy/update succeeds or the AP is no longer targeted.
    pub const AP_GUARD_DEPLOY_FAILED: &str = "ap_guard_deploy_failed";
    /// An access point that is no target of the AP guard any more may still have it. Key is the AP
    /// MAC address; cleared once the guard is off it, it is a target again, or the edge stops looking
    /// for one that is gone from UniFi.
    pub const AP_GUARD_LEFT_BEHIND: &str = "ap_guard_left_behind";
}

/// Activation attempts on the same targets the edge may not live through before it refuses
/// them until core sends others (stage `killed`, #56).
pub const KILLED_REFUSE_AFTER: u32 = 3;

/// The request ids the edge last applied, each `None` until it has applied one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Applied {
    pub flush_dns: Option<String>,
    pub flush_lookups: BTreeMap<String, String>,
    pub install_now: Option<String>,
    pub revoked_allows: Option<String>,
    /// Each grant of the config object (`granted_allows`) the edge acted on: `made`
    /// ([`crate::edge_config::GRANT_MADE`]) or why it refused it (`limit`,
    /// `bypass_off`, `unknown_device`, `invalid`). Only grants the object still carries.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, String>,
    /// Each controller write of the manifest the edge acted on (#729), by write id. Only writes
    /// the manifest still carries.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub controller_writes: BTreeMap<String, crate::unifi::WriteResult>,
    /// The last `controller_refresh` request whose read was sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_refresh: Option<String>,
    /// The edge's NAT work on its controller (#729), by intent key: each intent of the manifest whose
    /// generation is the config's.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub controller_nat: BTreeMap<String, crate::unifi_nat::NatResult>,
    /// Each NAT rule Picket created that this edge found or still holds, by marker: those the
    /// manifest listed and those not yet in it (a create core hasn't heard of).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub controller_nat_rules: BTreeMap<String, crate::unifi_nat::NatRule>,
    /// Most recent AP guard deploy/update result per AP MAC for targets listed in the manifest.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ap_guard: BTreeMap<String, ApGuardResult>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    #[default]
    Ok,
    Failed,
}

/// The latest terminal update outcome, kept in `state.json` (edge.md §14).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateOutcome {
    pub result_id: String,
    pub outcome: Outcome,
    pub version: String,
    /// The stage a failed update ended at (`crate::update::stage`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(with = "crate::time::micros")]
    pub at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope() {
        let m = SessionMessage::Changed(Changed { etag: "abc".into() });
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(s, r#"{"type":"changed","data":{"etag":"abc"}}"#);
        let back: SessionMessage = serde_json::from_str(&s).unwrap();
        assert_eq!(back, m);
        let unknown: SessionMessage = serde_json::from_str(r#"{"type":"future","data":{}}"#).unwrap();
        assert_eq!(unknown, SessionMessage::Unknown);
    }

    #[test]
    fn heartbeat_roundtrip() {
        let hb = Heartbeat {
            boot: "7f3a91".into(),
            up_ms: 5,
            ..Default::default()
        };
        let s = serde_json::to_string(&SessionMessage::Heartbeat(Box::new(hb.clone()))).unwrap();
        let back: SessionMessage = serde_json::from_str(&s).unwrap();
        assert_eq!(back, SessionMessage::Heartbeat(Box::new(hb)));
    }

    #[test]
    fn host_info_swap_fields_are_optional_on_the_wire() {
        // Older edges omit the swap fields; they deserialize as None, and None fields are omitted.
        let older = r#"{"mem_total":4096,"cpu_count":4}"#;
        let info: HostInfo = serde_json::from_str(older).unwrap();
        assert_eq!(info.mem_total, Some(4096));
        assert_eq!(info.cpu_count, Some(4));
        assert_eq!(info.swap_disk_size, None);
        assert_eq!(info.swap_disk_used, None);
        assert_eq!(info.swap_zram_size, None);
        assert_eq!(info.swap_zram_used, None);
        assert_eq!(info.zram_mem_used, None);
        let wire = serde_json::to_string(&info).unwrap();
        assert!(!wire.contains("swap"), "{wire}");
        assert!(!wire.contains("zram"), "{wire}");

        let with_swap = HostInfo {
            swap_disk_size: Some(2_048_000),
            swap_disk_used: Some(1_024_000),
            swap_zram_size: Some(1_500_000),
            swap_zram_used: Some(0),
            zram_mem_used: Some(12_288),
            ..info
        };
        let wire = serde_json::to_string(&with_swap).unwrap();
        let back: HostInfo = serde_json::from_str(&wire).unwrap();
        assert_eq!(back, with_swap);
    }
}
