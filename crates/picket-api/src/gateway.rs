//! The UniFi gateway's own destination access (#729): the setting an edge gets
//! ([`GatewayDestination`], `EdgeConfig.unifi.gateway`), what it asks picket-edge-helper for
//! ([`GatewayRequest`], frame `gateway`), the grants it adds ([`GatewayGrant`], frame
//! `gateway_grant`) and the preflight state it reports ([`GatewayStatus`], heartbeat
//! `gateway`).
//!
//! | Mode | With a verified UniFi gateway-to-external block | Block absent or unverified |
//! | --- | --- | --- |
//! | `off` (default) | UniFi blocks the gateway's unmatched traffic | UniFi decides |
//! | `monitor` | Counts connections no DNS answer granted, opens nothing | Reports what would miss; UniFi decides |
//! | `enforce` | Permits the gateway's own destinations from eligible DNS answers, and the protected ones | Unavailable, alerted; never claimed active |

use std::net::SocketAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The gateway's destination mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum GatewayMode {
    #[default]
    Off,
    Monitor,
    Enforce,
}

impl GatewayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
        }
    }
}

/// Most protected destinations and management endpoints in one setting or request.
pub const MAX_PROTECTED: usize = 256;
pub const MAX_MANAGEMENT: usize = 16;
/// Most entries in one `gateway_grant`.
pub const MAX_GRANTS: usize = 1024;

/// A destination the gateway keeps reaching under Enforce whatever DNS grants: `net` an address
/// or CIDR, optionally only `proto` (`tcp`, `udp`) to `port`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Protected {
    pub net: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Why it is protected (`core`, `upstream`, `time`, `proxy`, `controller`, or the
    /// administrator's label): shown in the rule's comment and the status.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
}

/// `EdgeConfig.unifi.gateway`: the gateway's destination access, set under UniFi Devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GatewayDestination {
    pub mode: GatewayMode,
    /// Further destinations the gateway must keep reaching under Enforce: firmware updates,
    /// remote management. Core, the upstreams, the controller, proxies and time are protected
    /// without being listed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protect: Vec<Protected>,
    /// Further `ip:port` endpoints whose loss counts as a loss of management (beside Core).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub management: Vec<String>,
}

impl GatewayDestination {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Frame `gateway`: what the edge wants for the gateway's own traffic, re-sent every few
/// seconds and on every change. The answer is the current [`GatewayStatus`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayRequest {
    pub mode: GatewayMode,
    pub protect: Vec<Protected>,
    /// Endpoints the helper's watchdog connects to (TCP): all unreachable for long enough after
    /// a change means management is lost, and the change is rolled back.
    pub management: Vec<SocketAddr>,
}

/// One destination the gateway may reach for `timeout_s` (frame `gateway_grant`), from a DNS
/// answer to the gateway's own query.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayGrant {
    pub dst: std::net::IpAddr,
    pub timeout_s: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayGrants {
    pub entries: Vec<GatewayGrant>,
}

/// Overall gateway state (`GatewayStatus.state`).
pub mod state {
    /// Mode `off`: nothing of Picket's in the gateway's path.
    pub const OFF: &str = "off";
    /// Mode `monitor`, counting in every family with a verified block.
    pub const MONITORING: &str = "monitoring";
    /// Mode `enforce`, active in every family.
    pub const ENFORCING: &str = "enforcing";
    /// The mode asked for can't be (fully) in place: see `reasons`.
    pub const UNAVAILABLE: &str = "unavailable";
    /// The watchdog lost management after a change and took Picket's rules out again; they
    /// stay out until the setting changes.
    pub const ROLLED_BACK: &str = "rolled_back";
}

/// One family's place for the gateway's rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GatewayFamily {
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// `verified`: a UniFi-managed gateway-to-external block covers every uplink, and Picket's
    /// jump sits directly above it; `no_block`: no such block, UniFi decides; `unavailable`:
    /// see `reason`; `off`: nothing placed.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// The block's comment, or its rule text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Connections Picket's rules counted as granted by no answer since the helper started.
    pub misses: u64,
}

/// The watchdog's view.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GatewayWatchdog {
    /// Management endpoints checked.
    pub endpoints: Vec<String>,
    /// Consecutive checks with none reachable.
    pub failures: u32,
    /// Unix ms of the last check with one reachable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ok_ms: Option<i64>,
    /// Unix ms of the rollback, while rolled back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back_ms: Option<i64>,
}

/// The gateway's destination access as the helper finds it: the preflight.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct GatewayStatus {
    pub mode: GatewayMode,
    /// `off`, `monitoring`, `enforcing`, `unavailable` (the mode asked for isn't fully in place:
    /// see `reasons`) or `rolled_back` (the watchdog lost management and took Picket's rules
    /// out until the setting changes).
    pub state: String,
    pub families: Vec<GatewayFamily>,
    /// The interfaces carrying the gateway's default routes now.
    pub uplinks: Vec<String>,
    /// Why the mode isn't fully in place, or what to know before relying on it.
    pub reasons: Vec<String>,
    pub watchdog: GatewayWatchdog,
}
