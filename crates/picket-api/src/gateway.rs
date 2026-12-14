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

use std::net::{IpAddr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::edge_config::{EdgeConfig, UpstreamProtocol};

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

fn protect(net: impl Into<String>, proto: Option<&str>, port: Option<u16>, why: &str) -> Protected {
    Protected {
        net: net.into(),
        proto: proto.map(str::to_owned),
        port,
        why: why.into(),
    }
}

/// The controller's address when its URL names one: `https://<ip>[:port]`.
fn controller_addr(url: &str) -> Option<SocketAddr> {
    // The scheme is case-insensitive, as the controller client reads it.
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Ok(a) = authority.parse::<SocketAddr>() {
        return Some(a);
    }
    let host = authority.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))
}

/// What an edge asks of the helper under `cfg`, with Core at `core` (the edge builds it, and core
/// checks a setting against it before accepting it); an error when the
/// protected destinations or management endpoints, the built-in ones included, are more than one
/// request carries. Dropping any would lose a protection, so none is asked for.
pub fn request(cfg: &EdgeConfig, core: Option<SocketAddr>) -> Result<GatewayRequest, String> {
    let g = &cfg.unifi.gateway;
    let mut r = GatewayRequest {
        mode: g.mode,
        ..Default::default()
    };
    if g.mode == GatewayMode::Off {
        return Ok(r);
    }
    if let Some(reason) = &cfg.gateway_unavailable {
        return Err(reason.clone());
    }
    if let Some(c) = core {
        r.protect
            .push(protect(c.ip().to_string(), Some("tcp"), Some(c.port()), "core"));
        r.management.push(c);
    }
    for (id, u) in &cfg.upstreams {
        let proto = match u.protocol {
            UpstreamProtocol::Udp => None,
            _ => Some("tcp"),
        };
        // Plain DNS falls back to TCP: both.
        r.protect.push(protect(
            u.ip.to_string(),
            proto,
            Some(u.port),
            &format!("upstream {id}"),
        ));
    }
    for (id, p) in &cfg.proxies {
        r.protect.push(protect(
            p.address.ip().to_string(),
            Some("tcp"),
            Some(p.address.port()),
            &format!("proxy {id}"),
        ));
    }
    if let Some(c) = cfg
        .unifi
        .controller
        .as_ref()
        .and_then(|c| controller_addr(&c.url))
    {
        r.protect.push(protect(
            c.ip().to_string(),
            Some("tcp"),
            Some(c.port()),
            "controller",
        ));
    }
    for net in ["0.0.0.0/0", "::/0"] {
        r.protect.push(protect(net, Some("udp"), Some(123), "time"));
    }
    r.protect.extend(g.protect.iter().cloned());
    r.management
        .extend(g.management.iter().filter_map(|m| m.parse::<SocketAddr>().ok()));
    if r.management.len() > MAX_MANAGEMENT {
        return Err(format!(
            "{} management endpoints, Core included, are more than the {MAX_MANAGEMENT} the helper takes",
            r.management.len()
        ));
    }
    if r.protect.len() > MAX_PROTECTED {
        return Err(format!(
            "{} protected destinations, Core, upstreams, proxies, the controller and time included, \
             are more than the {MAX_PROTECTED} the helper takes",
            r.protect.len()
        ));
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_config::{Proxy, Upstream};

    #[test]
    fn unsupported_gateway_policies_leave_off_available() {
        let mut cfg = EdgeConfig {
            gateway_unavailable: Some("unsupported".into()),
            ..Default::default()
        };
        assert_eq!(request(&cfg, None), Ok(GatewayRequest::default()));
        for mode in [GatewayMode::Monitor, GatewayMode::Enforce] {
            cfg.unifi.gateway.mode = mode;
            assert_eq!(request(&cfg, None), Err("unsupported".into()));
        }
    }

    #[test]
    fn enforce_protects_core_upstreams_time_and_what_the_setting_adds() {
        let mut cfg = EdgeConfig::default();
        assert_eq!(
            request(&cfg, None),
            Ok(GatewayRequest::default()),
            "off asks nothing"
        );
        cfg.unifi.gateway = GatewayDestination {
            mode: GatewayMode::Enforce,
            protect: vec![protect("203.0.113.0/24", Some("tcp"), Some(443), "updates")],
            management: vec!["192.0.2.50:22".into(), "nonsense".into()],
        };
        cfg.upstreams.insert(
            "q9".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: "9.9.9.9".parse().unwrap(),
                port: 853,
                ..Default::default()
            },
        );
        cfg.upstreams.insert(
            "plain".into(),
            Upstream {
                protocol: UpstreamProtocol::Udp,
                ip: "2001:db8::53".parse().unwrap(),
                port: 53,
                ..Default::default()
            },
        );
        cfg.proxies.insert(
            "p".into(),
            serde_json::from_value::<Proxy>(
                serde_json::json!({"protocol": "http", "address": "198.51.100.3:3128"}),
            )
            .unwrap(),
        );
        cfg.unifi.controller = Some(crate::unifi::ControllerConfig {
            url: "https://192.0.2.1".into(),
            ..Default::default()
        });
        let core: SocketAddr = "192.0.2.10:8443".parse().unwrap();
        let r = request(&cfg, Some(core)).unwrap();
        assert_eq!(r.mode, GatewayMode::Enforce);
        let has = |net: &str, proto: Option<&str>, port: u16| {
            r.protect
                .iter()
                .any(|p| p.net == net && p.proto.as_deref() == proto && p.port == Some(port))
        };
        assert!(has("192.0.2.10", Some("tcp"), 8443), "core");
        assert!(has("9.9.9.9", Some("tcp"), 853), "DoT upstream");
        assert!(has("2001:db8::53", None, 53), "plain upstream, both protocols");
        assert!(has("198.51.100.3", Some("tcp"), 3128), "proxy");
        assert!(has("192.0.2.1", Some("tcp"), 443), "controller");
        assert!(
            has("0.0.0.0/0", Some("udp"), 123) && has("::/0", Some("udp"), 123),
            "time"
        );
        assert!(has("203.0.113.0/24", Some("tcp"), 443), "the setting's own");
        assert_eq!(r.management, vec![core, "192.0.2.50:22".parse().unwrap()]);
        // The scheme's case doesn't matter, as to the controller client.
        for (url, addr) in [
            ("HTTPS://192.0.2.1:8443", "192.0.2.1:8443"),
            ("https://[2001:db8::1]/", "[2001:db8::1]:443"),
        ] {
            assert_eq!(controller_addr(url), Some(addr.parse().unwrap()), "{url}");
        }
        // A controller by name isn't an address to protect.
        cfg.unifi.controller = Some(crate::unifi::ControllerConfig {
            url: "https://unifi.example".into(),
            ..Default::default()
        });
        assert!(
            !request(&cfg, Some(core))
                .unwrap()
                .protect
                .iter()
                .any(|p| p.why == "controller")
        );
    }

    /// The setting's own lists at their limits leave no room for the built-in protections:
    /// the request is refused whole, never cut short.
    #[test]
    fn a_request_too_long_for_the_helper_is_refused_whole() {
        let core: SocketAddr = "192.0.2.10:8443".parse().unwrap();
        let mut cfg = EdgeConfig::default();
        cfg.unifi.gateway.mode = GatewayMode::Enforce;
        cfg.unifi.gateway.protect = (0..MAX_PROTECTED)
            .map(|i| {
                protect(
                    format!("203.0.113.{}", i % 256),
                    Some("tcp"),
                    Some(443),
                    "updates",
                )
            })
            .collect();
        let e = request(&cfg, Some(core)).unwrap_err();
        assert!(e.contains("protected destinations"), "{e}");
        // Room for Core and time: taken whole.
        cfg.unifi.gateway.protect.truncate(MAX_PROTECTED - 3);
        let r = request(&cfg, Some(core)).unwrap();
        assert_eq!(r.protect.len(), MAX_PROTECTED);
        assert!(r.protect.iter().filter(|p| p.why == "updates").count() == MAX_PROTECTED - 3);
        // Sixteen endpoints of the setting's own, and Core: one too many.
        cfg.unifi.gateway.management = (0..MAX_MANAGEMENT)
            .map(|i| format!("192.0.2.{}:22", 50 + i))
            .collect();
        let e = request(&cfg, Some(core)).unwrap_err();
        assert!(e.contains("management endpoints"), "{e}");
        assert_eq!(request(&cfg, None).unwrap().management.len(), MAX_MANAGEMENT);
    }

    #[test]
    fn controller_addresses_parse() {
        assert_eq!(
            controller_addr("https://192.0.2.1"),
            Some("192.0.2.1:443".parse().unwrap())
        );
        assert_eq!(
            controller_addr("https://192.0.2.1:8443/x"),
            Some("192.0.2.1:8443".parse().unwrap())
        );
        assert_eq!(
            controller_addr("https://[2001:db8::1]"),
            Some("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(controller_addr("https://unifi.example"), None);
    }
}
