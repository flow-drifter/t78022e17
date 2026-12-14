//! The edge's side of the gateway's destination access (#729): what it asks picket-edge-helper
//! for ([`request_for`]), the grants it adds from the gateway's own DNS answers
//! ([`GatewayClient::grant`]) and the preflight it reports (heartbeat `gateway`, condition
//! `gateway_destination`).
//!
//! The request protects, under Enforce, what the gateway can't do without whatever DNS
//! grants: Core (also the watchdog's endpoint), the config's upstreams and proxies, the
//! controller when its URL is an address, and time (NTP, any destination), beside the
//! setting's own `protect` entries (updates, remote management). Grants come only from answers
//! to queries proven to be the gateway's own ([`super::origin`]); nothing a client asks ever
//! reaches the gateway sets.
//!
//! The helper does the work and the watching: this loop only re-sends the request every
//! [`EVERY`] (so a restarted helper gets it again) and reads back the status. With mode off it
//! keeps quiet once the helper has taken an off, after the edge starts (the helper may still
//! hold what an earlier run asked) or after any other mode.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use picket_api::edge_config::{EdgeConfig, UpstreamProtocol};
use picket_api::gateway::{
    GatewayGrant, GatewayGrants, GatewayMode, GatewayRequest, GatewayStatus, MAX_MANAGEMENT, MAX_PROTECTED,
    Protected, state,
};
use picket_api::helper::{EnsureResponse, kind};
use picket_api::session::condition_kind::GATEWAY_DESTINATION;

use crate::dns::FwAddr;
use crate::edge::Edge;
use crate::firewall::conn::{Conn, ConnError};

/// How often the request is re-sent and the status read.
pub const EVERY: Duration = Duration::from_secs(5);
/// How long an answer waits for its grants.
pub const GRANT_WAIT: Duration = Duration::from_millis(250);
const CONNECT: Duration = Duration::from_secs(2);
const REQUEST: Duration = Duration::from_secs(5);
/// Shortest grant: a connection made right after the answer still finds it.
const MIN_GRANT_S: u32 = 30;

fn mode_byte(m: GatewayMode) -> u8 {
    match m {
        GatewayMode::Off => 0,
        GatewayMode::Monitor => 1,
        GatewayMode::Enforce => 2,
    }
}

/// The edge's gateway client.
#[derive(Default)]
pub struct GatewayClient {
    status: ArcSwapOption<GatewayStatus>,
    /// The mode last asked of the helper.
    mode: AtomicU8,
    conn: tokio::sync::Mutex<Option<Conn>>,
}

impl GatewayClient {
    /// The preflight as the helper last reported it; none while mode is off and nothing was
    /// asked.
    pub fn status(&self) -> Option<Arc<GatewayStatus>> {
        self.status.load_full()
    }

    /// Whether answers to the gateway's own queries become grants: Monitor counts against them,
    /// Enforce opens them.
    pub fn granting(&self) -> bool {
        self.mode.load(Relaxed) != 0
    }

    async fn call<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        edge: &Edge,
        k: &str,
        req: &Req,
    ) -> Result<Resp, ConnError> {
        let mut g = self.conn.lock().await;
        if g.is_none() {
            *g = Some(Conn::connect(&edge.fw.tuning.socket, CONNECT).await?);
        }
        let Some(c) = g.as_mut() else {
            return Err(ConnError::Io("no connection".into()));
        };
        let r = c.request(k, req, REQUEST, &mut |_| {}).await;
        if matches!(r, Err(ConnError::Io(_))) {
            *g = None;
        }
        r
    }

    /// Adds the addresses of an answer to the gateway's own query as grants, for their TTL (at
    /// least [`MIN_GRANT_S`]); waits at most [`GRANT_WAIT`]. False when the helper didn't take
    /// them all in time: the answer still goes, and UniFi's block decides.
    pub async fn grant(&self, edge: &Edge, addrs: &[FwAddr]) -> bool {
        if addrs.is_empty() {
            return true;
        }
        let g = GatewayGrants {
            entries: addrs
                .iter()
                .map(|a| GatewayGrant {
                    dst: a.ip,
                    timeout_s: a.client_ttl.max(MIN_GRANT_S),
                })
                .collect(),
        };
        match tokio::time::timeout(
            GRANT_WAIT,
            self.call::<_, EnsureResponse>(edge, kind::GATEWAY_GRANT, &g),
        )
        .await
        {
            Ok(Ok(r)) => r.ok,
            Ok(Err(e)) => {
                tracing::debug!("gateway grant: {e}");
                false
            }
            Err(_) => false,
        }
    }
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
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Ok(a) = authority.parse::<SocketAddr>() {
        return Some(a);
    }
    let host = authority.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))
}

/// What the edge asks of the helper under `cfg`, with Core at `core`; an error when the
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

/// The mode the active config asks for and [`request`] under it: none without a config.
pub fn request_for(edge: &Edge) -> Option<(GatewayMode, Result<GatewayRequest, String>)> {
    let active = edge.active();
    let cfg = active.config.as_ref()?;
    Some((
        cfg.policy.unifi.gateway.mode,
        request(&cfg.policy, edge.local.core_url.as_ref().map(|u| u.addr)),
    ))
}

/// Holds or clears `gateway_destination` for `status` (asked for `mode`): Enforce not in place,
/// or a rollback. Monitor only reports what it can't count, in the status.
fn report(edge: &Edge, mode: GatewayMode, status: Option<&GatewayStatus>, err: Option<&str>) {
    let (key, reasons) = match (mode, status, err) {
        (GatewayMode::Off, _, _) => (None, vec![]),
        (GatewayMode::Enforce, _, Some(e)) => (
            Some(state::UNAVAILABLE),
            vec![format!("the helper can't be reached: {e}")],
        ),
        (_, Some(s), None) if s.state == state::ROLLED_BACK => (Some(state::ROLLED_BACK), s.reasons.clone()),
        (GatewayMode::Enforce, Some(s), None) if s.state == state::UNAVAILABLE => {
            (Some(state::UNAVAILABLE), s.reasons.clone())
        }
        _ => (None, vec![]),
    };
    for k in [state::UNAVAILABLE, state::ROLLED_BACK] {
        if Some(k) != key {
            edge.conditions.clear(GATEWAY_DESTINATION, Some(k));
        }
    }
    if let Some(k) = key {
        edge.conditions.set(
            GATEWAY_DESTINATION,
            Some(k),
            Some(serde_json::json!({"mode": mode.as_str(), "reasons": reasons})),
        );
    }
}

/// Keeps the helper's gateway rules at what the active config asks for.
pub async fn run(edge: Arc<Edge>) -> anyhow::Result<()> {
    let gw = Arc::clone(&edge.gateway);
    // Whether the helper may hold a mode other than off. At start the edge can't know: the
    // helper may still hold what an earlier run asked.
    let mut asked = true;
    loop {
        if let Some((mode, want)) = request_for(&edge) {
            // A request that can't carry every protection places nothing: off, and reported.
            let (req, refused) = match want {
                Ok(r) => (r, None),
                Err(e) => (GatewayRequest::default(), Some(e)),
            };
            if req.mode != GatewayMode::Off || asked || refused.is_some() {
                match gw.call::<_, GatewayStatus>(&edge, kind::GATEWAY, &req).await {
                    Ok(s) => {
                        asked = req.mode != GatewayMode::Off;
                        gw.mode.store(mode_byte(req.mode), Relaxed);
                        let s = match refused {
                            Some(why) => GatewayStatus {
                                mode,
                                state: state::UNAVAILABLE.into(),
                                reasons: vec![why],
                                ..s
                            },
                            None => s,
                        };
                        report(&edge, mode, Some(&s), None);
                        gw.status.store((mode != GatewayMode::Off).then(|| Arc::new(s)));
                    }
                    Err(e) => {
                        let e = e.to_string();
                        report(&edge, mode, None, Some(&e));
                        gw.status.store(None);
                    }
                }
            } else {
                gw.mode.store(0, Relaxed);
                report(&edge, mode, None, None);
            }
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::{Proxy, Upstream};
    use picket_api::gateway::GatewayDestination;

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
        cfg.unifi.controller = Some(picket_api::unifi::ControllerConfig {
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
        // A controller by name isn't an address to protect.
        cfg.unifi.controller = Some(picket_api::unifi::ControllerConfig {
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
