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
//! keeps quiet unless it asked for something else before, which it takes back.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use picket_api::edge_config::{EdgeConfig, UpstreamProtocol};
use picket_api::gateway::{
    GatewayGrant, GatewayGrants, GatewayMode, GatewayRequest, GatewayStatus, Protected, state,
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

/// What the edge asks of the helper under `cfg`, with Core at `core`.
pub fn request(cfg: &EdgeConfig, core: Option<SocketAddr>) -> GatewayRequest {
    let g = &cfg.unifi.gateway;
    let mut r = GatewayRequest {
        mode: g.mode,
        ..Default::default()
    };
    if g.mode == GatewayMode::Off {
        return r;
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
    r.management.truncate(picket_api::gateway::MAX_MANAGEMENT);
    r.protect.truncate(picket_api::gateway::MAX_PROTECTED);
    r
}

/// [`request`] under the active config: none without one.
pub fn request_for(edge: &Edge) -> Option<GatewayRequest> {
    let active = edge.active();
    let cfg = active.config.as_ref()?;
    Some(request(&cfg.policy, edge.local.core_url.as_ref().map(|u| u.addr)))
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
    let mut asked = false;
    loop {
        if let Some(req) = request_for(&edge) {
            let mode = req.mode;
            if mode != GatewayMode::Off || asked {
                match gw.call::<_, GatewayStatus>(&edge, kind::GATEWAY, &req).await {
                    Ok(s) => {
                        asked = mode != GatewayMode::Off;
                        gw.mode.store(mode_byte(mode), Relaxed);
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
    fn enforce_protects_core_upstreams_time_and_what_the_setting_adds() {
        let mut cfg = EdgeConfig::default();
        assert_eq!(request(&cfg, None), GatewayRequest::default(), "off asks nothing");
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
        let r = request(&cfg, Some(core));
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
                .protect
                .iter()
                .any(|p| p.why == "controller")
        );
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
