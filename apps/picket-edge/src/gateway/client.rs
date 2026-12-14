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
//! keeps quiet once the helper has confirmed an off, after the edge starts (the helper may still
//! hold what an earlier run asked) or after any other mode.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use picket_api::gateway::{
    GatewayGrant, GatewayGrants, GatewayMode, GatewayRequest, GatewayStatus, request, state,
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
    // Waiting for a preflight must not consume the grant deadline.
    control: tokio::sync::Mutex<Option<Conn>>,
    grants: tokio::sync::Mutex<Option<Conn>>,
}

impl GatewayClient {
    /// The last preflight, including a confirmed removal. Silence never proves Off.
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
        let socket = if k == kind::GATEWAY {
            &self.control
        } else {
            &self.grants
        };
        let mut g = socket.lock().await;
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
/// a rollback, or Off whose removal the helper hasn't confirmed. Monitor only reports what it
/// can't count, in the status.
fn report(edge: &Edge, mode: GatewayMode, status: Option<&GatewayStatus>, err: Option<&str>) {
    let (key, reasons) = match (mode, status, err) {
        (GatewayMode::Off, Some(s), None) if s.state == state::UNAVAILABLE => {
            (Some(state::UNAVAILABLE), s.reasons.clone())
        }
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
            // The helper may act on a request whose answer is lost.
            asked |= req.mode != GatewayMode::Off;
            if asked || refused.is_some() {
                match gw.call::<_, GatewayStatus>(&edge, kind::GATEWAY, &req).await {
                    Ok(s) => {
                        // Off is asked again until the helper confirms nothing of Picket's is
                        // left in the gateway's path.
                        let off_confirmed = s.state == state::OFF;
                        asked = req.mode != GatewayMode::Off || !off_confirmed;
                        gw.mode.store(mode_byte(req.mode), Relaxed);
                        let mut s = s;
                        if let Some(why) = refused {
                            s.mode = mode;
                            s.state = state::UNAVAILABLE.into();
                            s.reasons.push(why);
                        }
                        report(&edge, mode, Some(&s), None);
                        gw.status.store(Some(Arc::new(s)));
                    }
                    Err(e) if req.mode == GatewayMode::Off && gw.status().is_some() => {
                        // Losing the reply cannot confirm a previously failed removal.
                        asked = true;
                        let status = GatewayStatus {
                            mode,
                            state: state::UNAVAILABLE.into(),
                            reasons: vec![format!("Gateway rule removal is unconfirmed: {e}")],
                            ..Default::default()
                        };
                        report(&edge, mode, Some(&status), None);
                        gw.status.store(Some(Arc::new(status)));
                    }
                    Err(e) => {
                        report(&edge, mode, None, Some(&e.to_string()));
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
