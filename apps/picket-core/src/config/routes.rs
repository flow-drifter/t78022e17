//! Core's named proxies as its own DNS clients reach them (#66; decision record 0210): core's
//! resolver (hickory, through a group's [`GroupRoute`](picket_download::client::resolver::GroupRoute)),
//! and the cross-check, the DNSSEC audit and `dns` lookup providers (`lookups::clients::CoreDns`).
//!
//! - **Read when dialed.** Each connection reads the proxy's definition from the published
//!   references ([`super::shared::Refs::proxies`]) and its credentials from their sources, so an
//!   edit or a rotation reaches the next connection. Clients that keep connections (core's
//!   resolver) are rebuilt when the group's route changes: it names the proxy's definition and
//!   its credentials' revisions ([`super::shared::group_route`]).
//! - **No fallback.** A proxy that is gone, a credential with no value, or a proxy that fails
//!   fails the connection: nothing connects directly instead.
//! - **Reach.** A connection that can't reach or verify the proxy itself (TCP or its TLS) marks
//!   the proxy unreachable; one that reaches it (an answer, or the proxy refusing the
//!   credentials or the destination) marks it reachable again. Each change is sent once
//!   ([`ProxyDialer::reach_changes`]); core raises and resolves `proxy_unreachable` from them.
//!   When that write fails, core forgets what it knew of the proxy, so the next connection
//!   through it sends its state again and the alert is written then (#313).
//!   A dial runs in its own task to its own deadline, so a proxy that stalls is found even when
//!   the query that started it gave up first.
//!   An mTLS relay may refuse the client certificate after its handshake (#327): a tunnel
//!   through one is judged at its first read instead.
//! - **HTTP clients' reach** (#303). Feed and lookup providers' requests go through reqwest's
//!   proxy, which doesn't say which hop a failure was: an answer marks the proxy reachable, and
//!   a request that failed or was given up first has core check the proxy itself (TCP and an
//!   HTTPS proxy's TLS, [`StreamRoute::reach`]), at most once each [`PROBE_EVERY`] per proxy.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use picket_download::client::resolver::{Dialer, Dialers};
use picket_download::client::{HttpRoute, ProxyTrust};
use picket_proxy::{
    Credentials, Destination, HttpConnect, MtlsTunnel, ProxyTls, RouteSelector, RouteSkipReason, RouteStatus,
    Socks5, StreamRoute, Tunnel,
};
use tokio::time::Instant;

use super::model::{ProxyAuth, ProxyDef, ProxyProtocol};
use super::shared::{ProxyRef, Refs};
use super::sources::Sources;

/// Proxy `proxy` as the HTTP route of a provider's requests, with its `credentials` read and its
/// own certificate checked against `proxy_trust` (the public roots without one): core's route,
/// and `picket-provider-run`'s. Destinations keep the provider's roots inside the tunnel.
pub fn http_route(
    proxy: &ProxyDef,
    credentials: Option<Credentials>,
    proxy_trust: Option<ProxyTrust>,
) -> anyhow::Result<HttpRoute> {
    let basic = credentials.clone().and_then(Credentials::basic);
    match proxy.protocol {
        ProxyProtocol::Socks5 => Ok(HttpRoute::Socks5(Socks5::new(proxy.address, basic)?)),
        ProxyProtocol::Http | ProxyProtocol::Https => HttpRoute::connect_proxy(
            proxy.address,
            proxy.protocol == ProxyProtocol::Https,
            proxy.tls_server_name.as_deref(),
            basic,
        )?
        // Only the proxy's own certificate: destinations keep the provider's roots.
        .with_proxy_trust_store(proxy_trust),
        ProxyProtocol::MtlsTunnel => {
            let (
                Some(ProxyAuth::ClientCertificate {
                    client_certificate, ..
                }),
                Some(Credentials::ClientKey(key)),
            ) = (&proxy.authentication, credentials)
            else {
                anyhow::bail!("an mTLS relay needs its client certificate and key");
            };
            // The relay's own certificate, checked against its trust store (the public roots
            // without one); destinations keep the provider's roots inside its tunnel.
            let roots = picket_download::client::store_roots(
                proxy_trust.as_ref().map(|t| t.pem.as_str()),
                proxy_trust.as_ref().is_some_and(|t| t.mozilla_roots),
                &[],
                "the proxy's trust store",
            )?;
            Ok(HttpRoute::Relay(MtlsTunnel::new(
                proxy.address,
                proxy.tls_server_name.as_deref(),
                roots,
                client_certificate,
                &key,
            )?))
        }
    }
}

/// How often at most a proxy is checked after an HTTP client's failed request (module docs).
const PROBE_EVERY: Duration = Duration::from_secs(30);

/// How long such a check may take to reach the proxy.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Whether a proxy was reached (`Ok`), or why not, as a connection through it found.
pub type ReachChange = (String, Result<(), String>);

/// What core's connections found out about each proxy's reach, and where changes go.
struct Reach {
    /// Proxy → whether the last connection through it reached it.
    last: Mutex<HashMap<String, bool>>,
    /// Proxy → when an HTTP client's failed request last had it checked.
    probed: Mutex<HashMap<String, Instant>>,
    tx: tokio::sync::mpsc::UnboundedSender<ReachChange>,
    rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<ReachChange>>>,
}

impl Reach {
    /// Notes what a connection through `id` found, sending it when it changed.
    fn observe(&self, id: &str, outcome: Result<(), String>) {
        let reached = outcome.is_ok();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.insert(id.to_owned(), reached) != Some(reached) {
            #[expect(clippy::let_underscore_must_use, reason = "nobody listens in tests")]
            let _ = self.tx.send((id.to_owned(), outcome));
        }
    }
}

/// Dials through core's proxies (module docs).
#[derive(Clone)]
pub struct ProxyDialer {
    refs: Arc<ArcSwap<Refs>>,
    sources: Arc<Sources>,
    routes: Arc<RouteSelector>,
    reach: Arc<Reach>,
}

impl ProxyDialer {
    pub fn new(refs: Arc<ArcSwap<Refs>>, sources: Arc<Sources>) -> Arc<Self> {
        Self::with_routes(refs, sources, RouteSelector::system())
    }

    pub fn with_routes(
        refs: Arc<ArcSwap<Refs>>,
        sources: Arc<Sources>,
        routes: Arc<RouteSelector>,
    ) -> Arc<Self> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            refs,
            sources,
            routes,
            reach: Arc::new(Reach {
                last: Mutex::default(),
                probed: Mutex::default(),
                tx,
                rx: Mutex::new(Some(rx)),
            }),
        })
    }

    /// Checks whether Core is allowed to use proxy `id` and has a usable kernel route to its
    /// next-hop address.
    pub fn proxy_route_status(&self, id: &str) -> RouteStatus {
        let Some(p) = self.refs.load().proxies.get(id).cloned() else {
            return RouteStatus::Unknown;
        };
        self.routes
            .check_proxy(p.def.address.ip(), p.def.reachable_from.core)
    }

    /// Runs a single connectivity check from Core to proxy `id` without modifying reach alert state.
    pub async fn probe_once(
        &self,
        id: &str,
        deadline: Instant,
    ) -> (picket_api::session::ProxyProbeState, Option<String>) {
        use picket_api::session::ProxyProbeState;
        let Some(p) = self.refs.load().proxies.get(id).cloned() else {
            return (ProxyProbeState::Unreachable, Some("proxy does not exist".into()));
        };
        if !p.def.reachable_from.core {
            return (
                ProxyProbeState::Disabled,
                Some(RouteSkipReason::ProxyAccessDisabled.description().into()),
            );
        }
        if let Some(skip) = self.routes.check_proxy(p.def.address.ip(), true).skip_reason() {
            return (ProxyProbeState::Skipped, Some(skip.description().into()));
        }
        let route = match p.def.protocol {
            ProxyProtocol::MtlsTunnel => match tokio::time::timeout_at(deadline, self.route(id)).await {
                Ok(r) => r,
                Err(_) => Err("credentials weren't read in time".into()),
            },
            _ => Self::stream_route(&p, None),
        };
        let route = match route {
            Ok(route) => route,
            Err(e) => {
                return (
                    ProxyProbeState::Unreachable,
                    Some(crate::util::sanitize_for_message(&e, 300)),
                );
            }
        };
        match route.reach(deadline).await {
            Ok(()) => (ProxyProbeState::Reachable, None),
            Err(e) => (
                ProxyProbeState::Unreachable,
                Some(crate::util::sanitize_for_message(&e.to_string(), 300)),
            ),
        }
    }

    /// Forgets what connections found about proxies `keep` refuses (deleted ones): a proxy made
    /// again under the same id starts afresh.
    pub fn retain_reach(&self, keep: impl Fn(&str) -> bool) {
        self.reach
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| keep(id));
        self.reach
            .probed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| keep(id));
    }

    /// The changes of each proxy's reach (module docs), for the one consumer that takes them.
    pub fn reach_changes(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<ReachChange>> {
        self.reach
            .rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// This dialer as the options and routes of core's clients take it.
    pub fn dialers(self: &Arc<Self>) -> Dialers {
        Dialers(Arc::clone(self) as Arc<dyn Dialer>)
    }

    /// The credentials of `p` as its sources give them now.
    async fn credentials(&self, p: &ProxyRef) -> Result<Option<Credentials>, String> {
        let Some(auth) = &p.def.authentication else {
            return Ok(None);
        };
        let names: Vec<String> = auth.secret_fields().map(|(_, n)| n.clone()).collect();
        let values = self
            .sources
            .values(&names)
            .await
            .map_err(|e| format!("its credentials can't be read: {e}"))?;
        Ok(Some(auth.credentials(|n| values.get(n).cloned())?))
    }

    /// Proxy `id` as a stream route, read now: its credentials only with the definition they
    /// were read for, so a proxy edited meanwhile never gets them on its old endpoint.
    async fn route(&self, id: &str) -> Result<StreamRoute, String> {
        let now = || self.refs.load().proxies.get(id).cloned();
        let p = now().ok_or("it doesn't exist")?;
        let credentials = self.credentials(&p).await?;
        if now().as_ref() != Some(&p) {
            return Err("its definition changed while its credentials were read; try again".into());
        }
        Self::stream_route(&p, credentials)
    }

    /// Proxy `p` as a stream route with `credentials` (also `picket-provider-run`'s DNS route).
    pub fn stream_route(p: &ProxyRef, credentials: Option<Credentials>) -> Result<StreamRoute, String> {
        let msg = |e: anyhow::Error| format!("{e:#}");
        let roots = || {
            picket_download::client::store_roots(
                p.trust.pem.as_deref(),
                p.trust.mozilla_roots,
                &[],
                "the proxy's trust store",
            )
            .map_err(msg)
        };
        let basic = credentials.clone().and_then(Credentials::basic);
        Ok(match p.def.protocol {
            ProxyProtocol::Socks5 => StreamRoute::Socks5(Socks5::new(p.def.address, basic).map_err(msg)?),
            ProxyProtocol::Http => {
                StreamRoute::Connect(HttpConnect::new(p.def.address, None, basic).map_err(msg)?)
            }
            ProxyProtocol::Https => {
                let tls = ProxyTls::new(p.def.tls_server_name.as_deref(), roots()?).map_err(msg)?;
                StreamRoute::Connect(HttpConnect::new(p.def.address, Some(tls), basic).map_err(msg)?)
            }
            ProxyProtocol::MtlsTunnel => {
                let (
                    Some(ProxyAuth::ClientCertificate {
                        client_certificate, ..
                    }),
                    Some(Credentials::ClientKey(key)),
                ) = (&p.def.authentication, credentials)
                else {
                    return Err("an mTLS relay needs its client certificate and key".into());
                };
                StreamRoute::Mtls(
                    MtlsTunnel::new(
                        p.def.address,
                        p.def.tls_server_name.as_deref(),
                        roots()?,
                        client_certificate,
                        &key,
                    )
                    .map_err(msg)?,
                )
            }
        })
    }

    /// Opens a tunnel through proxy `id` to `destination` by `deadline`.
    pub async fn tunnel(&self, id: &str, destination: SocketAddr, deadline: Instant) -> io::Result<Tunnel> {
        if let Some(skip) = self.proxy_route_status(id).skip_reason() {
            return Err(io::Error::other(
                picket_download::client::resolver::RouteUnavailableError(skip),
            ));
        }
        let fail = |e: String| io::Error::other(format!("proxy {id}: {e}"));
        // Reading the proxy (its credentials from their sources) is bounded by the same deadline.
        let route = tokio::time::timeout_at(deadline, self.route(id))
            .await
            .map_err(|_| fail("its definition and credentials weren't read in time".into()))?
            .map_err(fail)?;
        let mut outcome = route.connect(Destination::Address(destination), deadline).await;
        // A relay's refusal of the client certificate comes with the tunnel's first read.
        let settled = match &mut outcome {
            Ok(tunnel) => {
                let (reach, id) = (Arc::clone(&self.reach), id.to_owned());
                tunnel
                    .on_first_read(move |r| reach.observe(&id, reached(r)))
                    .is_ok()
            }
            Err(_) => false,
        };
        if !settled {
            self.reach.observe(id, reached(outcome.as_ref().map(drop)));
        }
        outcome.map_err(|e| fail(e.to_string()))
    }

    /// Checks whether proxy `id` can be reached now (TCP and an HTTPS proxy's TLS; no
    /// credentials needed, but for an mTLS relay's client key) and notes what it found. A proxy
    /// that is gone isn't checked.
    async fn probe(&self, id: &str) {
        if self.proxy_route_status(id).skip_reason().is_some() {
            return;
        }
        let Some(p) = self.refs.load().proxies.get(id).cloned() else {
            return;
        };
        let route = match p.def.protocol {
            ProxyProtocol::MtlsTunnel => self.route(id).await,
            _ => Self::stream_route(&p, None),
        };
        let route = match route {
            Ok(route) => route,
            Err(e) => {
                tracing::debug!(proxy = %id, error = %e, "proxy can't be checked");
                return;
            }
        };
        let outcome = route.reach(Instant::now() + PROBE_TIMEOUT).await;
        self.reach.observe(id, reached(outcome.as_ref().map(drop)));
    }
}

/// Whether a connection's outcome reached the proxy: only a failure to reach or verify the proxy
/// itself (TCP or its TLS) didn't; a refusal (the credentials, the port) or a failure beyond it
/// did.
fn reached(outcome: Result<(), &picket_proxy::ProxyError>) -> Result<(), String> {
    match outcome {
        Err(e) if e.proxy_unreachable() => Err(e.to_string()),
        _ => Ok(()),
    }
}

impl Dialer for ProxyDialer {
    fn dial(
        &self,
        proxy: &str,
        destination: SocketAddr,
        deadline: Instant,
    ) -> BoxFuture<'static, io::Result<Tunnel>> {
        let me = self.clone();
        let proxy = proxy.to_owned();
        // Its own task: a caller that gives up first leaves the dial to finish by its deadline
        // and say what it found about the proxy.
        let dial = tokio::spawn(async move { me.tunnel(&proxy, destination, deadline).await });
        Box::pin(async move { dial.await.map_err(io::Error::other)? })
    }

    fn route_status(&self, proxy: &str) -> RouteStatus {
        self.proxy_route_status(proxy)
    }

    fn http_outcome(&self, proxy: &str, answered: bool) {
        if answered {
            self.reach.observe(proxy, Ok(()));
            return;
        }
        {
            let mut probed = self.reach.probed.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            if probed.get(proxy).is_some_and(|at| now < *at + PROBE_EVERY) {
                return;
            }
            probed.insert(proxy.to_owned(), now);
        }
        // Called from a dropped send too, perhaps as the runtime shuts down.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let me = self.clone();
        let proxy = proxy.to_owned();
        runtime.spawn(async move { me.probe(&proxy).await });
    }
}

/// The dedupe key of core's `proxy_unreachable` alert for proxy `id`.
pub fn unreachable_key(id: &str) -> String {
    format!("proxy_unreachable:{id}")
}

/// Raises `proxy_unreachable` for a proxy core's connections can't reach and resolves it once
/// one reaches it again or the proxy is deleted (#66). Core knows nothing of a proxy's reach
/// when it starts, so an alert an earlier run left open is resolved then; the next connection
/// that fails raises it again.
pub fn spawn_reach_alerts(state: crate::state::SharedState) {
    let Some(mut changes) = state.config.proxy_reach_changes() else {
        return;
    };
    tokio::spawn(async move {
        if let Err(e) = resolve_open(&state, |_| true).await {
            tracing::warn!(error = %e, "resolving proxy alerts left open failed");
        }
        let mut commits = state.config.subscribe();
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                changed = commits.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // A deleted proxy's alert ends, and what its connections found is forgotten.
                    let refs = state.config.refs();
                    if refs.loaded {
                        state.config.retain_proxy_reach(|id| refs.proxies.contains_key(id));
                    }
                    if refs.loaded
                        && let Err(e) = resolve_open(&state, |id| !refs.proxies.contains_key(id)).await
                    {
                        tracing::warn!(error = %e, "resolving a deleted proxy's alert failed");
                    }
                }
                change = changes.recv() => {
                    let Some((id, outcome)) = change else { return };
                    let key = unreachable_key(&id);
                    let done = match outcome {
                        Ok(()) => state.alerts.resolve(&key, None).await.map(|_| ()),
                        // A proxy deleted meanwhile raises nothing.
                        Err(_) if !state.config.refs().proxies.contains_key(&id) => Ok(()),
                        Err(error) => state
                            .alerts
                            .raise(crate::alerts::RaiseSpec::new(
                                "proxy_unreachable",
                                crate::alerts::Severity::Warning,
                                key,
                                format!("Core can't reach proxy {id}; its connections through it fail (check the proxy's reachable_from)"),
                                serde_json::json!({"proxy": id, "error": crate::util::sanitize_for_message(&error, 300)}),
                            ))
                            .await
                            .map(|_| ()),
                    };
                    if let Err(e) = done {
                        tracing::warn!(proxy = %id, error = %e, "updating proxy_unreachable failed");
                        // The next connection through it sends what it finds again, and retries.
                        state.config.retain_proxy_reach(|p| p != id);
                    }
                }
            }
        }
    });
}

/// Resolves the open `proxy_unreachable` alerts of the proxies `which` selects.
async fn resolve_open(state: &crate::state::SharedState, which: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let keys: Vec<String> = state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT dedupe_key FROM alerts WHERE state = 'open' AND kind = 'proxy_unreachable'",
            )?;
            let keys = st
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(keys)
        })
        .await?;
    for key in keys {
        if key.strip_prefix("proxy_unreachable:").is_some_and(&which) {
            state.alerts.resolve(&key, None).await?;
        }
    }
    Ok(())
}
