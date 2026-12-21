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
//!   Only the endpoint core uses now counts: each publication gives a proxy an epoch
//!   ([`ProxyRef::epoch`]), kept while its connection and its reach from core stay as they were,
//!   new when they change or the proxy is deleted and made again. Every connection, and every
//!   HTTP client ([`picket_download::client::ProxyWatch`]), reports with the epoch it was made
//!   for, so one through an earlier endpoint, or one core may no longer use, finds nothing. When
//!   a commit ends the epoch, core forgets what it found and the alert ends; a connection
//!   through the endpoint core uses then raises it again. An edit that leaves the endpoint as it
//!   is (the name, the edges that reach it) keeps the epoch and the alert.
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

/// Whether a proxy was reached (`Ok`), or why not, as a connection through it found: the
/// proxy, the epoch of the endpoint the connection used ([`ProxyRef::epoch`]), and the outcome.
pub type ReachChange = (String, u64, Result<(), String>);

/// The epoch of proxy `id` as core may use it now: while it exists and is reachable from core.
fn epoch_now(refs: &Refs, id: &str) -> Option<u64> {
    refs.proxies
        .get(id)
        .filter(|p| p.def.reachable_from.core)
        .map(|p| p.epoch)
}

/// What core's connections found out about each proxy's reach, and where changes go.
struct Reach {
    /// The proxies core uses now, as published with each commit.
    refs: Arc<ArcSwap<Refs>>,
    /// Proxy → the epoch the last connection through it used, and whether it reached it.
    last: Mutex<HashMap<String, (u64, bool)>>,
    /// Proxy → the epoch an HTTP client's failed request last had checked, and when.
    probed: Mutex<HashMap<String, (u64, Instant)>>,
    tx: tokio::sync::mpsc::UnboundedSender<ReachChange>,
    rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<ReachChange>>>,
}

impl Reach {
    /// Whether `epoch` is proxy `id`'s as core may use it now.
    fn current(&self, id: &str, epoch: u64) -> bool {
        epoch_now(&self.refs.load(), id) == Some(epoch)
    }

    /// Notes what a connection through proxy `id` at `epoch` found, sending it when it changed.
    /// A connection through an endpoint core doesn't use now (module docs) finds nothing.
    fn observe(&self, id: &str, epoch: u64, outcome: Result<(), String>) {
        let reached = outcome.is_ok();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.current(id, epoch) {
            return;
        }
        if last.insert(id.to_owned(), (epoch, reached)) != Some((epoch, reached)) {
            #[expect(clippy::let_underscore_must_use, reason = "nobody listens in tests")]
            let _ = self.tx.send((id.to_owned(), epoch, outcome));
        }
    }

    /// Whether the last connection through proxy `id`, as core uses it now, couldn't reach it.
    fn unreachable(&self, id: &str) -> bool {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.get(id)
            .is_some_and(|&(epoch, reached)| !reached && self.current(id, epoch))
    }

    /// Whether the last connection through proxy `id` at `epoch` reached it: nothing noted (a
    /// failed alert write forgot it) is no answer.
    fn reached_last(&self, id: &str, epoch: u64) -> bool {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.get(id) == Some(&(epoch, true))
    }

    /// Whether an HTTP client's failed request through proxy `id` at `epoch` has it checked now:
    /// at most every [`PROBE_EVERY`] for one epoch, never for one core doesn't use now.
    fn probe_due(&self, id: &str, epoch: u64) -> bool {
        let mut probed = self.probed.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.current(id, epoch) {
            return false;
        }
        let now = Instant::now();
        if probed
            .get(id)
            .is_some_and(|&(e, at)| e == epoch && now < at + PROBE_EVERY)
        {
            return false;
        }
        probed.insert(id.to_owned(), (epoch, now));
        true
    }

    /// Forgets what connections found through endpoints core doesn't use now: a proxy moved,
    /// deleted, or made usable again starts afresh, its first failure checked at once.
    /// The references are read under each lock, as [`Reach::observe`] reads them, so an
    /// observation of a newer epoch is never taken for a stale one.
    fn forget_stale(&self) {
        {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            let refs = self.refs.load();
            last.retain(|id, (epoch, _)| epoch_now(&refs, id) == Some(*epoch));
        }
        let mut probed = self.probed.lock().unwrap_or_else(PoisonError::into_inner);
        let refs = self.refs.load();
        probed.retain(|id, (epoch, _)| epoch_now(&refs, id) == Some(*epoch));
    }

    /// Forgets what the last connection through proxy `id` found while it is still `(epoch,
    /// reached)`, so the next connection sends its state again.
    fn forget(&self, id: &str, epoch: u64, reached: bool) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.get(id) == Some(&(epoch, reached)) {
            last.remove(id);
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
            reach: Arc::new(Reach {
                refs: Arc::clone(&refs),
                last: Mutex::default(),
                probed: Mutex::default(),
                tx,
                rx: Mutex::new(Some(rx)),
            }),
            refs,
            sources,
            routes,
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
            return (ProxyProbeState::Unavailable, Some("proxy does not exist".into()));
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
                Ok(r) => r.map(|(_, route)| route),
                Err(_) => Err("credentials weren't read in time".into()),
            },
            _ => Self::stream_route(&p, None),
        };
        let route = match route {
            Ok(route) => route,
            Err(e) => {
                return (
                    ProxyProbeState::Unavailable,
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

    /// Forgets what connections found through endpoints core doesn't use now (module docs).
    pub fn forget_stale_reach(&self) {
        self.reach.forget_stale();
    }

    /// Whether the last connection through proxy `id`, as core uses it now, couldn't reach it.
    pub fn unreachable(&self, id: &str) -> bool {
        self.reach.unreachable(id)
    }

    /// The epoch ([`ProxyRef::epoch`]) of proxy `def` with its own certificate checked against
    /// `trust` (the public roots without one), as core may use it now, for an HTTP client built
    /// for that endpoint to report its requests with: `0`, never current, when core may not use
    /// it or the proxy has another endpoint now.
    pub fn epoch_of(&self, def: &ProxyDef, trust: Option<&ProxyTrust>) -> u64 {
        let trust = trust.map_or_else(super::trust::Roots::default, |t| {
            super::trust::Roots::of_store(Some(&t.pem), t.mozilla_roots)
        });
        self.refs
            .load()
            .proxies
            .get(&def.id)
            .filter(|p| p.def.reachable_from.core && p.same_endpoint_as(def, &trust))
            .map_or(0, |p| p.epoch)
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

    /// Proxy `id` as a stream route, read now, and the definition it was read for: its
    /// credentials only with that definition, so a proxy edited meanwhile never gets them on its
    /// old endpoint.
    async fn route(&self, id: &str) -> Result<(ProxyRef, StreamRoute), String> {
        let now = || self.refs.load().proxies.get(id).cloned();
        let p = now().ok_or("it doesn't exist")?;
        let credentials = self.credentials(&p).await?;
        if now().as_ref() != Some(&p) {
            return Err("its definition changed while its credentials were read; try again".into());
        }
        let route = Self::stream_route(&p, credentials)?;
        Ok((p, route))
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
        let (p, route) = tokio::time::timeout_at(deadline, self.route(id))
            .await
            .map_err(|_| fail("its definition and credentials weren't read in time".into()))?
            .map_err(fail)?;
        let mut outcome = route.connect(Destination::Address(destination), deadline).await;
        // A relay's refusal of the client certificate comes with the tunnel's first read.
        let settled = match &mut outcome {
            Ok(tunnel) => {
                let (reach, id, epoch) = (Arc::clone(&self.reach), id.to_owned(), p.epoch);
                tunnel
                    .on_first_read(move |r| reach.observe(&id, epoch, reached(r)))
                    .is_ok()
            }
            Err(_) => false,
        };
        if !settled {
            self.reach
                .observe(id, p.epoch, reached(outcome.as_ref().map(drop)));
        }
        outcome.map_err(|e| fail(e.to_string()))
    }

    /// Checks whether proxy `id` at `epoch` can be reached now (TCP and an HTTPS proxy's TLS;
    /// no credentials needed, but for an mTLS relay's client key) and notes what it found. A
    /// proxy that is gone, or at another epoch now, isn't checked.
    async fn probe(&self, id: &str, epoch: u64) {
        if self.proxy_route_status(id).skip_reason().is_some() {
            return;
        }
        let Some(p) = self.refs.load().proxies.get(id).cloned() else {
            return;
        };
        if p.epoch != epoch {
            return;
        }
        let route = match p.def.protocol {
            ProxyProtocol::MtlsTunnel => self.route(id).await,
            _ => Self::stream_route(&p, None).map(|route| (p, route)),
        };
        let (p, route) = match route {
            Ok(route) => route,
            Err(e) => {
                tracing::debug!(proxy = %id, error = %e, "proxy can't be checked");
                return;
            }
        };
        if p.epoch != epoch {
            return;
        }
        let outcome = route.reach(Instant::now() + PROBE_TIMEOUT).await;
        self.reach.observe(id, epoch, reached(outcome.as_ref().map(drop)));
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

    fn http_outcome(&self, proxy: &str, epoch: u64, answered: bool) {
        // An answer, or a failure, through an endpoint core doesn't use now (the client was
        // built for an earlier epoch) counts for nothing and checks nothing.
        if answered {
            self.reach.observe(proxy, epoch, Ok(()));
            return;
        }
        if !self.reach.probe_due(proxy, epoch) {
            return;
        }
        // Called from a dropped send too, perhaps as the runtime shuts down.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let me = self.clone();
        let proxy = proxy.to_owned();
        runtime.spawn(async move { me.probe(&proxy, epoch).await });
    }
}

/// The dedupe key of core's `proxy_unreachable` alert for proxy `id`.
pub fn unreachable_key(id: &str) -> String {
    format!("proxy_unreachable:{id}")
}

/// Raises `proxy_unreachable` for a proxy core's connections can't reach and resolves it once
/// one reaches it again, or once a commit deletes the proxy, moves its endpoint or leaves it out
/// of core's reach (#66, module docs). Core knows nothing of a proxy's reach when it starts, so an alert an
/// earlier run left open is resolved then; the next connection that fails raises it again.
pub fn spawn_reach_alerts(state: crate::state::SharedState) {
    let Some(mut changes) = state.config.proxy_reach_changes() else {
        return;
    };
    let dialer = state.config.proxy_dialer();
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
                    // What connections found through an endpoint core no longer uses is
                    // forgotten; an alert ends unless the last connection through the proxy as
                    // core uses it now failed.
                    if state.config.refs().loaded {
                        dialer.forget_stale_reach();
                        if let Err(e) = resolve_open(&state, |id| !dialer.unreachable(id)).await {
                            tracing::warn!(error = %e, "resolving a stale proxy alert failed");
                        }
                    }
                }
                change = changes.recv() => {
                    let Some((id, epoch, outcome)) = change else { return };
                    let key = unreachable_key(&id);
                    let reached = outcome.is_ok();
                    let done = match outcome {
                        // Through an endpoint core doesn't use now (the proxy moved, deleted, or
                        // left out of core's reach since): nothing, not even its message.
                        _ if !dialer.reach.current(&id, epoch) => Ok(()),
                        Ok(()) => state.alerts.resolve(&key, None).await.map(|_| ()),
                        // A later connection reached it: its own change resolves the alert.
                        Err(_) if dialer.reach.reached_last(&id, epoch) => Ok(()),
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
                        dialer.reach.forget(&id, epoch, reached);
                    }
                }
            }
        }
    });
}

/// Resolves the open `proxy_unreachable` alerts of the proxies `which` selects, and settles those
/// resolved by hand, which nothing would resolve again.
async fn resolve_open(state: &crate::state::SharedState, which: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let keys: Vec<String> = state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT dedupe_key FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1)
                   AND kind = 'proxy_unreachable'",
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

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::*;

    /// Proxy `relay` named `name` at `address`, reachable from core or not.
    fn relay(name: &str, address: &str, core: bool) -> ProxyRef {
        let def = serde_json::json!({"id": "relay", "name": name, "protocol": "http",
            "address": address, "reachable_from": {"core": core}});
        ProxyRef {
            def: serde_json::from_value(def).unwrap(),
            trust: Default::default(),
            epoch: 0,
        }
    }

    /// Publishes references that hold `proxy` alone, or no proxy, as a commit does, and returns
    /// the proxy's epoch.
    fn publish(refs: &ArcSwap<Refs>, proxy: Option<ProxyRef>) -> u64 {
        let mut proxies = std::collections::BTreeMap::new();
        if let Some(p) = proxy {
            proxies.insert(p.def.id.clone(), p);
        }
        let mut next = Refs {
            proxies,
            loaded: true,
            ..Refs::default()
        };
        next.carry_epochs(&refs.load());
        let epoch = next.proxies.get("relay").map_or(0, |p| p.epoch);
        refs.store(Arc::new(next));
        epoch
    }

    fn reach() -> (Arc<ArcSwap<Refs>>, Reach, UnboundedReceiver<ReachChange>) {
        let refs = Arc::new(ArcSwap::from_pointee(Refs::default()));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let reach = Reach {
            refs: Arc::clone(&refs),
            last: Mutex::default(),
            probed: Mutex::default(),
            tx,
            rx: Mutex::new(None),
        };
        (refs, reach, rx)
    }

    /// Whether each change sent since the last call reached the proxy, with its epoch.
    fn sent(rx: &mut UnboundedReceiver<ReachChange>) -> Vec<(u64, bool)> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|(_, epoch, outcome)| (epoch, outcome.is_ok()))
            .collect()
    }

    fn failed() -> Result<(), String> {
        Err("connection refused".into())
    }

    /// A failure that finishes after core's reach is turned off changes nothing; turned on again,
    /// the proxy starts afresh, so its next failure is sent though the last one before was too.
    #[test]
    fn a_proxy_left_out_of_cores_reach_forgets_and_ignores_late_outcomes() {
        let (refs, reach, mut rx) = reach();
        let on = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        reach.observe("relay", on, failed());
        assert_eq!(sent(&mut rx), [(on, false)]);
        assert!(reach.unreachable("relay"));

        let off = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", false)));
        assert_ne!(off, on);
        assert!(!reach.unreachable("relay"), "its alert ends");
        assert!(
            !reach.current("relay", on),
            "a queued change of the old epoch counts for nothing"
        );
        reach.forget_stale();
        reach.observe("relay", on, failed());
        assert!(sent(&mut rx).is_empty(), "a late failure raises nothing");
        assert!(!reach.probe_due("relay", on), "nor has it checked");

        let again = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        assert!(again != on && again != off, "made usable again: a new epoch");
        reach.forget_stale();
        reach.observe("relay", on, failed());
        assert!(sent(&mut rx).is_empty(), "a failure through the earlier epoch");
        reach.observe("relay", again, failed());
        assert_eq!(sent(&mut rx), [(again, false)], "its next failure is sent");
        assert!(reach.unreachable("relay"));
    }

    /// Commits that take the proxy out of core's reach and bring it back before core handles
    /// either (the commit watch coalesces them) still end the old endpoint's alert, and what was
    /// found through it keeps nothing from being sent.
    #[test]
    fn coalesced_commits_still_end_the_epoch() {
        let (refs, reach, mut rx) = reach();
        let on = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        reach.observe("relay", on, failed());
        assert_eq!(sent(&mut rx), [(on, false)]);
        publish(&refs, Some(relay("Relay", "192.0.2.1:3128", false)));
        let again = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        // Core handles the last commit only.
        reach.forget_stale();
        assert!(!reach.unreachable("relay"), "the old endpoint's alert ends");
        reach.observe("relay", on, failed());
        assert!(sent(&mut rx).is_empty(), "a late failure through the old epoch");
        reach.observe("relay", again, failed());
        assert_eq!(sent(&mut rx), [(again, false)], "the first failure since is sent");

        // Deleted and made again identically, coalesced likewise.
        publish(&refs, None);
        let recreated = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        assert_ne!(recreated, again, "made again: a new epoch, though it is the same");
        reach.forget_stale();
        assert!(!reach.unreachable("relay"));
        reach.observe("relay", again, Ok(()));
        reach.observe("relay", again, failed());
        assert!(sent(&mut rx).is_empty(), "outcomes from before the delete");
        reach.observe("relay", recreated, failed());
        assert_eq!(sent(&mut rx), [(recreated, false)]);

        // Moved and moved back, coalesced likewise.
        publish(&refs, Some(relay("Relay", "192.0.2.2:3128", true)));
        let back = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        assert_ne!(back, recreated, "moved back: a new epoch");
        reach.forget_stale();
        assert!(!reach.unreachable("relay"));
        reach.observe("relay", recreated, failed());
        assert!(sent(&mut rx).is_empty(), "a failure from before the moves");
        reach.observe("relay", back, failed());
        assert_eq!(sent(&mut rx), [(back, false)]);
    }

    /// A failed alert write forgets what was found, unless a newer change has replaced it.
    #[test]
    fn a_failed_write_forgets_only_what_it_wrote() {
        let (refs, reach, mut rx) = reach();
        let on = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        reach.observe("relay", on, failed());
        reach.observe("relay", on, Ok(()));
        assert_eq!(sent(&mut rx), [(on, false), (on, true)]);
        reach.forget("relay", on, false);
        reach.observe("relay", on, Ok(()));
        assert!(sent(&mut rx).is_empty(), "the newer change stays");
        assert!(reach.reached_last("relay", on));
        reach.forget("relay", on, true);
        assert!(
            !reach.reached_last("relay", on),
            "a failure queued after it still raises"
        );
        reach.observe("relay", on, Ok(()));
        assert_eq!(sent(&mut rx), [(on, true)], "sent again");
    }

    /// An outcome through an endpoint the proxy no longer has (another address, or the proxy
    /// deleted and made again) neither changes what core knows of the current one nor keeps its
    /// first outcome from being sent.
    #[test]
    fn an_outcome_through_an_earlier_endpoint_changes_nothing() {
        let (refs, reach, mut rx) = reach();
        let old = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        reach.observe("relay", old, failed());
        assert_eq!(sent(&mut rx), [(old, false)]);

        // Moved: before core handles the commit, and after.
        let new = publish(&refs, Some(relay("Relay", "192.0.2.2:3128", true)));
        assert!(!reach.unreachable("relay"), "the replaced endpoint's alert ends");
        reach.observe("relay", old, Ok(()));
        assert!(sent(&mut rx).is_empty(), "a stale answer (an HTTP client's too)");
        reach.observe("relay", new, failed());
        assert_eq!(sent(&mut rx), [(new, false)], "the new endpoint's first failure");
        reach.forget_stale();
        assert!(reach.unreachable("relay"), "its alert stays");
        reach.observe("relay", old, Ok(()));
        assert!(sent(&mut rx).is_empty(), "a stale answer");
        assert!(reach.unreachable("relay"));
        reach.observe("relay", new, Ok(()));
        reach.observe("relay", old, failed());
        assert_eq!(sent(&mut rx), [(new, true)], "a stale failure");
        assert!(!reach.unreachable("relay"));
    }

    /// An edit that leaves the endpoint as it is (its name, the edges that reach it) keeps the
    /// epoch: a valid alert stays open and what was found still counts.
    #[test]
    fn a_metadata_edit_keeps_the_epoch_and_the_alert() {
        let (refs, reach, mut rx) = reach();
        let on = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        reach.observe("relay", on, failed());
        assert_eq!(sent(&mut rx), [(on, false)]);
        let mut renamed = relay("Office relay", "192.0.2.1:3128", true);
        renamed.def.reachable_from.edges = crate::config::model::EdgeSet::Listed(vec!["e1".into()]);
        assert_eq!(publish(&refs, Some(renamed)), on);
        reach.forget_stale();
        assert!(reach.unreachable("relay"), "its alert stays open");
        reach.observe("relay", on, failed());
        assert!(sent(&mut rx).is_empty(), "nothing changed");
    }

    /// An HTTP client's failed request has the proxy checked at most once per interval for its
    /// own epoch; one through an earlier epoch checks nothing and throttles nothing.
    #[test]
    fn a_failed_http_request_through_an_earlier_endpoint_checks_nothing() {
        let (refs, reach, _rx) = reach();
        let old = publish(&refs, Some(relay("Relay", "192.0.2.1:3128", true)));
        assert!(reach.probe_due("relay", old));
        assert!(!reach.probe_due("relay", old), "throttled");
        let new = publish(&refs, Some(relay("Relay", "192.0.2.2:3128", true)));
        assert!(!reach.probe_due("relay", old), "a stale client's failure");
        assert!(
            reach.probe_due("relay", new),
            "the new endpoint's first failure is checked"
        );
        assert!(!reach.probe_due("relay", new));
        reach.forget_stale();
        assert!(
            !reach.probe_due("relay", new),
            "still throttled for its own epoch"
        );
    }
}
