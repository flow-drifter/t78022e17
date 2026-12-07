//! Core's named proxies as its own clients reach them (#66; decision record 0210): core's
//! resolver and a lookup provider's `dns_group` (hickory, through [`ProxyDial`]), the `dns`
//! lookup providers, the cross-check and the DNSSEC audit (`lookups::clients::CoreDns`), a
//! lookup provider's HTTP requests (`lookups::clients::CoreHttp`), and the feed providers' and
//! SQS triggers' HTTP clients (reach only: their routes are read per check, decision record
//! 0210).
//!
//! - **Read when used, by revision.** Each operation reads the proxy's definition from the
//!   published references ([`super::shared::Refs::proxies`]) and its credentials from their
//!   sources ([`ProxyRoutes::current`]); a change of either moves the proxy's revision on. A
//!   client built on an older revision is replaced before its next use: core's resolver rebuilds
//!   its members, a provider's HTTP client its connections, and a routed DoH session is opened
//!   again. A definition's identity ([`super::shared::proxy_identity`]) is part of what clients
//!   compare.
//! - **No fallback.** A proxy that is gone, a credential with no value, or a proxy that fails
//!   fails the operation: nothing connects directly instead.
//! - **Which hop failed.** An operation that can't reach or verify the proxy itself (TCP or its
//!   TLS) counts against the proxy; one the proxy refused (its authentication, the
//!   destination's port) or that failed beyond it (the destination, its TLS or its answer)
//!   shows the proxy reachable. An HTTP client hides the hop, so its failed connect makes core
//!   check the proxy itself ([`RouteBook::connect_failed`]), and its answer through it shows the
//!   proxy reached ([`RouteBook::reached`]). Core raises `proxy_unreachable` for a proxy it
//!   can't reach (`crate::run`).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures_util::future::BoxFuture;
use picket_download::client::resolver::{Dial, ResolverGroup, RouteBook, Routes};
use picket_download::client::{HttpRoute, ProxyTrust, Socks5};
use picket_proxy::{Destination, HttpConnect, ProxyTls, StreamRoute, Tunnel};
use tokio::time::Instant;

use super::model::{ProxyAuth, ProxyProtocol};
use super::shared::{ProxyRef, Refs};
use super::sources::Sources;

/// The longest a check of whether a proxy can be reached takes.
const REACH_TIMEOUT: Duration = Duration::from_secs(5);
/// A proxy is checked at most this often after an HTTP client's failed connect.
const REACH_EVERY: Duration = Duration::from_secs(10);
/// How often a proxy's definition and credentials are read before an edit meanwhile fails the
/// operation ([`ProxyRoutes::current`]).
const CURRENT_READS: usize = 3;

/// Whether core reaches a proxy now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// When core's operations through it started failing to reach it; `None` while they reach
    /// it.
    pub failing_since: Option<Instant>,
    /// What the last failure said (never a credential).
    pub error: String,
    /// Whether any operation went through it since core started (an alert left open by an
    /// earlier run is reconciled once one does).
    pub observed: bool,
    /// When it was last checked after an HTTP client's failed connect.
    checked: Option<Instant>,
    /// A check an HTTP client's answer started while it couldn't be reached is running.
    rechecking: bool,
}

/// A proxy as an operation reads it now.
pub struct Current {
    /// Moves on with a change of its definition or credentials.
    pub revision: u64,
    pub proxy: ProxyRef,
    pub credentials: Option<(String, String)>,
}

/// Core's proxies (module docs).
pub struct ProxyRoutes {
    me: Weak<ProxyRoutes>,
    refs: Arc<ArcSwap<Refs>>,
    sources: Arc<Sources>,
    /// Extra roots beside the Mozilla roots for an HTTPS proxy's own certificate (tests).
    extra_roots: ArcSwap<Vec<Vec<u8>>>,
    dialers: Mutex<HashMap<String, Arc<dyn Dial>>>,
    reach: Mutex<BTreeMap<String, Reach>>,
    /// Proxy → (what its definition and credentials hash to, its revision).
    revisions: Mutex<HashMap<String, (blake3::Hash, u64)>>,
    next_revision: AtomicU64,
}

impl ProxyRoutes {
    pub fn new(refs: Arc<ArcSwap<Refs>>, sources: Arc<Sources>) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            refs,
            sources,
            extra_roots: ArcSwap::from_pointee(vec![]),
            dialers: Mutex::new(HashMap::new()),
            reach: Mutex::new(BTreeMap::new()),
            revisions: Mutex::new(HashMap::new()),
            next_revision: AtomicU64::new(1),
        })
    }

    /// Extra roots for HTTPS proxies' own certificates (tests' local CAs).
    pub fn set_extra_roots(&self, roots: Vec<Vec<u8>>) {
        self.extra_roots.store(Arc::new(roots));
    }

    /// This registry as the route book core's clients take in their options.
    pub fn book(self: &Arc<Self>) -> Routes {
        Routes(Arc::clone(self) as Arc<dyn RouteBook>)
    }

    /// A group's route with its dialer attached (core's resolver, a provider's `dns_group`).
    pub fn attach(&self, mut group: ResolverGroup) -> ResolverGroup {
        if let Some(r) = &mut group.route {
            r.dial = Some(self.dialer(&r.proxy));
        }
        group
    }

    /// Whether core reaches each proxy it used (for `proxy_unreachable`).
    pub fn reach(&self) -> BTreeMap<String, Reach> {
        self.reach.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Forgets the reachability of proxies that no longer exist.
    pub fn retain(&self, keep: impl Fn(&str) -> bool) {
        self.reach
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| keep(id));
    }

    /// The revision core last read for proxy `id` (0 before any): what a lookup provider's
    /// spec carries, so a rotation gives it new connections.
    pub fn revision(&self, id: &str) -> u64 {
        self.revisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .map_or(0, |(_, r)| *r)
    }

    /// Reads proxies `ids` now (the lookup providers' own proxies, at a reload and each reach
    /// watch): true when a revision moved on, so a credential rotated in a source outside core
    /// reaches the clients that cache one. Other clients read their proxy at each operation.
    pub async fn refresh(&self, ids: impl IntoIterator<Item = String>) -> bool {
        let mut moved = false;
        for id in ids.into_iter().collect::<std::collections::BTreeSet<_>>() {
            let before = self.revision(&id);
            if let Ok(c) = self.current(&id).await {
                moved |= c.revision != before;
            }
        }
        moved
    }

    fn proxy(&self, id: &str) -> Result<ProxyRef, String> {
        self.refs
            .load()
            .proxies
            .get(id)
            .cloned()
            .ok_or_else(|| format!("proxy {id} doesn't exist"))
    }

    /// The credentials of `p` as its sources give them now.
    async fn credentials(&self, p: &ProxyRef) -> Result<Option<(String, String)>, String> {
        let Some(auth) = &p.def.authentication else {
            return Ok(None);
        };
        let names: Vec<String> = auth.secret_fields().map(|(_, n)| n.clone()).collect();
        let values = self
            .sources
            .values(&names)
            .await
            .map_err(|e| format!("proxy {}: its credentials can't be read: {e}", p.def.id))?;
        picket_lookup::secrets::remember_values(&values);
        let username = match auth {
            ProxyAuth::PlainUsername { username, .. } => username.clone(),
            ProxyAuth::SecretUsername { username_secret, .. } => values
                .get(username_secret)
                .cloned()
                .ok_or_else(|| format!("proxy {}: its username secret has no value", p.def.id))?,
        };
        let password = values
            .get(auth.password_secret())
            .cloned()
            .ok_or_else(|| format!("proxy {}: its password secret has no value", p.def.id))?;
        Ok(Some((username, password)))
    }

    /// Proxy `id` as an operation reads it now: its definition, credentials and revision.
    ///
    /// Credentials are only ever paired with the definition they were read for: one edited
    /// while they were read (another address, another reference) is read again, so a moved
    /// proxy never receives the credentials meant for its new endpoint through its old one. A
    /// credential that can't be read moves the revision on too (and fails the operation), so
    /// clients built on the credential as it was are replaced as for a rotation.
    pub async fn current(&self, id: &str) -> Result<Current, String> {
        for _ in 0..CURRENT_READS {
            let proxy = self.proxy(id)?;
            let credentials = self.credentials(&proxy).await;
            if !self.proxy(id).is_ok_and(|now| now.identity == proxy.identity) {
                continue;
            }
            let revision = self.revision_for(id, &proxy, credentials.as_ref());
            return Ok(Current {
                revision,
                proxy,
                credentials: credentials?,
            });
        }
        Err(format!(
            "proxy {id}: its definition changed while its credentials were read; try again"
        ))
    }

    /// The revision of proxy `id` with definition `proxy` and `credentials` as read (a hash,
    /// never a value, is what moves it on).
    fn revision_for(
        &self,
        id: &str,
        proxy: &ProxyRef,
        credentials: Result<&Option<(String, String)>, &String>,
    ) -> u64 {
        let mut h = blake3::Hasher::new();
        h.update(proxy.identity.as_bytes());
        match credentials {
            Ok(Some((u, p))) => {
                h.update(&[1]);
                h.update(&u64::try_from(u.len()).unwrap_or(u64::MAX).to_be_bytes());
                h.update(u.as_bytes());
                h.update(p.as_bytes());
            }
            Ok(None) => {}
            Err(_) => {
                h.update(&[2]);
            }
        }
        let hash = h.finalize();
        let mut g = self.revisions.lock().unwrap_or_else(PoisonError::into_inner);
        match g.get(id) {
            Some((seen, r)) if *seen == hash => *r,
            _ => {
                let r = self.next_revision.fetch_add(1, Relaxed);
                g.insert(id.to_owned(), (hash, r));
                r
            }
        }
    }

    fn proxy_tls(&self, p: &ProxyRef) -> Result<ProxyTls, String> {
        let roots = picket_download::client::store_roots(
            p.trust.pem.as_deref(),
            p.trust.mozilla_roots,
            &self.extra_roots.load(),
            "the proxy's trust store",
        )
        .map_err(|e| format!("proxy {}: {e:#}", p.def.id))?;
        let config = rustls::ClientConfig::builder_with_provider(crate::identity::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        ProxyTls::new(p.def.address, p.def.tls_server_name.as_deref(), &config)
            .map_err(|e| format!("proxy {}: {e:#}", p.def.id))
    }

    /// Proxy `id` as a stream route, read now, with its revision.
    pub async fn stream_route(&self, id: &str) -> Result<(StreamRoute, u64), String> {
        let c = self.current(id).await?;
        let msg = |e: anyhow::Error| format!("proxy {id}: {e:#}");
        let (p, credentials) = (&c.proxy, c.credentials);
        let route = match p.def.protocol {
            ProxyProtocol::Socks5 => {
                StreamRoute::Socks5(Socks5::new(p.def.address, credentials).map_err(msg)?)
            }
            ProxyProtocol::Http => {
                StreamRoute::Connect(HttpConnect::new(p.def.address, None, credentials).map_err(msg)?)
            }
            ProxyProtocol::Https => StreamRoute::Connect(
                HttpConnect::new(p.def.address, Some(self.proxy_tls(p)?), credentials).map_err(msg)?,
            ),
        };
        Ok((route, c.revision))
    }

    /// Opens a tunnel through proxy `id` to `destination` by `deadline`, noting whether the
    /// proxy itself was reached (module docs).
    pub async fn dial(
        &self,
        id: &str,
        destination: Destination<'_>,
        deadline: Instant,
    ) -> io::Result<Tunnel> {
        // Reading the proxy (its credentials from their sources) is bounded by the same
        // deadline; running out there says nothing about the proxy itself.
        let (route, revision) = tokio::time::timeout_at(deadline, self.stream_route(id))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("proxy {id}: its definition and credentials weren't read in time"),
                )
            })?
            .map_err(io::Error::other)?;
        match route.connect(destination, deadline).await {
            Ok(t) => {
                self.observe(id, revision, Ok(()));
                Ok(t)
            }
            Err(e) => {
                // Refusing the credentials or the destination, or failing to reach the
                // destination, is the consumer's failure: the proxy answered.
                self.observe(
                    id,
                    revision,
                    if e.proxy_unreachable() {
                        Err(e.to_string())
                    } else {
                        Ok(())
                    },
                );
                Err(io::Error::other(format!("proxy {id}: {e}")))
            }
        }
    }

    /// Notes what an operation through proxy `id` at `revision` found out about the proxy
    /// itself; nothing when the proxy moved on since (another endpoint, other credentials):
    /// that says nothing about it as it is now.
    pub fn observe(&self, id: &str, revision: u64, outcome: Result<(), String>) {
        let mut g = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
        if self.revision(id) != revision {
            return;
        }
        let r = g.entry(id.to_owned()).or_default();
        r.observed = true;
        match outcome {
            Ok(()) => {
                r.failing_since = None;
                r.error.clear();
            }
            Err(e) => {
                r.failing_since.get_or_insert_with(Instant::now);
                r.error = crate::util::sanitize_for_message(&e, 300);
            }
        }
    }

    /// Checks proxy `id` itself (TCP and its TLS, no tunnel) and notes the result.
    pub async fn check(&self, id: &str) {
        let Ok((route, revision)) = self.stream_route(id).await else {
            return;
        };
        let outcome = route
            .reach(Instant::now() + REACH_TIMEOUT)
            .await
            .map_err(|e| e.to_string());
        self.observe(id, revision, outcome);
    }
}

/// Dialing through one proxy (hickory's runtime, core's DNS client).
struct ProxyDial {
    routes: Weak<ProxyRoutes>,
    proxy: String,
}

impl Dial for ProxyDial {
    fn dial(&self, destination: SocketAddr, deadline: Instant) -> BoxFuture<'static, io::Result<Tunnel>> {
        let routes = self.routes.upgrade();
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let routes = routes.ok_or_else(|| io::Error::other("core is stopping"))?;
            routes
                .dial(&proxy, Destination::Address(destination), deadline)
                .await
        })
    }

    fn revision(&self) -> BoxFuture<'static, io::Result<u64>> {
        let routes = self.routes.upgrade();
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let routes = routes.ok_or_else(|| io::Error::other("core is stopping"))?;
            routes
                .current(&proxy)
                .await
                .map(|c| c.revision)
                .map_err(io::Error::other)
        })
    }
}

impl RouteBook for ProxyRoutes {
    fn dialer(&self, proxy: &str) -> Arc<dyn Dial> {
        let mut g = self.dialers.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(g.entry(proxy.to_owned()).or_insert_with(|| {
            Arc::new(ProxyDial {
                routes: self.me.clone(),
                proxy: proxy.to_owned(),
            })
        }))
    }

    fn http_route(&self, proxy: &str) -> BoxFuture<'static, Result<(String, HttpRoute), String>> {
        let me = self.me.upgrade();
        let id = proxy.to_owned();
        Box::pin(async move {
            let me = me.ok_or("core is stopping")?;
            // Read now, each operation: a rotation reaches the next request (#66).
            let c = me.current(&id).await?;
            let p = &c.proxy;
            let identity = format!("{}#{}", p.identity, c.revision);
            let trust = p.trust.pem.clone().map(|pem| ProxyTrust {
                pem,
                mozilla_roots: p.trust.mozilla_roots,
            });
            let route = match p.def.protocol {
                ProxyProtocol::Socks5 => HttpRoute::Socks5(
                    Socks5::new(p.def.address, c.credentials).map_err(|e| format!("proxy {id}: {e:#}"))?,
                ),
                ProxyProtocol::Http | ProxyProtocol::Https => HttpRoute::connect_proxy(
                    p.def.address,
                    p.def.protocol == ProxyProtocol::Https,
                    p.def.tls_server_name.as_deref(),
                    c.credentials,
                )
                .and_then(|r| r.with_proxy_trust_store(trust))
                .map_err(|e| format!("proxy {id}: {e:#}"))?,
            };
            Ok((identity, route))
        })
    }

    fn connect_failed(&self, proxy: &str) {
        {
            let mut g = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
            let r = g.entry(proxy.to_owned()).or_default();
            if r.checked.is_some_and(|t| t.elapsed() < REACH_EVERY) {
                return;
            }
            r.checked = Some(Instant::now());
        }
        let (Some(me), Ok(rt)) = (self.me.upgrade(), tokio::runtime::Handle::try_current()) else {
            return;
        };
        let id = proxy.to_owned();
        rt.spawn(async move { me.check(&id).await });
    }

    fn reached(&self, proxy: &str) {
        // An HTTP client's answer doesn't say which endpoint it came through: one core can't
        // reach now is checked itself (its current endpoint, one check at a time) rather than
        // cleared by it.
        // (failing, whether this answer starts the check)
        let (failing, start) = {
            let mut g = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
            match g.get_mut(proxy) {
                Some(r) if r.failing_since.is_some() => (true, !std::mem::replace(&mut r.rechecking, true)),
                _ => (false, false),
            }
        };
        if !failing {
            self.observe(proxy, self.revision(proxy), Ok(()));
            return;
        }
        let (true, Some(me), Ok(rt)) = (start, self.me.upgrade(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        let id = proxy.to_owned();
        rt.spawn(async move {
            me.check(&id).await;
            if let Some(r) = me
                .reach
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(&id)
            {
                r.rechecking = false;
            }
        });
    }

    fn revision_now(&self, proxy: &str) -> u64 {
        self.revision(proxy)
    }

    fn changes(&self) -> u64 {
        // Each new revision takes the next number.
        self.next_revision.load(Relaxed)
    }

    fn resolver_group(&self, group: &str) -> Option<ResolverGroup> {
        let g = self.refs.load().resolver_groups.get(group).cloned()?;
        Some(self.attach(g))
    }
}
