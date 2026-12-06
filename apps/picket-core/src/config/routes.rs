//! Core's named proxies as its own clients reach them (#66; decision record 0210): core's
//! resolver and a lookup provider's `dns_group` (hickory, through [`ProxyDial`]), the `dns`
//! lookup providers, the cross-check and the DNSSEC audit (`lookups::clients::CoreDns`), and a
//! lookup provider's HTTP requests (`lookups::clients::CoreHttp`).
//!
//! - **Read when used.** A connection reads the proxy's definition from the published references
//!   ([`super::shared::Refs::proxies`]) and its credentials from their sources when it opens, so
//!   an edit or a rotation reaches the next connection. A definition's identity
//!   ([`super::shared::proxy_identity`]) is part of what clients built for it compare, so an
//!   edit replaces them; an HTTP route's identity covers its credentials too (a rotation
//!   rebuilds the provider's client before its next request).
//! - **No fallback.** A proxy that is gone, a credential with no value, or a proxy that fails
//!   fails the connection: nothing connects directly instead.
//! - **Which hop failed.** A connection that can't reach or verify the proxy itself (TCP or its
//!   TLS) counts against the proxy ([`ProxyRoutes::unreachable`]); one the proxy refused
//!   (authentication, the destination's port) or that failed beyond it (the destination's TLS
//!   or answer) is the consumer's failure, and shows the proxy reachable. An HTTP client hides
//!   the hop, so a failed connect there makes core check the proxy itself
//!   ([`RouteBook::connect_failed`]). Core raises `proxy_unreachable` for a proxy it can't
//!   reach (`crate::run`).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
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

/// How long a lookup provider's HTTP route keeps the credentials it read before reading them
/// again (a rotation through a source outside core reaches it within this).
const CREDENTIALS_FOR: Duration = Duration::from_secs(30);
/// The longest a check of whether a proxy can be reached takes.
const REACH_TIMEOUT: Duration = Duration::from_secs(5);
/// A proxy is checked at most this often after an HTTP client's failed connect.
const REACH_EVERY: Duration = Duration::from_secs(10);

/// Whether core reaches a proxy now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// When core's connections to it started failing to reach it; `None` while they reach it.
    pub failing_since: Option<Instant>,
    /// What the last failure said (never a credential).
    pub error: String,
    /// When it was last checked after an HTTP client's failed connect.
    checked: Option<Instant>,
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
    /// Proxy → (read at, identity with credentials, route): HTTP routes' credentials.
    http: Mutex<HashMap<String, (Instant, String, HttpRoute)>>,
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
            http: Mutex::new(HashMap::new()),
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
        self.reach.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Forgets the reachability of proxies that no longer exist.
    pub fn retain(&self, keep: impl Fn(&str) -> bool) {
        self.reach
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|id, _| keep(id));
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

    /// Proxy `id` as a stream route, its credentials read now.
    pub async fn stream_route(&self, id: &str) -> Result<StreamRoute, String> {
        let p = self.proxy(id)?;
        let credentials = self.credentials(&p).await?;
        let msg = |e: anyhow::Error| format!("proxy {id}: {e:#}");
        Ok(match p.def.protocol {
            ProxyProtocol::Socks5 => {
                StreamRoute::Socks5(Socks5::new(p.def.address, credentials).map_err(msg)?)
            }
            ProxyProtocol::Http => {
                StreamRoute::Connect(HttpConnect::new(p.def.address, None, credentials).map_err(msg)?)
            }
            ProxyProtocol::Https => StreamRoute::Connect(
                HttpConnect::new(p.def.address, Some(self.proxy_tls(&p)?), credentials).map_err(msg)?,
            ),
        })
    }

    /// Opens a tunnel through proxy `id` to `destination` by `deadline`, noting whether the
    /// proxy itself was reached (module docs).
    pub async fn dial(
        &self,
        id: &str,
        destination: Destination<'_>,
        deadline: Instant,
    ) -> io::Result<Tunnel> {
        let route = self.stream_route(id).await.map_err(io::Error::other)?;
        match route.connect(destination, deadline).await {
            Ok(t) => {
                self.reached(id);
                Ok(t)
            }
            Err(e) => {
                if e.proxy_unreachable() {
                    self.unreachable(id, &e.to_string());
                } else {
                    // It answered: refusing the credentials or the destination, or failing to
                    // reach the destination, is the consumer's failure, not the proxy's.
                    self.reached(id);
                }
                Err(io::Error::other(format!("proxy {id}: {e}")))
            }
        }
    }

    fn reached(&self, id: &str) {
        let mut g = self.reach.lock().unwrap_or_else(|p| p.into_inner());
        let r = g.entry(id.to_owned()).or_insert(Reach {
            failing_since: None,
            error: String::new(),
            checked: None,
        });
        r.failing_since = None;
        r.error.clear();
    }

    fn unreachable(&self, id: &str, error: &str) {
        let mut g = self.reach.lock().unwrap_or_else(|p| p.into_inner());
        let r = g.entry(id.to_owned()).or_insert(Reach {
            failing_since: None,
            error: String::new(),
            checked: None,
        });
        r.failing_since.get_or_insert_with(Instant::now);
        r.error = crate::util::sanitize_for_message(error, 300);
    }

    /// Checks proxy `id` itself (TCP and its TLS, no tunnel) and notes the result.
    pub async fn check(&self, id: &str) {
        let route = match self.stream_route(id).await {
            Ok(r) => r,
            Err(_) => return,
        };
        match route.reach(Instant::now() + REACH_TIMEOUT).await {
            Ok(()) => self.reached(id),
            Err(e) => self.unreachable(id, &e.to_string()),
        }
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
}

impl RouteBook for ProxyRoutes {
    fn dialer(&self, proxy: &str) -> Arc<dyn Dial> {
        let mut g = self.dialers.lock().unwrap_or_else(|p| p.into_inner());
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
            let p = me.proxy(&id)?;
            {
                let g = me.http.lock().unwrap_or_else(|p| p.into_inner());
                if let Some((at, identity, route)) = g.get(&id)
                    && at.elapsed() < CREDENTIALS_FOR
                    && identity.starts_with(&p.identity)
                {
                    return Ok((identity.clone(), route.clone()));
                }
            }
            let credentials = me.credentials(&p).await?;
            // The credentials' part of the identity is a hash: never a value.
            let digest = blake3::hash(format!("{credentials:?}").as_bytes()).to_hex();
            let identity = format!("{}:{}", p.identity, picket_api::ids::short_id(digest.as_str()));
            let trust = p.trust.pem.clone().map(|pem| ProxyTrust {
                pem,
                mozilla_roots: p.trust.mozilla_roots,
            });
            let route = match p.def.protocol {
                ProxyProtocol::Socks5 => HttpRoute::Socks5(
                    Socks5::new(p.def.address, credentials).map_err(|e| format!("proxy {id}: {e:#}"))?,
                ),
                ProxyProtocol::Http | ProxyProtocol::Https => HttpRoute::connect_proxy(
                    p.def.address,
                    p.def.protocol == ProxyProtocol::Https,
                    p.def.tls_server_name.as_deref(),
                    credentials,
                )
                .and_then(|r| r.with_proxy_trust_store(trust))
                .map_err(|e| format!("proxy {id}: {e:#}"))?,
            };
            me.http
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id, (Instant::now(), identity.clone(), route.clone()));
            Ok((identity, route))
        })
    }

    fn connect_failed(&self, proxy: &str) {
        {
            let mut g = self.reach.lock().unwrap_or_else(|p| p.into_inner());
            let r = g.entry(proxy.to_owned()).or_insert(Reach {
                failing_since: None,
                error: String::new(),
                checked: None,
            });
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

    fn resolver_group(&self, group: &str) -> Option<ResolverGroup> {
        let g = self.refs.load().resolver_groups.get(group).cloned()?;
        Some(self.attach(g))
    }
}
