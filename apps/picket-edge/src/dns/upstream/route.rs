//! Proxy routes (#66; decision record 0210): the named proxies the edge's config routes upstream
//! groups and lookup providers through, each built from its definition and the credentials the
//! secrets envelope holds.
//!
//! - A consumer holds the proxy's [`RouteSlot`], not a copy of the route: a proxy edit or a
//!   credential rotation replaces what the slot holds and moves its revision on, so the
//!   consumer's next connection uses it. A connection opened on an older revision is closed
//!   before its next use ([`RouteSlot::revision`]), so no query keeps an old proxy or credential.
//! - A proxy whose credentials can't be resolved (a secret with no value) fails every connection
//!   through it. Nothing falls back to a direct connection.
//! - A connection that can't reach the proxy itself (TCP or its TLS) holds `proxy_unreachable`
//!   for the proxy (api.md §3) until a connection through it succeeds: a proxy the edge can't
//!   reach shows as the proxy, not as its consumers' failures.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use arc_swap::ArcSwap;
use picket_api::edge_config::{Proxy, ProxyProtocol};
use picket_api::session::condition_kind;
use picket_proxy::{Destination, HttpConnect, ProxyTls, Socks5, StreamRoute, Tunnel};

use crate::conditions::Conditions;

/// A proxy's definition and its resolved credentials: what a route is built from. Never shown.
#[derive(Clone, PartialEq, Eq)]
struct Spec {
    proxy: Proxy,
    credentials: Option<(String, String)>,
}

struct State {
    revision: u64,
    spec: Result<Spec, String>,
    route: Result<StreamRoute, String>,
}

/// One named proxy as the edge reaches it now.
pub struct RouteSlot {
    id: Arc<str>,
    state: ArcSwap<State>,
    conditions: Arc<Conditions>,
    /// Set when the config no longer lists the proxy: nothing opens through it again.
    retired: AtomicBool,
    /// Serializes a connect's condition update with the slot's replacement and removal, so an
    /// attempt through a route since replaced or removed never sets or clears its condition.
    observe: Mutex<()>,
}

impl RouteSlot {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Moves on with each change to the proxy's definition or credentials: a connection opened
    /// on another revision is not reused.
    pub fn revision(&self) -> u64 {
        self.state.load().revision
    }

    /// Whether `revision` is the route this slot installs now: the proxy is still in the config
    /// and its definition and credentials haven't moved on.
    pub fn is_current(&self, revision: u64) -> bool {
        !self.retired.load(Relaxed) && self.revision() == revision
    }

    /// The proxy's address, when its route could be built.
    pub fn proxy_address(&self) -> Option<SocketAddr> {
        self.state
            .load()
            .route
            .as_ref()
            .ok()
            .map(StreamRoute::proxy_address)
    }

    /// Opens a tunnel to `destination` by `deadline`, with the revision it was opened on.
    pub async fn connect(
        &self,
        destination: Destination<'_>,
        deadline: Instant,
    ) -> Result<(Tunnel, u64), String> {
        let state = self.state.load_full();
        // A slot the config no longer lists opens nothing (an attempt already running when it
        // was removed is discarded after it connects).
        if self.retired.load(Relaxed) {
            return Err(format!("proxy {} is no longer in the config", self.id));
        }
        let route = state
            .route
            .as_ref()
            .map_err(|e| format!("proxy {}: {e}", self.id))?;
        let outcome = route.connect(destination, deadline).await;
        // What the attempt found out about the proxy, unless the route it went through was
        // replaced or removed meanwhile: that says nothing about the route installed now.
        {
            let _one = self.observe.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_current(state.revision) {
                match &outcome {
                    Err(e) if e.proxy_unreachable() => self.conditions.set(
                        condition_kind::PROXY_UNREACHABLE,
                        Some(&self.id),
                        Some(serde_json::json!({ "error": crate::diag::cap(e) })),
                    ),
                    // An answer, or a refusal of the credentials or the port, or a failure to
                    // reach the destination: the proxy itself can be reached.
                    Ok(_) | Err(_) => self
                        .conditions
                        .clear(condition_kind::PROXY_UNREACHABLE, Some(&self.id)),
                }
            }
        }
        match outcome {
            Ok(t) => Ok((t, state.revision)),
            Err(e) => Err(format!("proxy {}: {e}", self.id)),
        }
    }
}

/// The routes of the config in force.
pub struct Routes {
    slots: Mutex<HashMap<String, Arc<RouteSlot>>>,
    defs: Mutex<BTreeMap<String, Proxy>>,
    secrets: Mutex<Arc<BTreeMap<String, String>>>,
    next_revision: AtomicU64,
    conditions: Arc<Conditions>,
}

impl Routes {
    pub fn new(conditions: Arc<Conditions>) -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(HashMap::new()),
            defs: Mutex::new(BTreeMap::new()),
            secrets: Mutex::new(Arc::default()),
            next_revision: AtomicU64::new(1),
            conditions,
        })
    }

    /// The slot of proxy `id` in the config in force.
    pub fn slot(&self, id: &str) -> Option<Arc<RouteSlot>> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Applies a config's proxies: kept ids keep their slot (a changed definition moves its
    /// revision on); a proxy no longer listed drops its slot and its condition.
    pub fn configure(&self, proxies: &BTreeMap<String, Proxy>) {
        *self.defs.lock().unwrap_or_else(PoisonError::into_inner) = proxies.clone();
        self.rebuild();
    }

    /// Sets the secret values credentials resolve against (the edge's envelope); a rotated
    /// credential moves its proxy's revision on.
    pub fn set_secrets(&self, values: Arc<BTreeMap<String, String>>) {
        *self.secrets.lock().unwrap_or_else(PoisonError::into_inner) = values;
        self.rebuild();
    }

    fn rebuild(&self) {
        let defs = self.defs.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let secrets = Arc::clone(&self.secrets.lock().unwrap_or_else(PoisonError::into_inner));
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let gone: Vec<String> = slots
            .keys()
            .filter(|id| !defs.contains_key(*id))
            .cloned()
            .collect();
        for id in gone {
            if let Some(slot) = slots.remove(&id) {
                let _one = slot.observe.lock().unwrap_or_else(PoisonError::into_inner);
                slot.retired.store(true, Relaxed);
            }
            self.conditions
                .clear(condition_kind::PROXY_UNREACHABLE, Some(&id));
        }
        for (id, proxy) in &defs {
            let spec = spec(proxy, &secrets);
            if slots.get(id).is_some_and(|s| s.state.load().spec == spec) {
                continue;
            }
            let state = State {
                revision: self.next_revision.fetch_add(1, Relaxed),
                route: spec.as_ref().map_err(Clone::clone).and_then(build),
                spec,
            };
            match slots.get(id) {
                Some(slot) => {
                    let _one = slot.observe.lock().unwrap_or_else(PoisonError::into_inner);
                    slot.state.store(Arc::new(state));
                }
                None => {
                    slots.insert(
                        id.clone(),
                        Arc::new(RouteSlot {
                            id: id.as_str().into(),
                            state: ArcSwap::from_pointee(state),
                            conditions: Arc::clone(&self.conditions),
                            retired: AtomicBool::new(false),
                            observe: Mutex::new(()),
                        }),
                    );
                }
            }
        }
    }
}

/// A `${secret:name}` reference resolved against `secrets`.
fn secret(field: &str, value: &str, secrets: &BTreeMap<String, String>) -> Result<String, String> {
    let name = value
        .strip_prefix(picket_lookup::secrets::SECRET_PREFIX)
        .and_then(|t| t.strip_suffix('}'))
        .ok_or_else(|| format!("its {field} must be a secret reference"))?;
    secrets
        .get(name)
        .cloned()
        .ok_or_else(|| format!("its {field} secret {name:?} has no value on this edge"))
}

fn spec(proxy: &Proxy, secrets: &BTreeMap<String, String>) -> Result<Spec, String> {
    // A typed username is taken as it is; a referenced one resolves.
    let username = match (&proxy.username, &proxy.username_secret) {
        (None, None) => None,
        (Some(u), None) => Some(u.clone()),
        (None, Some(r)) => Some(secret("username", r, secrets)?),
        (Some(_), Some(_)) => return Err("a username is typed or a secret, never both".into()),
    };
    let credentials = match (username, &proxy.password) {
        (None, None) => None,
        (Some(u), Some(p)) => Some((u, secret("password", p, secrets)?)),
        _ => return Err("a username needs a password, and a password a username".into()),
    };
    Ok(Spec {
        proxy: proxy.clone(),
        credentials,
    })
}

fn build(spec: &Spec) -> Result<StreamRoute, String> {
    let p = &spec.proxy;
    let cap = |e: anyhow::Error| crate::diag::cap_chain(&e);
    let credentials = spec.credentials.clone();
    match p.protocol {
        ProxyProtocol::Socks5 => Socks5::new(p.address, credentials)
            .map(StreamRoute::Socks5)
            .map_err(cap),
        ProxyProtocol::Http => HttpConnect::new(p.address, None, credentials)
            .map(StreamRoute::Connect)
            .map_err(cap),
        ProxyProtocol::Https => {
            let config = super::tls::client_config(p.trust_store.as_deref(), p.mozilla_roots, &[], false)
                .map_err(cap)?;
            let tls = ProxyTls::new(p.address, p.tls_server_name.as_deref(), &config).map_err(cap)?;
            HttpConnect::new(p.address, Some(tls), credentials)
                .map(StreamRoute::Connect)
                .map_err(cap)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conditions() -> Arc<Conditions> {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        Conditions::new(logs)
    }

    fn proxy(json: serde_json::Value) -> BTreeMap<String, Proxy> {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn edits_and_rotations_move_the_revision_and_unresolved_credentials_fail() {
        let routes = Routes::new(conditions());
        routes.configure(&proxy(serde_json::json!({
            "p": {"protocol": "http", "address": "127.0.0.1:3128",
                  "username": "u", "password": "${secret:proxy_pw}"},
            "q": {"protocol": "socks5", "address": "127.0.0.1:1080"},
        })));
        let p = routes.slot("p").unwrap();
        let q = routes.slot("q").unwrap();
        assert!(p.proxy_address().is_none(), "no value for its password yet");
        let (r0, q0) = (p.revision(), q.revision());
        routes.set_secrets(Arc::new([("proxy_pw".into(), "one".into())].into()));
        assert_eq!(p.proxy_address(), Some("127.0.0.1:3128".parse().unwrap()));
        let r1 = p.revision();
        assert!(r1 > r0);
        assert_eq!(q.revision(), q0, "an unrelated proxy keeps its revision");
        // The same values again: nothing moves.
        routes.set_secrets(Arc::new([("proxy_pw".into(), "one".into())].into()));
        assert_eq!(p.revision(), r1);
        routes.set_secrets(Arc::new([("proxy_pw".into(), "two".into())].into()));
        assert!(p.revision() > r1, "a rotation is a new revision");
        assert_eq!(q.revision(), q0);
        // Gone from the config: no slot.
        routes.configure(&proxy(serde_json::json!({
            "q": {"protocol": "socks5", "address": "127.0.0.1:1080"},
        })));
        assert!(routes.slot("p").is_none());
        assert!(Arc::ptr_eq(&routes.slot("q").unwrap(), &q));
    }

    /// A typed username stays a literal, even text that reads like a reference; a referenced
    /// one resolves against the envelope.
    #[test]
    fn typed_usernames_stay_literal_and_referenced_ones_resolve() {
        let secrets = BTreeMap::from([
            ("u".to_owned(), "from-envelope".to_owned()),
            ("p".to_owned(), "pw".to_owned()),
        ]);
        let typed = proxy(
            serde_json::json!({"a": {"protocol": "http", "address": "127.0.0.1:3128",
            "username": "${secret:u}", "password": "${secret:p}"}}),
        );
        let s = spec(&typed["a"], &secrets).unwrap();
        assert_eq!(s.credentials, Some(("${secret:u}".to_owned(), "pw".to_owned())));
        let referenced = proxy(
            serde_json::json!({"a": {"protocol": "http", "address": "127.0.0.1:3128",
            "username_secret": "${secret:u}", "password": "${secret:p}"}}),
        );
        let s = spec(&referenced["a"], &secrets).unwrap();
        assert_eq!(s.credentials, Some(("from-envelope".to_owned(), "pw".to_owned())));
        let both = proxy(
            serde_json::json!({"a": {"protocol": "http", "address": "127.0.0.1:3128",
            "username": "x", "username_secret": "${secret:u}", "password": "${secret:p}"}}),
        );
        assert!(spec(&both["a"], &secrets).is_err());
        let literal_password = proxy(
            serde_json::json!({"a": {"protocol": "http", "address": "127.0.0.1:3128",
            "username": "x", "password": "pw"}}),
        );
        assert!(
            spec(&literal_password["a"], &secrets).is_err(),
            "a password is always a reference"
        );
    }

    /// A proxy that answers but refuses (its credentials, the port) is reachable: the condition
    /// a failure to reach it held ends.
    #[tokio::test]
    async fn a_refusal_from_a_reachable_proxy_ends_its_unreachable_condition() {
        let conditions = conditions();
        let routes = Routes::new(Arc::clone(&conditions));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        routes.configure(&proxy(
            serde_json::json!({"p": {"protocol": "http", "address": addr.to_string()}}),
        ));
        let slot = routes.slot("p").unwrap();
        let soon = || Instant::now() + std::time::Duration::from_secs(2);
        let dest = Destination::Address("192.0.2.53:853".parse().unwrap());
        assert!(slot.connect(dest, soon()).await.is_err());
        assert!(conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p")));
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = [0; 256];
            let _n = c.read(&mut buf).await.unwrap();
            c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await.unwrap();
        });
        let err = slot.connect(dest, soon()).await.unwrap_err();
        assert!(err.contains("853"), "{err}");
        assert!(
            !conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p")),
            "it answered"
        );
    }

    #[tokio::test]
    async fn an_unreachable_proxy_holds_its_condition_until_a_connection_succeeds() {
        let conditions = conditions();
        let routes = Routes::new(Arc::clone(&conditions));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        routes.configure(&proxy(serde_json::json!({
            "p": {"protocol": "http", "address": addr.to_string()},
        })));
        let slot = routes.slot("p").unwrap();
        let soon = || Instant::now() + std::time::Duration::from_secs(2);
        let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
        let err = slot.connect(dest, soon()).await.unwrap_err();
        assert!(err.starts_with("proxy p: "), "{err}");
        assert!(conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p")));
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = [0; 256];
            let n = c.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"CONNECT 192.0.2.53:443 "));
            c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });
        slot.connect(dest, soon()).await.unwrap();
        assert!(!conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p")));
    }
}
