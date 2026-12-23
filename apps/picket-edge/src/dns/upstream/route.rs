//! Proxy routes (#66; decision record 0210): the named proxies the edge's config routes upstream
//! groups through, each built from its definition and the credentials the secrets envelope holds.
//!
//! - A routed member holds its proxy's [`Route`]. A config that changes the proxy's definition
//!   makes a new `Route`, so the members through it are made again with new connections
//!   ([`super::UpstreamPool::configure`]).
//! - Credentials resolve against the edge's secrets envelope, which arrives on its own channel
//!   ([`Routes::set_secrets`]): a rotation rebuilds the route's connector in place. A connection
//!   opened with the old credentials is closed before its next use ([`Route::is_current`]), and
//!   the next one authenticates with the new.
//! - A proxy whose credentials can't be resolved (a secret with no value) fails every connection
//!   through it. Nothing falls back to a direct connection.
//! - A connection that can't reach the proxy itself (TCP or its TLS) holds `proxy_unreachable`
//!   for the proxy (api.md §3) until a connection through it reaches it, so a proxy the edge
//!   can't reach shows as the proxy, not as its consumers' failures. An mTLS relay may refuse
//!   the client certificate after its handshake: the tunnel's first read says (#327). The attempt runs to its own
//!   deadline even when the query that started it gives up first, so a proxy that stalls is
//!   found too; a route the config replaced or removed reports nothing.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use arc_swap::ArcSwap;
use picket_api::edge_config::{Proxy, ProxyProtocol};
use picket_api::session::condition_kind;
use picket_proxy::{
    Credentials, Destination, HttpConnect, MtlsTunnel, ProxyTls, Socks5, StreamRoute, Tunnel,
};

/// A route's connector, built from its definition and resolved credentials.
pub struct Connector {
    credentials: Result<Option<Credentials>, String>,
    route: Result<StreamRoute, String>,
}

/// The connector a tunnel was opened with ([`Route::is_current`]).
#[derive(Clone)]
pub struct Opened(Arc<Connector>);

impl Opened {
    /// Whether both were opened with the same connector.
    pub fn same(&self, other: &Opened) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// One named proxy as the edge reaches it now.
pub struct Route {
    id: Arc<str>,
    def: Proxy,
    connector: ArcSwap<Connector>,
    conditions: Arc<crate::conditions::Conditions>,
    /// The config replaced or removed it: what its attempts find no longer speaks for the proxy.
    retired: AtomicBool,
}

impl Route {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The proxy's numeric address and port (next hop).
    pub fn address(&self) -> std::net::SocketAddr {
        self.def.address
    }

    /// Opens a tunnel to `destination` by `deadline`, with what it was opened with.
    pub async fn connect(
        self: &Arc<Self>,
        destination: Destination<'_>,
        deadline: Instant,
    ) -> Result<(Tunnel, Opened), String> {
        let connector = self.connector.load_full();
        if let Err(e) = &connector.route {
            return Err(format!("proxy {}: {e}", self.id));
        }
        let owned = match destination {
            Destination::Address(a) => Ok(a),
            Destination::Name { host, port } => Err((host.to_owned(), port)),
        };
        let (me, c) = (Arc::clone(self), Arc::clone(&connector));
        // Its own task: a caller that gives up first leaves it to finish by its deadline and
        // say what it found about the proxy.
        let outcome = tokio::spawn(async move {
            let Ok(route) = &c.route else {
                return Err(None);
            };
            let destination = match &owned {
                Ok(a) => Destination::Address(*a),
                Err((host, port)) => Destination::Name { host, port: *port },
            };
            let mut outcome = route.connect(destination, deadline).await;
            // A relay's refusal of the client certificate comes with the tunnel's first read.
            let settled = match &mut outcome {
                Ok(tunnel) => {
                    let me = Arc::clone(&me);
                    tunnel.on_first_read(move |r| me.observe(r)).is_ok()
                }
                Err(_) => false,
            };
            if !settled {
                me.observe(outcome.as_ref().map(drop));
            }
            outcome.map_err(Some)
        })
        .await
        .map_err(|e| format!("proxy {}: {e}", self.id))?;
        match outcome {
            Ok(tunnel) => Ok((tunnel, Opened(connector))),
            Err(Some(e)) => Err(format!("proxy {}: {e}", self.id)),
            Err(None) => Err(format!("proxy {}: no route", self.id)),
        }
    }

    /// What an attempt found out about the proxy itself: a refusal (the credentials, the port)
    /// or a failure beyond it shows the proxy reachable.
    fn observe(&self, outcome: Result<(), &picket_proxy::ProxyError>) {
        if self.retired.load(SeqCst) {
            return;
        }
        match outcome {
            Err(e) if e.proxy_unreachable() => {
                self.conditions.set(
                    condition_kind::PROXY_UNREACHABLE,
                    Some(&self.id),
                    Some(serde_json::json!({ "error": crate::diag::cap(e) })),
                );
                // Retired meanwhile: `Routes::configure` retires before it clears, so either its
                // clear came after this set, or this sees the route retired and takes it back.
                if self.retired.load(SeqCst) {
                    self.conditions
                        .clear(condition_kind::PROXY_UNREACHABLE, Some(&self.id));
                }
            }
            _ => self
                .conditions
                .clear(condition_kind::PROXY_UNREACHABLE, Some(&self.id)),
        }
    }

    /// Whether a tunnel opened with `opened` still has the route's credentials: one opened
    /// before a rotation isn't reused.
    pub fn is_current(&self, opened: &Opened) -> bool {
        Arc::ptr_eq(&self.connector.load(), &opened.0)
    }

    /// Rebuilds the connector when its credentials resolve to other values than before.
    fn rotate(&self, secrets: &BTreeMap<String, String>) {
        let credentials = credentials(&self.def, secrets);
        if self.connector.load().credentials != credentials {
            self.connector.store(Arc::new(connector(&self.def, credentials)));
        }
    }
}

/// The routes of the config in force.
pub struct Routes {
    inner: Mutex<Inner>,
    conditions: Arc<crate::conditions::Conditions>,
}

#[derive(Default)]
struct Inner {
    routes: HashMap<String, Arc<Route>>,
    secrets: Arc<BTreeMap<String, String>>,
}

impl Routes {
    pub fn new(conditions: Arc<crate::conditions::Conditions>) -> Self {
        Self {
            inner: Mutex::default(),
            conditions,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The route of proxy `id` in the config in force.
    pub fn get(&self, id: &str) -> Option<Arc<Route>> {
        self.lock().routes.get(id).cloned()
    }

    /// Applies a config's proxies: a proxy whose definition is unchanged keeps its route; an
    /// edited one gets a new route, and one no longer listed is dropped.
    pub fn configure(&self, proxies: &BTreeMap<String, Proxy>) {
        let mut g = self.lock();
        let secrets = Arc::clone(&g.secrets);
        let mut next = HashMap::new();
        for (id, def) in proxies {
            let route = match g.routes.remove(id) {
                Some(r) if r.def == *def => r,
                replaced => {
                    // An edited proxy's old route reports nothing more; the new one starts afresh.
                    if let Some(old) = replaced {
                        old.retired.store(true, SeqCst);
                        self.conditions.clear(condition_kind::PROXY_UNREACHABLE, Some(id));
                    }
                    Arc::new(Route {
                        id: id.as_str().into(),
                        def: def.clone(),
                        connector: ArcSwap::from_pointee(connector(def, credentials(def, &secrets))),
                        conditions: Arc::clone(&self.conditions),
                        retired: AtomicBool::new(false),
                    })
                }
            };
            next.insert(id.clone(), route);
        }
        // A proxy the config no longer names holds no condition, and its route reports none.
        for (id, route) in &g.routes {
            route.retired.store(true, SeqCst);
            self.conditions.clear(condition_kind::PROXY_UNREACHABLE, Some(id));
        }
        g.routes = next;
    }

    /// Sets the secret values credentials resolve against (the edge's envelope): a route whose
    /// credentials change gets a new connector.
    pub fn set_secrets(&self, values: Arc<BTreeMap<String, String>>) {
        let mut g = self.lock();
        for r in g.routes.values() {
            r.rotate(&values);
        }
        g.secrets = values;
    }

    /// On-demand reachability probe of `proxy` from this edge: checks the kernel route to the
    /// proxy's next-hop IP first (skipping without dialing when confirmed unreachable), then
    /// tests TCP/TLS reachability to the proxy itself.
    pub async fn probe_proxy(
        &self,
        proxy: &Proxy,
        route_selector: &picket_proxy::RouteSelector,
        deadline: Instant,
    ) -> (picket_api::session::ProxyProbeState, Option<String>) {
        use picket_api::session::ProxyProbeState;
        if let Some(skip) = route_selector.check_proxy(proxy.address.ip(), true).skip_reason() {
            return (ProxyProbeState::Skipped, Some(skip.description().to_string()));
        }
        let built = match proxy.protocol {
            ProxyProtocol::MtlsTunnel => {
                let secrets = Arc::clone(&self.lock().secrets);
                connector(proxy, credentials(proxy, &secrets))
            }
            _ => connector(proxy, Ok(None)),
        };
        let stream_route = match built.route {
            Ok(r) => r,
            Err(e) => return (ProxyProbeState::Unavailable, Some(e)),
        };
        match stream_route.reach(deadline).await {
            Ok(()) => (ProxyProbeState::Reachable, None),
            Err(e) => (ProxyProbeState::Unreachable, Some(crate::diag::cap(e))),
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

/// The proxy's credentials: a typed username as it is, a referenced one and the password
/// resolved; an mTLS relay's client key resolved.
fn credentials(proxy: &Proxy, secrets: &BTreeMap<String, String>) -> Result<Option<Credentials>, String> {
    if let Some(key) = &proxy.client_key {
        if proxy.username.is_some() || proxy.username_secret.is_some() || proxy.password.is_some() {
            return Err("a client key goes with no username or password".into());
        }
        return Ok(Some(Credentials::ClientKey(secret("client key", key, secrets)?)));
    }
    let username = match (&proxy.username, &proxy.username_secret) {
        (None, None) => None,
        (Some(u), None) => Some(u.clone()),
        (None, Some(r)) => Some(secret("username", r, secrets)?),
        (Some(_), Some(_)) => return Err("a username is typed or a secret, never both".into()),
    };
    match (username, &proxy.password) {
        (None, None) => Ok(None),
        (Some(u), Some(p)) => Ok(Some(Credentials::Basic(u, secret("password", p, secrets)?))),
        _ => Err("a username needs a password, and a password a username".into()),
    }
}

fn connector(p: &Proxy, credentials: Result<Option<Credentials>, String>) -> Connector {
    Connector {
        route: credentials.clone().and_then(|c| stream_route(p, c)),
        credentials,
    }
}

fn stream_route(p: &Proxy, credentials: Option<Credentials>) -> Result<StreamRoute, String> {
    let cap = |e: anyhow::Error| crate::diag::cap_chain(&e);
    let roots = || super::tls::roots(p.trust_store.as_deref(), p.mozilla_roots).map_err(cap);
    let basic = credentials.clone().and_then(Credentials::basic);
    match p.protocol {
        ProxyProtocol::Socks5 => Socks5::new(p.address, basic)
            .map(StreamRoute::Socks5)
            .map_err(cap),
        ProxyProtocol::Http => HttpConnect::new(p.address, None, basic)
            .map(StreamRoute::Connect)
            .map_err(cap),
        ProxyProtocol::Https => {
            let tls = ProxyTls::new(p.tls_server_name.as_deref(), roots()?).map_err(cap)?;
            HttpConnect::new(p.address, Some(tls), basic)
                .map(StreamRoute::Connect)
                .map_err(cap)
        }
        ProxyProtocol::MtlsTunnel => {
            let (Some(certificate), Some(Credentials::ClientKey(key))) = (&p.client_certificate, credentials)
            else {
                return Err("an mTLS relay needs its client certificate and key".into());
            };
            MtlsTunnel::new(
                p.address,
                p.tls_server_name.as_deref(),
                roots()?,
                certificate,
                &key,
            )
            .map(StreamRoute::Mtls)
            .map_err(cap)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conditions() -> Arc<crate::conditions::Conditions> {
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        crate::conditions::Conditions::new(logs)
    }

    fn proxies(json: serde_json::Value) -> BTreeMap<String, Proxy> {
        serde_json::from_value(json).unwrap()
    }

    fn built(r: &Route) -> bool {
        r.connector.load().route.is_ok()
    }

    #[test]
    fn edits_make_a_new_route_and_rotations_rebuild_it_in_place() {
        let routes = Routes::new(conditions());
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "http", "address": "127.0.0.1:3128",
                  "username": "u", "password": "${secret:proxy_pw}"},
            "q": {"protocol": "socks5", "address": "127.0.0.1:1080"},
        })));
        let p = routes.get("p").unwrap();
        let q = routes.get("q").unwrap();
        assert!(!built(&p), "no value for its password yet");
        let secrets = |v: &str| Arc::new(BTreeMap::from([("proxy_pw".to_owned(), v.to_owned())]));
        routes.set_secrets(secrets("one"));
        assert!(built(&p));
        assert!(
            Arc::ptr_eq(&routes.get("p").unwrap(), &p),
            "a rotation keeps the route"
        );
        // The same values again keep the connector; a rotation replaces it, and only the
        // rotated proxy's.
        let (p1, q1) = (Opened(p.connector.load_full()), Opened(q.connector.load_full()));
        routes.set_secrets(secrets("one"));
        assert!(p.is_current(&p1));
        routes.set_secrets(secrets("two"));
        assert!(!p.is_current(&p1), "opened with the old password");
        assert!(q.is_current(&q1), "an unrelated proxy keeps its connector");
        // The same definitions again: the same routes.
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "http", "address": "127.0.0.1:3128",
                  "username": "u", "password": "${secret:proxy_pw}"},
            "q": {"protocol": "socks5", "address": "127.0.0.1:1080"},
        })));
        assert!(Arc::ptr_eq(&routes.get("p").unwrap(), &p));
        // An edit is a new route, built with the values held; one no longer listed is gone.
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "http", "address": "127.0.0.1:3129",
                  "username": "u", "password": "${secret:proxy_pw}"},
        })));
        let p2 = routes.get("p").unwrap();
        assert!(!Arc::ptr_eq(&p2, &p));
        assert!(built(&p2));
        assert!(routes.get("q").is_none());
        drop(q);
    }

    /// A typed username stays a literal, even text that reads like a reference; a referenced
    /// one resolves against the envelope.
    #[test]
    fn typed_usernames_stay_literal_and_referenced_ones_resolve() {
        let secrets = BTreeMap::from([
            ("u".to_owned(), "from-envelope".to_owned()),
            ("p".to_owned(), "pw".to_owned()),
        ]);
        let one = |json: serde_json::Value| proxies(serde_json::json!({ "a": json }))["a"].clone();
        let typed = one(
            serde_json::json!({"protocol": "http", "address": "127.0.0.1:3128",
            "username": "${secret:u}", "password": "${secret:p}"}),
        );
        assert_eq!(
            credentials(&typed, &secrets).unwrap(),
            Some(Credentials::Basic("${secret:u}".to_owned(), "pw".to_owned()))
        );
        let referenced = one(
            serde_json::json!({"protocol": "http", "address": "127.0.0.1:3128",
            "username_secret": "${secret:u}", "password": "${secret:p}"}),
        );
        assert_eq!(
            credentials(&referenced, &secrets).unwrap(),
            Some(Credentials::Basic("from-envelope".to_owned(), "pw".to_owned()))
        );
        let both = one(
            serde_json::json!({"protocol": "http", "address": "127.0.0.1:3128",
            "username": "x", "username_secret": "${secret:u}", "password": "${secret:p}"}),
        );
        assert!(credentials(&both, &secrets).is_err());
        let literal_password = one(
            serde_json::json!({"protocol": "http", "address": "127.0.0.1:3128",
            "username": "x", "password": "pw"}),
        );
        assert!(
            credentials(&literal_password, &secrets).is_err(),
            "a password is always a reference"
        );
    }

    /// A route whose credentials can't be resolved fails its connections, naming the proxy.
    #[tokio::test]
    async fn an_unresolved_credential_fails_the_connection() {
        let routes = Routes::new(conditions());
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "socks5", "address": "127.0.0.1:1080",
                  "username": "u", "password": "${secret:gone}"},
        })));
        let err = routes
            .get("p")
            .unwrap()
            .connect(
                Destination::Address("192.0.2.53:853".parse().unwrap()),
                Instant::now() + std::time::Duration::from_secs(1),
            )
            .await
            .err()
            .unwrap();
        assert!(err.starts_with("proxy p: ") && err.contains("gone"), "{err}");
    }

    /// #66: a proxy that can't be reached holds `proxy_unreachable` until a connection through
    /// it reaches it; one that answers but refuses (its credentials, the port) is reachable; a
    /// proxy the config no longer names holds nothing.
    #[tokio::test]
    async fn an_unreachable_proxy_holds_its_condition_until_it_is_reached() {
        use picket_proxy::testkit::ports::bind_shared;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let conditions = conditions();
        let routes = Routes::new(Arc::clone(&conditions));
        // Bound but not listening: connections are refused, and nothing else gets the port, also
        // after the server below has closed.
        let port = bind_shared("127.0.0.1:0".parse().unwrap());
        let addr = port.local_addr().unwrap();
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "http", "address": addr.to_string()},
        })));
        let route = routes.get("p").unwrap();
        let soon = || Instant::now() + std::time::Duration::from_secs(2);
        let dest = Destination::Address("192.0.2.53:853".parse().unwrap());
        assert!(route.connect(dest, soon()).await.is_err());
        let held = || conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p"));
        assert!(held());
        // Back, refusing the port: it answered, so it is reachable.
        let listener = bind_shared(addr).listen(16).unwrap();
        let server = tokio::spawn(async move {
            for reply in [&b"HTTP/1.1 403 Forbidden\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\n\r\n"] {
                let (mut c, _) = listener.accept().await.unwrap();
                let mut buf = [0; 256];
                let _n = c.read(&mut buf).await.unwrap();
                c.write_all(reply).await.unwrap();
            }
        });
        let err = route.connect(dest, soon()).await.err().unwrap();
        assert!(err.contains("853"), "{err}");
        assert!(!held(), "it answered");
        assert!(route.connect(dest, soon()).await.is_ok());
        assert!(!held());
        server.await.unwrap();
        // Unreachable again, then gone from the config: nothing held.
        assert!(route.connect(dest, soon()).await.is_err());
        assert!(held());
        routes.configure(&BTreeMap::new());
        assert!(!held());
        // A route the config removed reports nothing, even what a late attempt finds.
        assert!(route.connect(dest, soon()).await.is_err());
        assert!(!held());
    }

    /// #66: an HTTPS proxy that takes TCP and never finishes its TLS is unreachable, and found
    /// so even when the query that tried it gave up first: the attempt runs to its own deadline.
    #[tokio::test]
    async fn a_stalled_proxy_is_found_after_its_caller_gave_up() {
        let conditions = conditions();
        let routes = Routes::new(Arc::clone(&conditions));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((c, _)) = listener.accept().await {
                held.push(c);
            }
        });
        routes.configure(&proxies(serde_json::json!({
            "p": {"protocol": "https", "address": addr.to_string(), "tls_server_name": "proxy.test"},
        })));
        let route = routes.get("p").unwrap();
        let deadline = Instant::now() + std::time::Duration::from_millis(400);
        let dest = Destination::Address("192.0.2.53:443".parse().unwrap());
        let gave_up = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            route.connect(dest, deadline),
        )
        .await;
        assert!(gave_up.is_err(), "the caller gave up first");
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        assert!(conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some("p")));
    }

    /// #327: an mTLS relay's route is built from its certificate and the envelope's key; a
    /// relay that refuses the client certificate holds `proxy_unreachable` once the tunnel's
    /// first read hears the refusal, and one that takes it clears the condition.
    #[tokio::test]
    async fn an_mtls_relay_that_refuses_the_certificate_is_unreachable() {
        use picket_proxy::testkit::TestRelay;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The relay's origin echoes one byte.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = origin.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = origin.accept().await {
                tokio::spawn(async move {
                    let b = c.read_u8().await.unwrap();
                    c.write_u8(b).await.unwrap();
                });
            }
        });
        let relay = TestRelay::start(to).await;
        let conditions = conditions();
        let routes = Routes::new(Arc::clone(&conditions));
        let (stranger, stranger_key) = TestRelay::stranger();
        routes.configure(&proxies(serde_json::json!({
            "known": {"protocol": "mtls_tunnel", "address": relay.addr.to_string(),
                      "tls_server_name": "relay.test", "trust_store": relay.root_pem,
                      "client_certificate": relay.client_pem, "client_key": "${secret:k}"},
            "stranger": {"protocol": "mtls_tunnel", "address": relay.addr.to_string(),
                      "tls_server_name": "relay.test", "trust_store": relay.root_pem,
                      "client_certificate": stranger, "client_key": "${secret:s}"},
        })));
        let known = routes.get("known").unwrap();
        assert!(!built(&known), "no key yet");
        routes.set_secrets(Arc::new(BTreeMap::from([
            ("k".to_owned(), relay.client_key_pem.replace('\n', "")),
            ("s".to_owned(), stranger_key),
        ])));
        assert!(built(&known), "a key without its line breaks");
        let soon = || Instant::now() + std::time::Duration::from_secs(5);
        let dest = Destination::Address("192.0.2.53:853".parse().unwrap());
        let held = |id: &str| conditions.is_set(condition_kind::PROXY_UNREACHABLE, Some(id));

        let (mut tunnel, _) = routes
            .get("stranger")
            .unwrap()
            .connect(dest, soon())
            .await
            .unwrap();
        tunnel.write_u8(7).await.unwrap();
        tunnel.flush().await.unwrap();
        assert!(tunnel.read_u8().await.is_err());
        assert!(held("stranger"));

        let (mut tunnel, _) = known.connect(dest, soon()).await.unwrap();
        tunnel.write_u8(7).await.unwrap();
        tunnel.flush().await.unwrap();
        assert_eq!(tunnel.read_u8().await.unwrap(), 7);
        assert!(!held("known"));
    }

    #[tokio::test]
    async fn probe_proxy_distinguishes_unavailable_build_from_failed_connection() {
        use picket_api::session::ProxyProbeState;
        let conditions = conditions();
        let routes = Routes::new(conditions);
        let route_selector = picket_proxy::RouteSelector::system();
        let deadline = Instant::now() + std::time::Duration::from_secs(2);

        // Missing mTLS client key secret makes the probe unavailable (not a failed connection).
        let mtls_missing_secret: Proxy = serde_json::from_value(serde_json::json!({
            "protocol": "mtls_tunnel",
            "address": "127.0.0.1:443",
            "client_certificate": "not-needed-yet",
            "client_key": "${secret:missing}"
        }))
        .unwrap();
        let (state, reason) = routes
            .probe_proxy(&mtls_missing_secret, &route_selector, deadline)
            .await;
        assert_eq!(state, ProxyProbeState::Unavailable);
        assert!(reason.is_some());

        // A refused connection (the port is bound, but doesn't listen) is an actual failed
        // connection (Unreachable).
        let closed = picket_proxy::testkit::ports::closed_port();
        let closed_addr = closed.local_addr().unwrap();
        let plain_closed: Proxy = serde_json::from_value(serde_json::json!({
            "protocol": "http",
            "address": closed_addr.to_string(),
        }))
        .unwrap();
        let (state, _) = routes.probe_proxy(&plain_closed, &route_selector, deadline).await;
        assert_eq!(state, ProxyProbeState::Unreachable);
    }
}
