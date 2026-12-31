//! Routed groups (#66) against local benign fixtures: DoT and DoH servers on loopback reached
//! through SOCKS5, HTTP and HTTPS CONNECT forwarders on loopback.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use picket_api::edge_config::EdgeConfig;
use picket_wire::WireName;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::places::Asker;
use super::{BREAKER_FAILURES, BREAKER_OPEN_MAX, ResolveRequest, Upstream, UpstreamPool, doh};
use crate::conditions::Conditions;
use crate::metrics::Metrics;

pub(super) const UPSTREAM: &str = "upstream.test";
const PROXY: &str = "proxy.test";

pub(super) fn identity(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>, String) {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::try_from(kp.serialize_der()).unwrap(),
        cert.pem(),
    )
}

pub(super) fn acceptor(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> tokio_rustls::TlsAcceptor {
    acceptor_offering(cert, key, alpn, rustls::DEFAULT_VERSIONS)
}

/// As [`acceptor`], offering only the TLS `versions`.
fn acceptor_offering(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    versions: Versions,
) -> tokio_rustls::TlsAcceptor {
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

type Versions = &'static [&'static rustls::SupportedProtocolVersion];

/// An answer to `q`: one A record at the question name.
pub(super) fn answer(q: &[u8]) -> Vec<u8> {
    let name_end = 12 + q[12..].iter().position(|b| *b == 0).unwrap() + 1;
    let mut a = q[..2].to_vec();
    a.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    a.extend_from_slice(&q[12..name_end + 4]);
    a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    a
}

/// A DNS server on loopback: its address, its certificate (PEM) and how many connections it
/// accepted.
struct Server {
    addr: SocketAddr,
    pem: String,
    accepts: Arc<AtomicUsize>,
}

async fn dot_server() -> Server {
    dot_server_offering(rustls::DEFAULT_VERSIONS).await
}

async fn dot_server_offering(versions: Versions) -> Server {
    let (cert, key, pem) = identity(UPSTREAM);
    let tls = acceptor_offering(cert, key, &[], versions);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counted.fetch_add(1, SeqCst);
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut s) = tls.accept(tcp).await else { return };
                loop {
                    let Ok(len) = s.read_u16().await else { return };
                    let mut q = vec![0; usize::from(len)];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    let a = answer(&q);
                    let mut framed = u16::try_from(a.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&a);
                    if s.write_all(&framed).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server { addr, pem, accepts }
}

async fn doh_server() -> Server {
    doh_server_offering(rustls::DEFAULT_VERSIONS).await
}

async fn doh_server_offering(versions: Versions) -> Server {
    let (cert, key, pem) = identity(UPSTREAM);
    let tls = acceptor_offering(cert, key, &[b"h2"], versions);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counted.fetch_add(1, SeqCst);
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(s) = tls.accept(tcp).await else { return };
                let svc =
                    hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                        let q = req.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .header("content-type", doh::DNS_MESSAGE)
                                .body(Full::new(Bytes::from(answer(&q))))
                                .unwrap(),
                        )
                    });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test server; the client may hang up"
                )]
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    Server { addr, pem, accepts }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Socks5,
    Http,
    Https,
}

/// Each tunnel's destination and the `Proxy-Authorization` it was sent.
type Tunnels = Arc<StdMutex<Vec<(String, Option<String>)>>>;

/// A forwarding proxy on loopback. It records each tunnel's destination (and the
/// `Proxy-Authorization` it was sent), and goes offline with every tunnel it holds.
struct Fixture {
    addr: SocketAddr,
    tunnels: Tunnels,
    /// HTTP(S): the `Proxy-Authorization` it requires, when set.
    require: Arc<StdMutex<Option<String>>>,
    stop: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
    /// HTTPS: its certificate (PEM), for the proxy's trust store.
    pem: String,
}

impl Fixture {
    /// Returns once the listener and every tunnel are closed.
    async fn offline(&mut self) {
        self.stop.notify_one();
        (&mut self.task).await.unwrap();
    }
}

async fn head<S: AsyncRead + Unpin>(s: &mut S) -> Option<String> {
    let mut h = Vec::new();
    while !h.ends_with(b"\r\n\r\n") {
        h.push(s.read_u8().await.ok()?);
    }
    String::from_utf8(h).ok()
}

/// HTTP CONNECT: the destination address and the authorization sent, or `None` after a refusal.
async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    require: &StdMutex<Option<String>>,
) -> Option<(SocketAddr, Option<String>)> {
    let h = head(s).await?;
    let target = h.strip_prefix("CONNECT ")?.split_once(' ')?.0.parse().ok()?;
    let auth = h
        .lines()
        .find_map(|l| l.strip_prefix("Proxy-Authorization: "))
        .map(str::to_owned);
    let wanted = require.lock().unwrap().clone();
    if wanted.is_some() && wanted != auth {
        s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .ok()?;
        return None;
    }
    s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .ok()?;
    s.flush().await.ok()?;
    Some((target, auth))
}

async fn socks5_connect<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> Option<SocketAddr> {
    let mut hello = [0; 3];
    s.read_exact(&mut hello).await.ok()?;
    s.write_all(&[5, 0]).await.ok()?;
    let mut req = [0; 4];
    s.read_exact(&mut req).await.ok()?;
    let ip: std::net::IpAddr = match req[3] {
        1 => {
            let mut b = [0; 4];
            s.read_exact(&mut b).await.ok()?;
            b.into()
        }
        4 => {
            let mut b = [0; 16];
            s.read_exact(&mut b).await.ok()?;
            b.into()
        }
        _ => return None,
    };
    let port = s.read_u16().await.ok()?;
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    Some(SocketAddr::new(ip, port))
}

async fn proxy(kind: Kind) -> Fixture {
    let (cert, key, pem) = identity(PROXY);
    let tls = acceptor(cert, key, &[b"http/1.1"]);
    let listener = picket_proxy::testkit::ports::listen_keeping_port("127.0.0.1:0".parse().unwrap()).await;
    let addr = listener.local_addr().unwrap();
    let tunnels = Arc::new(StdMutex::new(Vec::new()));
    let require = Arc::new(StdMutex::new(None));
    let (log, req) = (Arc::clone(&tunnels), Arc::clone(&require));
    let stop = Arc::new(tokio::sync::Notify::new());
    let stopped = Arc::clone(&stop);
    let task = tokio::spawn(async move {
        let mut held = JoinSet::new();
        loop {
            let (tcp, _) = tokio::select! {
                () = stopped.notified() => break,
                accepted = listener.accept() => accepted.unwrap(),
            };
            let (log, req, tls) = (Arc::clone(&log), Arc::clone(&req), tls.clone());
            held.spawn(async move {
                async fn relay<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, to: SocketAddr) {
                    let Ok(mut up) = TcpStream::connect(to).await else {
                        return;
                    };
                    #[expect(clippy::let_underscore_must_use, reason = "test relay")]
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                }
                match kind {
                    Kind::Socks5 => {
                        let mut s = tcp;
                        let Some(to) = socks5_connect(&mut s).await else {
                            return;
                        };
                        log.lock().unwrap().push((to.to_string(), None));
                        relay(s, to).await;
                    }
                    Kind::Http => {
                        let mut s = tcp;
                        let Some((to, auth)) = http_connect(&mut s, &req).await else {
                            return;
                        };
                        log.lock().unwrap().push((to.to_string(), auth));
                        relay(s, to).await;
                    }
                    Kind::Https => {
                        let Ok(mut s) = tls.accept(tcp).await else { return };
                        let Some((to, auth)) = http_connect(&mut s, &req).await else {
                            return;
                        };
                        log.lock().unwrap().push((to.to_string(), auth));
                        relay(s, to).await;
                    }
                }
            });
        }
        drop(listener);
        held.shutdown().await;
    });
    Fixture {
        addr,
        tunnels,
        require,
        stop,
        task,
        pem,
    }
}

fn proxy_json(kind: Kind, f: &Fixture) -> serde_json::Value {
    match kind {
        Kind::Socks5 => serde_json::json!({"protocol": "socks5", "address": f.addr.to_string()}),
        Kind::Http => serde_json::json!({"protocol": "http", "address": f.addr.to_string()}),
        Kind::Https => serde_json::json!({
            "protocol": "https", "address": f.addr.to_string(),
            "tls_server_name": PROXY, "trust_store": f.pem,
        }),
    }
}

fn upstream_json(protocol: &str, s: &Server) -> serde_json::Value {
    serde_json::json!({
        "protocol": protocol, "ip": "127.0.0.1", "port": s.addr.port(),
        "tls_host": UPSTREAM, "trust_store": s.pem,
    })
}

pub(super) fn edge_config(
    upstreams: serde_json::Value,
    groups: serde_json::Value,
    proxies: serde_json::Value,
) -> EdgeConfig {
    serde_json::from_value(serde_json::json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [],
        "upstreams": upstreams,
        "upstream_groups": groups,
        "proxies": proxies,
    }))
    .unwrap()
}

pub(super) fn pool() -> Arc<UpstreamPool> {
    let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
    UpstreamPool::new(Metrics::new(), Conditions::new(logs))
}

pub(super) fn ask(pool: &UpstreamPool, group: &str) -> ResolveRequest {
    ResolveRequest {
        group: pool.group(group).unwrap(),
        qname: WireName::from_text("routed.example").unwrap(),
        qtype: 1,
        qclass: 1,
        do_up: true,
        cd: false,
        exclude: None,
        reject_stale: false,
        asker: Asker::default(),
    }
}

fn member(pool: &UpstreamPool, upstream: &str, group: Option<&str>) -> Arc<Upstream> {
    Arc::clone(&pool.upstreams.load()[&(upstream.to_owned(), group.map(str::to_owned))])
}

/// A group with a SOCKS5, HTTP or HTTPS proxy sends its DoT and DoH members' queries through
/// it, to each member's configured IP; a direct group reusing the same upstreams stays direct,
/// and each route has its own actor (connections, breaker, RTT). Taking one proxy offline with
/// the destinations still reachable fails only that route's groups and connects nothing
/// directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routed_groups_tunnel_their_members_and_a_failed_route_fails_only_its_consumers() {
    let (dot, doh) = (dot_server().await, doh_server().await);
    let kinds = [Kind::Socks5, Kind::Http, Kind::Https];
    let mut fixtures = Vec::new();
    for kind in kinds {
        fixtures.push(proxy(kind).await);
    }
    let mut groups = serde_json::Map::new();
    let mut proxies = serde_json::Map::new();
    for (kind, f) in kinds.iter().zip(&fixtures) {
        let p = format!("{kind:?}").to_lowercase();
        proxies.insert(p.clone(), proxy_json(*kind, f));
        for m in ["dot", "doh"] {
            groups.insert(
                format!("{p}-{m}"),
                serde_json::json!({"upstreams": [m], "strategy": "failover", "proxy": p}),
            );
        }
    }
    for m in ["dot", "doh"] {
        groups.insert(
            format!("direct-{m}"),
            serde_json::json!({"upstreams": [m], "strategy": "failover"}),
        );
    }
    let cfg = edge_config(
        serde_json::json!({"dot": upstream_json("dot", &dot), "doh": upstream_json("doh", &doh)}),
        groups.into(),
        proxies.into(),
    );
    let pool = pool();
    assert_eq!(pool.configure(&cfg), Vec::<String>::new());

    for m in ["dot", "doh"] {
        let direct = pool.resolve(&ask(&pool, &format!("direct-{m}"))).await;
        assert!(direct.is_ok(), "direct-{m}");
    }
    let direct_accepts = (dot.accepts.load(SeqCst), doh.accepts.load(SeqCst));
    assert_eq!(direct_accepts, (1, 1), "one direct connection each");
    for (kind, f) in kinds.iter().zip(&fixtures) {
        let p = format!("{kind:?}").to_lowercase();
        for m in ["dot", "doh"] {
            let r = pool.resolve(&ask(&pool, &format!("{p}-{m}"))).await;
            assert_eq!(
                r.ok().map(|r| r.upstream.to_string()).as_deref(),
                Some(m),
                "{p}-{m}"
            );
            let routed = member(&pool, m, Some(&format!("{p}-{m}")));
            assert_eq!(routed.route.as_ref().map(|r| r.id()), Some(p.as_str()));
            assert!(!Arc::ptr_eq(&routed, &member(&pool, m, None)), "its own actor");
        }
        // Each tunnel went to the member's configured IP.
        let seen: Vec<String> = f.tunnels.lock().unwrap().iter().map(|t| t.0.clone()).collect();
        assert_eq!(seen, [dot.addr.to_string(), doh.addr.to_string()], "{kind:?}");
    }

    // The HTTP proxy goes offline; the servers stay reachable directly.
    fixtures[1].offline().await;
    let accepts = (dot.accepts.load(SeqCst), doh.accepts.load(SeqCst));
    for m in ["dot", "doh"] {
        let g = format!("http-{m}");
        assert!(
            pool.resolve(&ask(&pool, &g)).await.is_err(),
            "{g} fails with its proxy offline"
        );
    }
    assert_eq!(
        (dot.accepts.load(SeqCst), doh.accepts.load(SeqCst)),
        accepts,
        "nothing connected directly in its place"
    );
    // Only that route's consumers fail; the other routes and the direct groups still answer,
    // and the direct actors' health is untouched.
    for g in [
        "direct-dot",
        "direct-doh",
        "socks5-dot",
        "socks5-doh",
        "https-dot",
        "https-doh",
    ] {
        assert!(pool.resolve(&ask(&pool, g)).await.is_ok(), "{g}");
    }
    assert!(member(&pool, "dot", None).healthy());
    assert!(member(&pool, "dot", Some("socks5-dot")).healthy());
}

/// A plain member can't be routed, and a group naming a proxy the config doesn't define is
/// refused rather than run direct.
#[tokio::test]
async fn plain_members_and_unknown_proxies_refuse_the_group() {
    let dot = dot_server().await;
    let pool = pool();
    let cfg = edge_config(
        serde_json::json!({
            "dot": upstream_json("dot", &dot),
            "plain": {"protocol": "udp", "ip": "127.0.0.1", "port": 5300},
        }),
        serde_json::json!({
            "plain-routed": {"upstreams": ["plain"], "proxy": "p"},
            "unknown": {"upstreams": ["dot"], "proxy": "missing"},
            "ok": {"upstreams": ["dot"], "proxy": "p"},
        }),
        serde_json::json!({"p": {"protocol": "socks5", "address": "127.0.0.1:1080"}}),
    );
    let warnings = pool.configure(&cfg);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("plain-routed") && w.contains("plain upstream"))
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("unknown") && w.contains("missing"))
    );
    assert!(pool.group("plain-routed").is_none());
    assert!(pool.group("unknown").is_none());
    assert!(pool.group("ok").is_some());
}

/// A credential rotation reaches the open route: the connection opened with the old one is
/// closed before its next use and the next one authenticates with the new one. Answers don't
/// change with a credential, so the group keeps its generation; a change of the group's route is
/// a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_rotation_replaces_the_routed_connection() {
    use base64::Engine as _;
    let dot = dot_server().await;
    let f = proxy(Kind::Http).await;
    let basic = |p: &str| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("edge:{p}"))
        )
    };
    *f.require.lock().unwrap() = Some(basic("one"));
    let cfg = |proxy: Option<&str>| {
        edge_config(
            serde_json::json!({"dot": upstream_json("dot", &dot)}),
            serde_json::json!({"g": {"upstreams": ["dot"], "strategy": "failover", "proxy": proxy}}),
            serde_json::json!({"p": {
                "protocol": "http", "address": f.addr.to_string(),
                "username": "edge", "password": "${secret:proxy_pw}",
            }}),
        )
    };
    let pool = pool();
    assert!(pool.configure(&cfg(Some("p"))).is_empty());
    let generation = pool.group("g").unwrap().generation;
    // No value yet: the route fails, and nothing goes direct.
    assert!(pool.resolve(&ask(&pool, "g")).await.is_err());
    assert_eq!(dot.accepts.load(SeqCst), 0);
    let secrets = |v: &str| Arc::new(BTreeMap::from([("proxy_pw".to_owned(), v.to_owned())]));
    pool.routes.set_secrets(secrets("one"));
    // The failed connect backs off: a fresh actor (a route change and back) skips the wait.
    assert!(pool.configure(&cfg(None)).is_empty());
    assert!(pool.configure(&cfg(Some("p"))).is_empty());
    assert_ne!(pool.group("g").unwrap().generation, generation, "a route change");
    assert!(pool.resolve(&ask(&pool, "g")).await.is_ok());
    assert!(pool.resolve(&ask(&pool, "g")).await.is_ok());
    assert_eq!(f.tunnels.lock().unwrap().len(), 1, "the connection is reused");
    *f.require.lock().unwrap() = Some(basic("two"));
    // As convergence installs a new envelope.
    let (generation, actor) = (
        pool.group("g").unwrap().generation,
        member(&pool, "dot", Some("g")),
    );
    pool.routes.set_secrets(secrets("two"));
    assert!(pool.resolve(&ask(&pool, "g")).await.is_ok());
    let auths: Vec<Option<String>> = f.tunnels.lock().unwrap().iter().map(|t| t.1.clone()).collect();
    assert_eq!(auths, [Some(basic("one")), Some(basic("two"))]);
    assert_eq!(pool.group("g").unwrap().generation, generation);
    assert!(Arc::ptr_eq(&member(&pool, "dot", Some("g")), &actor));
    assert!(pool.configure(&cfg(Some("p"))).is_empty());
    assert_eq!(pool.group("g").unwrap().generation, generation, "nothing changed");
}

/// #66 with #142's admission: a routed member's breaker is its own. Failures through one
/// route open only that route's breaker, and the half-open probe one route's lookup takes
/// (held from admission until the attempt ends or is cancelled) never refuses the same upstream
/// reached directly or through another route.
#[tokio::test]
async fn breaker_admission_and_probes_are_scoped_to_the_route() {
    let dot = dot_server().await;
    let cfg = edge_config(
        serde_json::json!({"dot": upstream_json("dot", &dot)}),
        serde_json::json!({
            "routed": {"upstreams": ["dot"], "strategy": "failover", "proxy": "p"},
            "other": {"upstreams": ["dot"], "strategy": "failover", "proxy": "p"},
            "direct": {"upstreams": ["dot"], "strategy": "failover"},
        }),
        serde_json::json!({"p": {"protocol": "socks5", "address": "127.0.0.1:1080"}}),
    );
    let pool = pool();
    assert!(pool.configure(&cfg).is_empty());
    let routed = member(&pool, "dot", Some("routed"));
    for _ in 0..BREAKER_FAILURES {
        routed.breaker.failure(Instant::now());
    }
    let tried = std::collections::HashSet::new();
    let fast = ResolveRequest {
        asker: Asker {
            fail_fast: true,
            ..Asker::default()
        },
        ..ask(&pool, "routed")
    };
    assert!(
        pool.pick(&fast, &tried, Instant::now()).is_none(),
        "its route's breaker is open"
    );
    let other = pool
        .pick(&ask(&pool, "other"), &tried, Instant::now())
        .expect("another route admits");
    let direct = pool
        .pick(&ask(&pool, "direct"), &tried, Instant::now())
        .expect("the direct actor admits");
    assert!(Arc::ptr_eq(&direct.u, &member(&pool, "dot", None)));
    assert!(!Arc::ptr_eq(&other.u, &routed));
    drop((other, direct));
    // Once open long enough, the routed actor's half-open probe is held by one lookup; while
    // held, that route refuses a second lookup, and the others still admit.
    let later = Instant::now() + BREAKER_OPEN_MAX + Duration::from_secs(1);
    let probe = routed.breaker.admit(later, BREAKER_OPEN_MAX);
    assert_eq!(probe, Some(true), "the half-open probe");
    assert_eq!(
        routed.breaker.admit(later, BREAKER_OPEN_MAX),
        None,
        "one probe at a time on this route"
    );
    assert!(pool.pick(&ask(&pool, "direct"), &tried, Instant::now()).is_some());
    assert!(pool.pick(&ask(&pool, "other"), &tried, Instant::now()).is_some());
}

/// #66: an edit of the proxy gives the routed members new actors (connections, breaker,
/// statistics) and their group a new generation, so nothing made through the route as it was is
/// reused or judged with it; the same upstream in a direct group keeps its actor and generation.
#[tokio::test]
async fn a_proxy_edit_reroutes_only_the_routed_members() {
    let dot = dot_server().await;
    let cfg = |address: &str| {
        edge_config(
            serde_json::json!({"dot": upstream_json("dot", &dot)}),
            serde_json::json!({
                "routed": {"upstreams": ["dot"], "strategy": "failover", "proxy": "p"},
                "direct": {"upstreams": ["dot"], "strategy": "failover"},
            }),
            serde_json::json!({"p": {"protocol": "socks5", "address": address}}),
        )
    };
    let pool = pool();
    assert!(pool.configure(&cfg("127.0.0.1:1080")).is_empty());
    let routed = member(&pool, "dot", Some("routed"));
    let direct = member(&pool, "dot", None);
    let (routed_gen, direct_gen) = (
        pool.group("routed").unwrap().generation,
        pool.group("direct").unwrap().generation,
    );
    for _ in 0..BREAKER_FAILURES {
        routed.breaker.failure(Instant::now());
    }
    // Nothing changed: reapplying keeps everything.
    assert!(pool.configure(&cfg("127.0.0.1:1080")).is_empty());
    assert!(Arc::ptr_eq(&member(&pool, "dot", Some("routed")), &routed));
    assert!(pool.configure(&cfg("127.0.0.1:1081")).is_empty());
    let rerouted = member(&pool, "dot", Some("routed"));
    assert!(
        !Arc::ptr_eq(&rerouted, &routed),
        "a new actor for the edited proxy"
    );
    assert!(
        rerouted.healthy(),
        "the old route's failures don't count against the new"
    );
    assert_ne!(
        pool.group("routed").unwrap().generation,
        routed_gen,
        "its answers aren't reused"
    );
    assert!(Arc::ptr_eq(&member(&pool, "dot", None), &direct));
    assert_eq!(pool.group("direct").unwrap().generation, direct_gen);
}

/// The heartbeat reports only the members the config runs now, so ids retired by config edits
/// never crowd an active member out at core (#298). A retired member's running total carries on
/// when the config restores it, and churn past the map's bound never makes a member share the
/// `other` entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_heartbeat_reports_only_the_members_the_config_runs() {
    let dot = dot_server().await;
    let cfg = |plain: &str, group: &str| {
        edge_config(
            serde_json::json!({
                "dot": upstream_json("dot", &dot),
                plain: {"protocol": "udp", "ip": "127.0.0.1", "port": 53},
            }),
            serde_json::json!({
                group: {"upstreams": ["dot"], "strategy": "failover", "proxy": "p"},
            }),
            serde_json::json!({"p": {"protocol": "socks5", "address": "127.0.0.1:1080"}}),
        )
    };
    let keys = |v: &[&str]| {
        v.iter()
            .map(|k| (*k).to_owned())
            .collect::<std::collections::HashSet<_>>()
    };
    let pool = pool();
    assert!(pool.configure(&cfg("a", "g1")).is_empty());
    assert_eq!(pool.metric_keys(), keys(&["a", "dot", "dot@g1"]));
    member(&pool, "a", None).counters.queries.fetch_add(3, SeqCst);

    // The group is replaced and `a` retired: neither old key is reported any more.
    assert!(pool.configure(&cfg("b", "g2")).is_empty());
    assert_eq!(pool.metric_keys(), keys(&["b", "dot", "dot@g2"]));
    // Restored, `a` carries on from its running total.
    assert!(pool.configure(&cfg("a", "g2")).is_empty());
    assert_eq!(member(&pool, "a", None).counters.queries.load(SeqCst), 3);

    for i in 0..crate::metrics::MAX_KEYS + 10 {
        assert!(
            pool.configure(&cfg(&format!("u{i}"), &format!("g{i}")))
                .is_empty()
        );
    }
    let held = pool.metrics.upstream.snapshot(|_| ());
    assert!(held.len() <= crate::metrics::MAX_KEYS);
    assert!(!held.contains_key("other"));
    let last = crate::metrics::MAX_KEYS + 9;
    let up = member(&pool, &format!("u{last}"), None);
    up.counters.queries.fetch_add(1, SeqCst);
    assert_eq!(
        pool.metrics
            .upstream
            .get(&format!("u{last}"))
            .queries
            .load(SeqCst),
        1
    );
}

/// A query for `name`'s A record.
fn query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).unwrap());
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// The edge's provider name resolution as its config gives it: `pool`'s routes and groups.
fn names(
    pool: &Arc<UpstreamPool>,
) -> (
    Arc<crate::dns::resolve::Resolver>,
    Arc<crate::dns::lookups::UpstreamNames>,
) {
    let resolver = crate::dns::resolve::Resolver::new(
        crate::dns::cache::DnsCache::new(Default::default()),
        Arc::clone(pool),
    );
    let names = Arc::new(crate::dns::lookups::UpstreamNames::new(Arc::downgrade(&resolver)));
    (resolver, names)
}

/// #66: an edge `dns` lookup provider's server in a routed group is asked through the group's
/// proxy; with the proxy offline its query fails and nothing asks the server directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dns_providers_routed_server_fails_with_its_proxy_offline() {
    use picket_lookup::DnsServerClient as _;
    let dot = dot_server().await;
    let mut f = proxy(Kind::Http).await;
    let cfg = edge_config(
        serde_json::json!({}),
        serde_json::json!({}),
        serde_json::json!({"p": proxy_json(Kind::Http, &f)}),
    );
    let pool = pool();
    assert!(pool.configure(&cfg).is_empty());
    let (_resolver, names) = names(&pool);
    let client = crate::dns::lookups::EdgeDnsClient::new(names);
    let server = picket_lookup::DnsServer {
        transport: picket_api::edge_config::UpstreamProtocol::Dot,
        ip: dot.addr.ip(),
        port: dot.addr.port(),
        tls_host: Some(UPSTREAM.into()),
        trust_store: Some(dot.pem.clone()),
        mozilla_roots: false,
        path: None,
        proxy: Some("p".into()),
    };
    let ask = |name: &str| {
        let (client, server, q) = (&client, &server, query(name));
        async move { client.query(server, &q, Duration::from_secs(5)).await }
    };
    ask("routed.example").await.expect("answered through the proxy");
    let seen: Vec<String> = f.tunnels.lock().unwrap().iter().map(|t| t.0.clone()).collect();
    assert_eq!(seen, [dot.addr.to_string()], "to the server's address");

    f.offline().await;
    let accepts = dot.accepts.load(SeqCst);
    assert!(
        ask("offline.example").await.is_err(),
        "the provider's query fails with its proxy offline"
    );
    assert_eq!(
        dot.accepts.load(SeqCst),
        accepts,
        "nothing asked the server directly"
    );
}

/// A `dns` lookup provider's server that offers TLS 1.2 only answers over DoT and DoH, direct and
/// through a proxy, as it does core's self-test; the same server as an upstream for the clients'
/// queries is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_1_2_server_serves_lookup_providers_but_no_upstream() {
    use picket_lookup::DnsServerClient as _;
    static TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let (dot, doh) = (dot_server_offering(TLS12).await, doh_server_offering(TLS12).await);
    let f = proxy(Kind::Http).await;
    let cfg = edge_config(
        serde_json::json!({"dot": upstream_json("dot", &dot), "doh": upstream_json("doh", &doh)}),
        serde_json::json!({
            "dot": {"upstreams": ["dot"], "strategy": "failover"},
            "doh": {"upstreams": ["doh"], "strategy": "failover"},
        }),
        serde_json::json!({"p": proxy_json(Kind::Http, &f)}),
    );
    let pool = pool();
    assert!(pool.configure(&cfg).is_empty());
    let (_resolver, names) = names(&pool);
    let client = crate::dns::lookups::EdgeDnsClient::new(names);
    for (group, s) in [("dot", &dot), ("doh", &doh)] {
        for via in [None, Some("p")] {
            let server = picket_lookup::DnsServer {
                transport: serde_json::from_value(group.into()).unwrap(),
                ip: s.addr.ip(),
                port: s.addr.port(),
                tls_host: Some(UPSTREAM.into()),
                trust_store: Some(s.pem.clone()),
                mozilla_roots: false,
                path: None,
                proxy: via.map(str::to_owned),
            };
            let a = client
                .query(&server, &query("lookup.example"), Duration::from_secs(5))
                .await;
            assert_eq!(a, Ok(answer(&query("lookup.example"))), "{group} via {via:?}");
        }
        assert!(
            pool.resolve(&ask(&pool, group)).await.is_err(),
            "{group}: an upstream needs TLS 1.3"
        );
    }
}

/// #66: an HTTP lookup provider whose host names resolve through a routed `dns_group` resolves
/// them through the group's proxy; with that proxy offline its request fails, and nothing asks
/// the group's member directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_providers_routed_dns_group_fails_with_its_proxy_offline() {
    use picket_lookup::HttpClient as _;
    let dot = dot_server().await;
    let mut f = proxy(Kind::Socks5).await;
    let cfg = edge_config(
        serde_json::json!({"dot": upstream_json("dot", &dot)}),
        serde_json::json!({"names": {"upstreams": ["dot"], "strategy": "failover", "proxy": "p"}}),
        serde_json::json!({"p": proxy_json(Kind::Socks5, &f)}),
    );
    let pool = pool();
    assert!(pool.configure(&cfg).is_empty());
    let (_resolver, names) = names(&pool);
    let ips = names
        .lookup_in("api.example", Some("names"))
        .await
        .expect("the group's member answers through the proxy");
    assert!(ips.contains(&std::net::IpAddr::from([192, 0, 2, 1])), "{ips:?}");
    let seen: Vec<String> = f.tunnels.lock().unwrap().iter().map(|t| t.0.clone()).collect();
    assert_eq!(seen, [dot.addr.to_string()], "to the member's address");

    f.offline().await;
    let accepts = dot.accepts.load(SeqCst);
    let client = crate::dns::http_client::EdgeHttpClient::with_trust_store(names, None, false, None)
        .routed(None, Some("names"));
    let req = picket_lookup::HttpRequest {
        method: http::Method::GET,
        url: url::Url::parse("https://api.other.example/v1/x").unwrap(),
        headers: http::HeaderMap::new(),
        body: None,
        timeout: Duration::from_secs(30),
        max_body: 1 << 16,
    };
    // Its name doesn't resolve: the request fails before it connects anywhere.
    let e = client.send(req).await.expect_err("its proxy is offline");
    assert!(format!("{e:?}").contains("has no address"), "{e:?}");
    assert_eq!(
        dot.accepts.load(SeqCst),
        accepts,
        "nothing asked the member directly"
    );
}

/// Finding an HTTP provider's address counts against the request's deadline: with upstreams that
/// don't answer, the request times out when its own time is up, not when the lookup gives up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_providers_deadline_covers_finding_its_address() {
    use picket_lookup::HttpClient as _;
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cfg = edge_config(
        serde_json::json!({"udp": {
            "protocol": "udp", "ip": "127.0.0.1", "port": silent.local_addr().unwrap().port(),
        }}),
        serde_json::json!({"names": {"upstreams": ["udp"], "strategy": "failover"}}),
        serde_json::json!({}),
    );
    let pool = pool();
    assert!(pool.configure(&cfg).is_empty());
    let (_resolver, names) = names(&pool);
    let client = crate::dns::http_client::EdgeHttpClient::with_trust_store(names, None, false, None)
        .routed(None, Some("names"));
    let req = picket_lookup::HttpRequest {
        method: http::Method::GET,
        url: url::Url::parse("https://api.example/v1/x").unwrap(),
        headers: http::HeaderMap::new(),
        body: None,
        timeout: Duration::from_millis(100),
        max_body: 1 << 16,
    };
    assert_eq!(
        client.send(req).await.unwrap_err(),
        picket_lookup::HttpError::Timeout
    );
}

/// A listener that passes each connection on to `to` once `gate` has a permit.
async fn gated(to: SocketAddr, gate: Arc<tokio::sync::Semaphore>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                drop(gate.acquire().await);
                let mut to = TcpStream::connect(to).await.unwrap();
                tokio::io::copy_bidirectional(&mut from, &mut to).await
            });
        }
    });
    addr
}

/// A query that has little time left doesn't cut the connect short that others wait for, and a proxy isn't
/// called unreachable for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_outlives_the_query_that_started_it() {
    for (protocol, proxied) in [("dot", false), ("doh", false), ("dot", true), ("doh", true)] {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut server = if protocol == "dot" {
            dot_server().await
        } else {
            doh_server().await
        };
        let mut via = proxy(Kind::Https).await;
        let mut group = serde_json::json!({"upstreams": ["u"], "strategy": "failover"});
        if proxied {
            via.addr = gated(via.addr, Arc::clone(&gate)).await;
            group["proxy"] = "p".into();
        } else {
            server.addr = gated(server.addr, Arc::clone(&gate)).await;
        }
        let pool = pool();
        let cfg = edge_config(
            serde_json::json!({"u": upstream_json(protocol, &server)}),
            serde_json::json!({"g": group}),
            serde_json::json!({"p": proxy_json(Kind::Https, &via)}),
        );
        assert!(pool.configure(&cfg).is_empty());
        let u = member(&pool, "u", proxied.then_some("g"));
        let mut buf = [0u8; 512];
        let name = WireName::from_text("routed.example").unwrap();
        let params = picket_wire::upstream::QueryParams {
            id: 7,
            cd: false,
            do_bit: true,
            pad: true,
        };
        let n = picket_wire::upstream::write_query(&mut buf, name.as_name(), 1, 1, &params).unwrap();
        let what = format!("{protocol}, proxied: {proxied}");
        let hurried = u
            .transport
            .query(&buf[..n], Duration::from_millis(100), None)
            .await;
        let kind = picket_api::session::condition_kind::PROXY_UNREACHABLE;
        assert!(!pool.conditions.is_set(kind, Some("p")), "{what}");
        let patient = u.transport.query(&buf[..n], Duration::from_secs(5), None);
        let (patient, ()) = tokio::join!(patient, async { gate.add_permits(1) });
        assert!(patient.is_ok(), "{what}: {patient:?}");
        assert_eq!(hurried, Err(super::transport::TxError::Timeout), "{what}");
        assert_eq!(server.accepts.load(SeqCst), 1, "{what}");
        assert!(!pool.conditions.is_set(kind, Some("p")), "{what}");
    }
}
