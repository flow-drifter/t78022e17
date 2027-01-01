//! #66 on core: the DNS clients core runs itself follow their upstream group's route, against
//! local benign fixtures (DoH servers and SOCKS5, HTTP and HTTPS CONNECT forwarders on loopback).
//!
//! - Core's resolver dials its group's DoH member through the group's proxy: a direct feed
//!   provider's downloads resolve their host through it. With the proxy offline the lookup
//!   fails and nothing asks the member directly.
//! - A `dns` lookup provider asks its group's member through the group's HTTPS proxy.
//! - The DNSSEC audit asks through its group's proxy with the credentials as they are now.
//! - A `dns` lookup provider and the cross-check ask a routed group's DoT member through the
//!   group's proxy.
//! - A feed or HTTP lookup provider whose own proxy can't be reached raises `proxy_unreachable`
//!   (#303). It ends when core may no longer use the proxy or the proxy moves (#1491).
//! - An HTTP lookup provider whose host names resolve through a routed `dns_group` fails with that
//!   group's proxy offline.

use crate::common;

use base64::Engine;
use common::bundles::{get, put_entity};
use common::edge::eventually;
use common::proxy::{Kind, PROXY_NAME, Proxy, basic};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_lookup::{AsyncOptions, AsyncResult};
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

/// The answer to `query`: 127.0.0.1 for an A query, no records otherwise.
fn answer(query: &Message) -> Message {
    let question = query.queries.first().unwrap();
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata.recursion_desired = true;
    reply.metadata.recursion_available = true;
    reply.add_query(question.clone());
    if question.query_type() == RecordType::A {
        reply.add_answer(Record::from_rdata(
            question.name().clone(),
            30,
            RData::A(A([127, 0, 0, 1].into())),
        ));
    }
    reply
}

/// A DoH server for `tls_name` answering every A query with 127.0.0.1, its CA as PEM.
async fn doh(tls_name: &str) -> (TestServer, String) {
    let srv = TestServer::start(&[tls_name], move |request| {
        let reply = answer(&Message::from_vec(&request.body).unwrap());
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let pem = pem_of(&srv.root_der);
    (srv, pem)
}

/// A DoT server on loopback for `tls_name`, answering like [`answer`].
struct Dot {
    addr: std::net::SocketAddr,
    /// Its certificate as PEM.
    pem: String,
    /// The names it was asked.
    asked: Arc<Mutex<Vec<String>>>,
    /// The connections it accepted.
    accepts: Arc<AtomicUsize>,
}

async fn dot(tls_name: &str) -> Dot {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![tls_name.to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (asked, accepts) = (
        Arc::<Mutex<Vec<String>>>::default(),
        Arc::<AtomicUsize>::default(),
    );
    let (log, counted) = (Arc::clone(&asked), Arc::clone(&accepts));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counted.fetch_add(1, SeqCst);
            let (tls, log) = (tls.clone(), Arc::clone(&log));
            tokio::spawn(async move {
                let Ok(mut s) = tls.accept(tcp).await else { return };
                while let Ok(len) = s.read_u16().await {
                    let mut q = vec![0; usize::from(len)];
                    if s.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    let query = Message::from_vec(&q).unwrap();
                    if let Some(question) = query.queries.first() {
                        log.lock()
                            .unwrap()
                            .push(question.name().to_string().trim_end_matches('.').to_owned());
                    }
                    let out = answer(&query).to_vec().unwrap();
                    let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&out);
                    if s.write_all(&framed).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Dot {
        addr,
        pem: cert.pem(),
        asked,
        accepts,
    }
}

fn pem_of(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

/// The A queries for `name` a DoH server was asked.
fn asked(srv: &TestServer, name: &str) -> usize {
    srv.seen()
        .iter()
        .filter(|s| {
            Message::from_vec(&s.body).is_ok_and(|m| {
                m.queries.iter().any(|q| {
                    q.name().to_string().trim_end_matches('.') == name && q.query_type() == RecordType::A
                })
            })
        })
        .count()
}

async fn send(c: &common::Core, method: Method, path: &str, body: Value) {
    let r = common::feeds::ui(c, method, path)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{path}: {}", r.text().await.unwrap());
}

async fn count(c: &common::Core, sql: &'static str, id: &str) -> i64 {
    let id = id.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [&id], |r| r.get(0))?))
        .await
        .unwrap()
}

async fn accepted_runs(c: &common::Core, feed: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'",
        feed,
    )
    .await
}

async fn checks(c: &common::Core, provider: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1",
        provider,
    )
    .await
}

async fn provider(c: &common::Core, id: &str, host: &str) {
    let r = common::feeds::ui(c, Method::POST, "/feed-providers")
        .json(&json!({"id": id, "name": id, "module": "http", "config": {"url": format!("https://{host}/{id}.txt")},
                      "files": [{"match": "response", "feed": {"format": "plain"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

fn options() -> picket_core::run::StartOptions {
    picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        ..Default::default()
    }
}

/// Core's resolver group with a SOCKS5 route: a direct feed provider's host resolves through the
/// group's DoH member, dialed through the proxy to the member's address; with the proxy offline
/// a new name fails to resolve and the member isn't asked directly. A rotated proxy credential
/// is a new route, so core's resolver is built again.
#[tokio::test(flavor = "multi_thread")]
async fn cores_resolver_dials_its_group_through_the_groups_proxy() {
    let lists = TestServer::start(&["lists.example", "other.example"], |_| Reply::ok("a.example\n")).await;
    let (member, member_ca) = doh("resolver.example").await;
    let socks = Proxy::start(Kind::Socks5).await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    // Only the group's member can say where the lists are.
    feed_http.resolve.clear();
    feed_http.test_dns_port = lists.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    send(&c, Method::PUT, "/secrets/relay_pw", json!({"value": "pw-1"})).await;
    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "member-ca", "name": "Member CA", "pem": member_ca}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "socks5",
        "address": socks.addr.to_string(),
        "authentication": {"username": "core", "password_secret": "${secret:relay_pw}"}}),
    )
    .await;
    send(&c, Method::POST, "/upstreams", json!({"id": "doh-1", "name": "doh-1", "protocol": "doh",
        "ip": member.addr.ip(), "port": member.addr.port(), "tls_host": "resolver.example", "path": "/dns-query",
        "trust_store": "member-ca", "operator": "member"}))
    .await;
    send(
        &c,
        Method::POST,
        "/upstream-groups",
        json!({"id": "core-dns", "name": "Core DNS", "upstreams": ["doh-1"],
        "strategy": "failover", "proxy": "relay"}),
    )
    .await;
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"resolver": {"group": "core-dns"}}),
    )
    .await;
    let (_, view) = get(&c, "/upstream-groups/core-dns/resolved").await;
    assert_eq!(view["effective"]["proxy"], "relay", "{view}");
    let route = c
        .state
        .config
        .core_resolver()
        .and_then(|g| g.route)
        .expect("its route");
    assert_eq!(route.proxy, "relay");
    assert!(route.dialer.is_some(), "core's clients dial through it");

    provider(&c, "p1", "lists.example").await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await,
        "the download"
    );
    assert!(
        asked(&member, "lists.example") >= 1,
        "the member resolved the host"
    );
    assert!(
        socks.tunnels().contains(&member.addr.to_string()),
        "through the proxy, to the member's address: {:?}",
        socks.tunnels()
    );
    assert!(
        socks.auths().iter().all(|a| *a == basic("core", "pw-1")),
        "{:?}",
        socks.auths()
    );

    // A rotated password is a new route: the clients built for the old one are built again.
    send(&c, Method::PUT, "/secrets/relay_pw", json!({"value": "pw-2"})).await;
    let rotated = c
        .state
        .config
        .core_resolver()
        .and_then(|g| g.route)
        .expect("its route");
    assert_ne!(rotated, route, "a new route for the rotated credential");

    // Core runs its resolver: the proxy can't leave core out of where it can be reached.
    let r = common::feeds::ui(&c, Method::PUT, "/proxies/relay")
        .json(
            &json!({"id": "relay", "name": "Relay", "protocol": "socks5", "address": socks.addr.to_string(),
            "authentication": {"username": "core", "password_secret": "${secret:relay_pw}"},
            "reachable_from": {"core": false, "edges": "all"}}),
        )
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    let text = r.text().await.unwrap();
    assert!(
        text.contains("proxy_unreachable_from") && text.contains("Relay"),
        "{text}"
    );

    // The proxy goes offline; the member stays reachable directly.
    socks.offline().await;
    let before = member.seen().len();
    provider(&c, "p2", "other.example").await;
    assert!(eventually(|| async { checks(&c, "p2").await >= 1 && !c.state.feeds.is_checking("p2") }).await);
    assert_eq!(
        accepted_runs(&c, "p2").await,
        0,
        "no download without the route's answer"
    );
    assert_eq!(member.seen().len(), before, "nothing asked the member directly");
    // Core couldn't reach the proxy: its alert names it.
    assert!(
        eventually(|| async { alert_open(&c, "proxy_unreachable:relay").await }).await,
        "core raises proxy_unreachable"
    );
    // Deleting the proxy resolves it (its consumers move to a direct group first).
    send(&c, Method::PUT, "/settings", json!({"resolver": "system"})).await;
    send(
        &c,
        Method::PUT,
        "/upstream-groups/core-dns",
        json!({"id": "core-dns", "name": "Core DNS",
        "upstreams": ["doh-1"], "strategy": "failover"}),
    )
    .await;
    let r = common::feeds::ui(&c, Method::DELETE, "/proxies/relay")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert!(
        eventually(|| async { !alert_open(&c, "proxy_unreachable:relay").await }).await,
        "a deleted proxy's alert ends"
    );
}

/// An `http` feed provider through proxy `relay`, its list at `lists.example`.
async fn proxied_provider(c: &common::Core, id: &str, port: u16) {
    let r = common::feeds::ui(c, Method::POST, "/feed-providers")
        .json(&json!({"id": id, "name": id, "module": "http", "proxy": "relay",
            "config": {"url": format!("https://lists.example:{port}/{id}.txt")},
            "files": [{"match": "response", "feed": {"format": "plain"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

async fn alert_open(c: &common::Core, key: &str) -> bool {
    count(
        c,
        "SELECT count(*) FROM alerts WHERE dedupe_key = ?1 AND state = 'open'",
        key,
    )
    .await
        > 0
}

/// A `dns` lookup provider asks its group's member through the group's HTTPS proxy (the proxy's
/// own certificate checked against its trust store, the member's inside the tunnel against the
/// member's). With the proxy offline its lookups fail and nothing reaches the member directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_provider_asks_its_group_through_the_groups_proxy() {
    let (member, member_ca) = doh("verdicts.example").await;
    let https = Proxy::start(Kind::Https).await;
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), options()).await;
    c.state.clock.pin(true);
    for (id, pem) in [("member-ca", &member_ca), ("proxy-ca", &https.pem)] {
        send(
            &c,
            Method::POST,
            "/trust-stores",
            json!({"id": id, "name": id, "pem": pem, "mozilla_roots": false}),
        )
        .await;
    }
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "tls-relay", "name": "TLS relay", "protocol": "https",
        "address": https.addr.to_string(), "tls_server_name": PROXY_NAME, "trust_store": "proxy-ca"}),
    )
    .await;
    put_entity(&c, "upstreams", "v1", json!({"id": "v1", "name": "v1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "verdicts.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "verdicts"}))
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "verdicts",
        json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["v1"],
        "proxy": "tls-relay"}),
    )
    .await;
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "filter", "name": "Filter", "module": "dns",
                "config": {"servers": {"group": "verdicts"}}, "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );

    let filter = c.state.lookups.client("filter").expect("core runs the provider");
    let a = filter
        .lookup_async("routed.example", AsyncOptions::default())
        .await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(asked(&member, "routed.example") >= 1);
    assert!(
        https.tunnels().contains(&member.addr.to_string()),
        "{:?}",
        https.tunnels()
    );

    https.offline().await;
    let before = member.seen().len();
    let a = filter
        .lookup_async("offline.example", AsyncOptions::default())
        .await;
    assert!(!matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(member.seen().len(), before, "nothing asked the member directly");
}

/// #66: the DNSSEC audit asks its group's members through the group's proxy with the proxy's
/// credentials as they are now: a rotated password reaches the next query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dnssec_audit_asks_through_its_groups_proxy_and_follows_a_rotation() {
    let (member, member_ca) = doh("audit.example").await;
    let relay = Proxy::start(Kind::Http).await;
    relay.require_basic("audit-user", "pw-1");
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), options()).await;
    send(&c, Method::PUT, "/secrets/audit_pw", json!({"value": "pw-1"})).await;
    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "member-ca", "name": "Member CA", "pem": member_ca,
        "mozilla_roots": false}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string(),
        "authentication": {"username": "audit-user", "password_secret": "${secret:audit_pw}"}}),
    )
    .await;
    put_entity(&c, "upstreams", "a1", json!({"id": "a1", "name": "a1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "audit.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "audit"}))
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "audit",
        json!({"id": "audit", "name": "Audit", "upstreams": ["a1"],
        "proxy": "relay"}),
    )
    .await;
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"dnssec": {"group": "audit"}}),
    )
    .await;
    let group = c.state.config.refs().dnssec.clone().expect("the audit's group");
    assert_eq!(group.members.first().expect("its member").route(), "relay");
    use picket_core::dnssec::validator::ChainResolver as _;
    let resolver = picket_core::dnssec::resolver::GroupResolver::new(std::sync::Arc::downgrade(&c.state));
    let audit = |name: &'static str| {
        let r = &resolver;
        async move {
            let a = r
                .query(&Name::from_ascii(name).unwrap(), RecordType::A)
                .await
                .expect("an answer");
            assert!(!Message::from_vec(&a).unwrap().answers.is_empty());
        }
    };
    audit("one.example.").await;
    assert_eq!(
        relay.tunnels(),
        [member.addr.to_string()],
        "to the member's address"
    );
    assert_eq!(relay.auths(), [basic("audit-user", "pw-1")]);

    // A rotation: the proxy takes the new password only, and the next query sends it.
    relay.require_basic("audit-user", "pw-2");
    send(&c, Method::PUT, "/secrets/audit_pw", json!({"value": "pw-2"})).await;
    audit("two.example.").await;
    assert_eq!(relay.auths().last(), Some(&basic("audit-user", "pw-2")));
    assert_eq!(asked(&member, "two.example"), 1);
    // A direct client with the same member asks it directly, never through the proxy.
    let direct = picket_lookup::DnsServer {
        proxy: None,
        ..group.members[0].server.clone()
    };
    let client = c.state.dnssec.group.client().expect("core's client");
    let mut q = Message::new(7, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(
        Name::from_ascii("three.example.").unwrap(),
        RecordType::A,
    ));
    let tunnels = relay.tunnels().len();
    client
        .query(&direct, &q.to_vec().unwrap(), std::time::Duration::from_secs(5))
        .await
        .expect("an answer");
    assert_eq!(relay.tunnels().len(), tunnels, "a direct server isn't routed");
}

/// #66 over DoT: a `dns` lookup provider asks its routed group's DoT member through the group's
/// proxy, to the member's address; the cross-check, set to the same group, asks that member
/// through the proxy too, with the client the DNSSEC audit shares. Every connection the member
/// accepted came through the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_provider_and_the_cross_check_ask_a_routed_dot_group_through_its_proxy() {
    let member = dot("verdicts.example").await;
    let relay = Proxy::start(Kind::Http).await;
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), options()).await;
    c.state.clock.pin(true);
    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "member-ca", "name": "Member CA", "pem": member.pem, "mozilla_roots": false}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "http", "address": relay.addr.to_string()}),
    )
    .await;
    put_entity(
        &c,
        "upstreams",
        "t1",
        json!({"id": "t1", "name": "t1", "protocol": "dot", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "verdicts.example", "trust_store": "member-ca",
        "operator": "verdicts"}),
    )
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "verdicts",
        json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["t1"], "proxy": "relay"}),
    )
    .await;
    let through_proxy = || {
        let tunnels = relay.tunnels();
        assert!(
            tunnels.iter().all(|t| *t == member.addr.to_string()),
            "to the member's address: {tunnels:?}"
        );
        assert_eq!(
            member.accepts.load(SeqCst),
            tunnels.len(),
            "every connection the member accepted came through the proxy"
        );
    };

    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "filter", "name": "Filter", "module": "dns",
                "config": {"servers": {"group": "verdicts"}}, "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let filter = c.state.lookups.client("filter").expect("core runs the provider");
    let a = filter
        .lookup_async("routed.example", AsyncOptions::default())
        .await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(member.asked.lock().unwrap().iter().any(|n| n == "routed.example"));
    assert!(!relay.tunnels().is_empty());
    through_proxy();

    // The cross-check asks the same routed group.
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"crosscheck": {"enabled": true, "group": "verdicts"}}),
    )
    .await;
    let group = c
        .state
        .config
        .refs()
        .crosscheck
        .clone()
        .expect("the cross-check's group");
    let m = group.members.first().expect("its member");
    assert_eq!(m.route(), "relay");
    let client = c.state.dnssec.group.client().expect("core's client");
    let asked =
        picket_core::dnssec::crosscheck::ask(client.as_ref(), &m.server, "checked.example", "A").await;
    let picket_core::dnssec::crosscheck::Asked::Answer(answer) = asked else {
        panic!("{asked:?}")
    };
    assert_eq!(answer.addrs, ["127.0.0.1"]);
    assert!(
        member
            .asked
            .lock()
            .unwrap()
            .iter()
            .any(|n| n == "checked.example")
    );
    through_proxy();
}

/// #66: an HTTP lookup provider tunnels through its own HTTP proxy by name, core never
/// resolving the API's host, with the proxy's credentials as they are now: a rotated password
/// gives it a new client, and its next request authenticates with the new one. With the proxy
/// offline its lookups fail, nothing reaches the API directly, and core raises
/// `proxy_unreachable` (#303); an answer through it once it is back resolves that. Its route has
/// provenance: inherited (direct), explicit direct, or a named proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http_provider_tunnels_through_its_own_proxy_by_name() {
    let api = TestServer::start(&["api.example"], |_| Reply::ok(r#"{"risk": 9}"#)).await;
    let http = Proxy::start(Kind::Http).await;
    http.require_basic("api-user", "pw-1");
    let mut feed_http = picket_download::testkit::http_options(&api);
    // Core has no address for the API: only the proxy can reach it, by name.
    feed_http.resolve.clear();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    c.state.clock.pin(true);
    send(&c, Method::PUT, "/secrets/api_pw", json!({"value": "pw-1"})).await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "api-relay", "name": "API relay", "protocol": "http",
        "address": http.addr.to_string(),
        "authentication": {"username": "api-user", "password_secret": "${secret:api_pw}"}}),
    )
    .await;
    let body = |proxy: Option<Value>| {
        let mut b = json!({"id": "api", "name": "API", "module": "http_json",
            "config": {"url": format!("https://api.example:{}/{{domain}}", api.addr.port()),
                       "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "recheck": {"enabled": false}});
        if let Some(p) = proxy {
            b["proxy"] = p;
        }
        b
    };
    send(&c, Method::POST, "/lookup-providers", body(None)).await;
    let (_, v) = get(&c, "/lookup-providers/api/resolved").await;
    assert_eq!(v["effective"]["proxy"], Value::Null, "{v}");
    assert_eq!(v["provenance"]["proxy"]["source"], "default", "inherited: {v}");
    send(&c, Method::PUT, "/lookup-providers/api", body(Some(Value::Null))).await;
    let (_, v) = get(&c, "/lookup-providers/api/resolved").await;
    assert_eq!(
        v["provenance"]["proxy"]["source"], "override",
        "explicit direct: {v}"
    );
    send(
        &c,
        Method::PUT,
        "/lookup-providers/api",
        body(Some(json!("api-relay"))),
    )
    .await;
    let (_, v) = get(&c, "/lookup-providers/api/resolved").await;
    assert_eq!(v["effective"]["proxy"], "api-relay", "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );

    let client = c.state.lookups.client("api").expect("core runs the provider");
    let a = client.lookup_async("bad.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(api.seen().len(), 1, "the API answered through the proxy");
    assert_eq!(
        http.tunnels(),
        [format!("api.example:{}", api.addr.port())],
        "by name, never an address"
    );
    assert_eq!(http.auths(), [basic("api-user", "pw-1")]);

    // A rotation: the proxy takes the new password only, and the provider's next request sends it.
    http.require_basic("api-user", "pw-2");
    send(&c, Method::PUT, "/secrets/api_pw", json!({"value": "pw-2"})).await;
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let a = client
        .lookup_async("rotated.example", AsyncOptions::default())
        .await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(http.auths().last(), Some(&basic("api-user", "pw-2")));

    // Its proxy goes offline: the lookup fails, and nothing reaches the API directly.
    http.offline().await;
    let before = api.seen().len();
    let a = client
        .lookup_async("other.example", AsyncOptions::default())
        .await;
    assert!(!matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(api.seen().len(), before, "nothing reached the API directly");
    // Core checked the proxy itself: its alert names it.
    assert!(
        eventually(|| async { alert_open(&c, "proxy_unreachable:api-relay").await }).await,
        "core raises proxy_unreachable"
    );

    // Back where it was: an answer through it resolves the alert.
    let back = Proxy::start_at(Kind::Http, http.addr).await;
    back.require_basic("api-user", "pw-2");
    let a = client.lookup_async("back.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(
        eventually(|| async { !alert_open(&c, "proxy_unreachable:api-relay").await }).await,
        "an answer through the proxy resolves it"
    );
}

/// #303: a feed provider's downloads go through its own proxy; with the proxy offline its check
/// fails and core, checking the proxy itself, raises `proxy_unreachable`. A download through the
/// proxy once it is back resolves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_providers_proxy_that_cant_be_reached_raises_proxy_unreachable() {
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let relay = Proxy::start(Kind::Http).await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    // Only the proxy can reach the lists, by name.
    feed_http.resolve.clear();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string()}),
    )
    .await;
    let port = lists.addr.port();
    proxied_provider(&c, "p1", port).await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await,
        "the download"
    );
    assert!(!relay.tunnels().is_empty(), "through the proxy");
    assert!(!alert_open(&c, "proxy_unreachable:relay").await);

    relay.offline().await;
    proxied_provider(&c, "p2", port).await;
    assert!(eventually(|| async { checks(&c, "p2").await >= 1 && !c.state.feeds.is_checking("p2") }).await);
    assert_eq!(accepted_runs(&c, "p2").await, 0);
    assert!(
        eventually(|| async { alert_open(&c, "proxy_unreachable:relay").await }).await,
        "core raises proxy_unreachable"
    );

    let _back = Proxy::start_at(Kind::Http, relay.addr).await;
    proxied_provider(&c, "p3", port).await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p3").await >= 1 }).await,
        "the download"
    );
    assert!(
        eventually(|| async { !alert_open(&c, "proxy_unreachable:relay").await }).await,
        "a download through the proxy resolves it"
    );
}

/// "Core can't reach proxy" ends once the last provider that uses the proxy is switched off, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_that_nothing_uses_any_more_has_no_alert() {
    let relay = Proxy::start(Kind::Http).await;
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), options()).await;
    let proxy =
        json!({"id": "relay", "name": "Relay", "protocol": "http", "address": relay.addr.to_string()});
    send(&c, Method::POST, "/proxies", proxy).await;
    relay.offline().await;
    for id in ["p1", "p2"] {
        proxied_provider(&c, id, 443).await;
    }
    let open = || async { alert_open(&c, "proxy_unreachable:relay").await };
    assert!(eventually(open).await);
    for id in ["p1", "p2"] {
        assert!(open().await, "{id}");
        let off = json!({"id": id, "name": id, "enabled": false, "module": "http", "proxy": "relay",
            "config": {"url": format!("https://lists.example:443/{id}.txt")},
            "files": [{"match": "response", "feed": {"format": "plain"}}]});
        send(&c, Method::PUT, &format!("/feed-providers/{id}"), off).await;
    }
    assert!(eventually(|| async { !open().await }).await);
}

/// #313: a `proxy_unreachable` raise that fails (Alerts at the kind's cap) is retried: once
/// there is room, the next failed connection through the proxy raises it, though core had
/// already seen the proxy unreachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_proxy_unreachable_raise_is_retried_by_the_next_connection() {
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let relay = Proxy::start(Kind::Http).await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    feed_http.resolve.clear();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string()}),
    )
    .await;
    relay.offline().await;
    // `proxy_unreachable` at its cap: the raise is refused.
    let fill = |sql: &'static str| {
        c.state.db.write(move |db| {
            db.execute(sql, [])?;
            Ok::<_, anyhow::Error>(())
        })
    };
    fill(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
         INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen, count, state)
         SELECT 'operational', 'warning', 'proxy_unreachable', 'filler:' || i, 'filler', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 'resolved' FROM n",
    )
    .await
    .unwrap();
    let dropped = c.state.alerts.dropped();
    let port = lists.addr.port();
    proxied_provider(&c, "p1", port).await;
    assert!(
        eventually(|| async { c.state.alerts.dropped() > dropped }).await,
        "the raise is refused"
    );
    assert!(!alert_open(&c, "proxy_unreachable:relay").await);

    fill("DELETE FROM alerts WHERE dedupe_key LIKE 'filler:%'")
        .await
        .unwrap();
    // A later failed connection through the proxy raises it (one that failed before core
    // forgot the proxy's reach may not: check again).
    let mut raised = false;
    for _ in 0..10 {
        common::feeds::check_provider(&c, "p1").await;
        assert!(eventually(|| async { !c.state.feeds.is_checking("p1") }).await);
        raised = common::wait::poll_within(std::time::Duration::from_secs(5), || async {
            alert_open(&c, "proxy_unreachable:relay").await
        })
        .await;
        if raised {
            break;
        }
    }
    assert!(raised, "a later connection raises proxy_unreachable");
}

/// #1491: a proxy left out of core's reach, or given another endpoint, ends its
/// `proxy_unreachable` with the commit, and core forgets what it found through it. Reachable
/// from core again, or at its new endpoint, its next failure raises the alert again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_left_out_of_cores_reach_or_moved_ends_its_alert_and_starts_afresh() {
    const KEY: &str = "proxy_unreachable:relay";
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let relay = Proxy::start(Kind::Http).await;
    let elsewhere = Proxy::start(Kind::Http).await;
    relay.offline().await;
    elsewhere.offline().await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    feed_http.resolve.clear();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    let proxy = |address: std::net::SocketAddr, core: bool| {
        json!({"id": "relay", "name": "Relay", "protocol": "http", "address": address.to_string(),
        "reachable_from": {"core": core}})
    };
    send(&c, Method::POST, "/proxies", proxy(relay.addr, true)).await;
    let port = lists.addr.port();
    proxied_provider(&c, "p1", port).await;
    assert!(
        eventually(|| async { alert_open(&c, KEY).await }).await,
        "core raises proxy_unreachable"
    );
    assert!(eventually(|| async { checks(&c, "p1").await >= 1 && !c.state.feeds.is_checking("p1") }).await);

    // #1488: resolved by hand while it still fails, it may be reopened until its cause goes.
    let id = c.state.alerts.get_by_key(KEY).await.unwrap().unwrap().id;
    send(&c, Method::POST, &format!("/alerts/{id}/resolve"), json!({})).await;

    // Its provider goes first (its feed before it); then core may no longer use it.
    send(&c, Method::DELETE, "/feeds/p1", json!({})).await;
    send(&c, Method::DELETE, "/feed-providers/p1", json!({})).await;
    send(&c, Method::PUT, "/proxies/relay", proxy(relay.addr, false)).await;
    let settled = || async {
        let a = c.state.alerts.get_by_key(KEY).await.unwrap().unwrap();
        a.state == picket_core::alerts::AlertState::Resolved && !a.resolved_by_hand
    };
    assert!(
        eventually(settled).await,
        "left out of core's reach, its alert settles"
    );
    let r = common::feeds::ui(&c, Method::POST, &format!("/alerts/{id}/reopen"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT, "nothing resolves it again");

    // Reachable from core again: a failure raises it at once.
    send(&c, Method::PUT, "/proxies/relay", proxy(relay.addr, true)).await;
    proxied_provider(&c, "p2", port).await;
    assert!(
        eventually(|| async { alert_open(&c, KEY).await }).await,
        "a failure after core may use it again raises it"
    );
    assert!(eventually(|| async { checks(&c, "p2").await >= 1 && !c.state.feeds.is_checking("p2") }).await);

    // Another endpoint, with nothing using the proxy meanwhile: the replaced one's alert ends,
    // and the new one's first failure raises it.
    send(&c, Method::DELETE, "/feeds/p2", json!({})).await;
    send(&c, Method::DELETE, "/feed-providers/p2", json!({})).await;
    send(&c, Method::PUT, "/proxies/relay", proxy(elsewhere.addr, true)).await;
    assert!(
        eventually(|| async { !alert_open(&c, KEY).await }).await,
        "the replaced endpoint's alert ends"
    );
    proxied_provider(&c, "p3", port).await;
    assert!(
        eventually(|| async { alert_open(&c, KEY).await }).await,
        "the new endpoint's first failure raises it"
    );
}

/// #66: a direct HTTP provider with its own DNS group resolves the API's host through that
/// group's member, dialed through the group's proxy; nothing else knows the host. With the
/// group's proxy offline, a provider whose host only that group can resolve fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_http_provider_resolves_through_its_dns_group() {
    let api = TestServer::start(&["api.example", "api2.example"], |_| Reply::ok(r#"{"risk": 9}"#)).await;
    let (member, member_ca) = doh("names.example").await;
    let socks = Proxy::start(Kind::Socks5).await;
    let mut feed_http = picket_download::testkit::http_options(&api);
    feed_http.resolve.clear();
    feed_http.test_dns_port = api.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    c.state.clock.pin(true);
    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "member-ca", "name": "Member CA", "pem": member_ca}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "socks5",
        "address": socks.addr.to_string()}),
    )
    .await;
    put_entity(&c, "upstreams", "n1", json!({"id": "n1", "name": "n1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "names.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "names"}))
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "names",
        json!({"id": "names", "name": "Names", "upstreams": ["n1"],
        "proxy": "relay"}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "api", "name": "API", "module": "http_json",
        "dns_group": "names",
        "config": {"url": format!("https://api.example:{}/{{domain}}", api.addr.port()),
                   "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}}),
    )
    .await;
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("api").expect("core runs the provider");
    let a = client.lookup_async("bad.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(asked(&member, "api.example") >= 1, "its group resolved the host");
    assert!(
        socks.tunnels().contains(&member.addr.to_string()),
        "{:?}",
        socks.tunnels()
    );
    assert_eq!(api.seen().len(), 1);

    // The group's proxy goes offline: a provider whose host only that group can resolve fails,
    // and nothing asks the member directly.
    socks.offline().await;
    let before = member.seen().len();
    send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "api2", "name": "API 2", "module": "http_json",
        "dns_group": "names",
        "config": {"url": format!("https://api2.example:{}/{{domain}}", api.addr.port()),
                   "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}}),
    )
    .await;
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("api2").expect("core runs the provider");
    let a = client.lookup_async("bad.example", AsyncOptions::default()).await;
    assert!(!matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(member.seen().len(), before, "nothing asked the member directly");
    assert_eq!(api.seen().len(), 1, "nothing reached the API");
}

/// Saves trust store `id` holding `relay`'s own certificate, and mTLS tunnel `id` to it with the
/// client certificate `certificate` and its key stored as secret `<id>_key` without its line
/// breaks, as a single-line field keeps it (#327).
async fn mtls_tunnel(
    c: &common::Core,
    id: &str,
    relay: &picket_core::modules::download::testkit::TestRelay,
    (certificate, key): (&str, &str),
) {
    send(
        c,
        Method::PUT,
        &format!("/secrets/{id}_key"),
        json!({"value": key.replace('\n', "")}),
    )
    .await;
    send(c, Method::POST, "/trust-stores",
        json!({"id": format!("{id}-ca"), "name": format!("{id} CA"), "pem": relay.root_pem, "mozilla_roots": false}))
    .await;
    send(c, Method::POST, "/proxies",
        json!({"id": id, "name": id, "protocol": "mtls_tunnel", "address": relay.addr.to_string(),
        "tls_server_name": "relay.test", "trust_store": format!("{id}-ca"),
        "authentication": {"client_certificate": certificate, "client_key_secret": format!("${{secret:{id}_key}}")}}))
    .await;
}

/// #327: core's resolver group routed through an mTLS tunnel. The relay forwards to the DoH
/// member whatever address the upstream names (save warns that it isn't used); a direct feed
/// provider's host resolves through it. The member's own name and trust store are checked inside.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cores_resolver_dials_its_group_through_an_mtls_tunnel() {
    use picket_core::modules::download::testkit::TestRelay;
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let (member, member_ca) = doh("resolver.example").await;
    let relay = TestRelay::start(member.addr).await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    feed_http.resolve.clear();
    feed_http.test_dns_port = lists.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    mtls_tunnel(&c, "relay", &relay, (&relay.client_pem, &relay.client_key_pem)).await;
    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "member-ca", "name": "Member CA", "pem": member_ca}),
    )
    .await;
    // An address nothing listens on: only the relay says where the member is.
    send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "doh-1", "name": "doh-1", "protocol": "doh",
        "ip": "192.0.2.53", "port": 443, "tls_host": "resolver.example", "path": "/dns-query",
        "trust_store": "member-ca", "operator": "member"}),
    )
    .await;
    let r = common::feeds::ui(&c, Method::POST, "/upstream-groups")
        .json(
            &json!({"id": "core-dns", "name": "Core DNS", "upstreams": ["doh-1"],
        "strategy": "failover", "proxy": "relay"}),
        )
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let text = r.text().await.unwrap();
    assert!(text.contains("proxy_fixed_origin"), "{text}");
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"resolver": {"group": "core-dns"}}),
    )
    .await;

    provider(&c, "p1", "lists.example").await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await,
        "the download"
    );
    assert!(
        asked(&member, "lists.example") >= 1,
        "the member resolved the host"
    );
    assert!(relay.forwarded.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert!(!alert_open(&c, "proxy_unreachable:relay").await);
}

/// #327: a relay that refuses the client certificate (after its TLS 1.3 handshake) is the
/// relay's failure: a feed provider's download through it fails and core raises
/// `proxy_unreachable`; nothing reaches the lists directly. With a certificate it takes, the
/// download goes through and the alert resolves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mtls_relay_that_refuses_the_client_certificate_raises_proxy_unreachable() {
    use picket_core::modules::download::testkit::TestRelay;
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let relay = TestRelay::start(lists.addr).await;
    let mut feed_http = picket_download::testkit::http_options(&lists);
    feed_http.resolve.clear();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..options()
        },
    )
    .await;
    let (stranger, stranger_key) = TestRelay::stranger();
    mtls_tunnel(&c, "relay", &relay, (&stranger, &stranger_key)).await;
    let port = lists.addr.port();
    proxied_provider(&c, "p1", port).await;
    assert!(eventually(|| async { checks(&c, "p1").await >= 1 && !c.state.feeds.is_checking("p1") }).await);
    assert_eq!(accepted_runs(&c, "p1").await, 0);
    assert!(
        eventually(|| async { alert_open(&c, "proxy_unreachable:relay").await }).await,
        "core raises proxy_unreachable"
    );
    assert!(lists.seen().is_empty(), "nothing reached the lists");

    send(
        &c,
        Method::PUT,
        "/secrets/relay_key",
        json!({"value": relay.client_key_pem}),
    )
    .await;
    send(&c, Method::PUT, "/proxies/relay",
        json!({"id": "relay", "name": "relay", "protocol": "mtls_tunnel", "address": relay.addr.to_string(),
        "tls_server_name": "relay.test", "trust_store": "relay-ca",
        "authentication": {"client_certificate": relay.client_pem, "client_key_secret": "${secret:relay_key}"}}))
    .await;
    proxied_provider(&c, "p2", port).await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p2").await >= 1 }).await,
        "the download"
    );
    assert!(
        eventually(|| async { !alert_open(&c, "proxy_unreachable:relay").await }).await,
        "a download through the relay resolves it"
    );
}

/// Sender-specific upstream/group health (`GET /upstreams/{id}/health`, `GET /upstream-groups/{id}/health`),
/// Core `settings.resolver` route selection skipping confirmed-unreachable IPv6 members with zero errors,
/// and on-demand `POST /proxies/{id}/test` across Core and registered edges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_health_route_selection_and_proxy_test() {
    use picket_proxy::{RouteProbe, RouteSelector, RouteSkipReason, RouteStatus};
    use std::net::IpAddr;

    #[derive(Debug)]
    struct Ipv4OnlyProbe;
    impl RouteProbe for Ipv4OnlyProbe {
        fn probe(&self, ip: IpAddr) -> RouteStatus {
            match ip {
                IpAddr::V4(_) => RouteStatus::Routable,
                IpAddr::V6(_) => RouteStatus::Unreachable(RouteSkipReason::NoIpv6Route),
            }
        }
    }

    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let (v4_doh, ca) = doh("resolver.example").await;
    let socks = Proxy::start(Kind::Socks5).await;

    let mut feed_http = picket_download::testkit::http_options(&lists);
    feed_http.resolve.clear();
    feed_http.test_dns_port = lists.addr.port();
    let routes = RouteSelector::with_probe(Arc::new(Ipv4OnlyProbe));
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            feed_http,
            route_selector: Some(routes),
            ..options()
        },
    )
    .await;

    let edge_off = common::edge::FakeEdge::registered(&c, "edge-off").await;
    let edge_dis = common::edge::FakeEdge::registered(&c, "edge-dis").await;

    send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "ca", "name": "CA", "pem": ca}),
    )
    .await;
    // IPv6 upstream (unreachable on IPv4-only Core) listed FIRST, followed by reachable IPv4 DoH.
    send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "u-v6", "name": "IPv6 DoH", "protocol": "doh",
               "ip": "2001:db8::53", "port": 443, "tls_host": "resolver.example", "path": "/dns-query",
               "trust_store": "ca", "operator": "op-a"}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "u-v4", "name": "IPv4 DoH", "protocol": "doh",
               "ip": v4_doh.addr.ip(), "port": v4_doh.addr.port(), "tls_host": "resolver.example", "path": "/dns-query",
               "trust_store": "ca", "operator": "op-a"}),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/upstream-groups",
        json!({"id": "g-core", "name": "Core DNS", "upstreams": ["u-v6", "u-v4"], "strategy": "failover"}),
    )
    .await;
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"resolver": {"group": "g-core"}}),
    )
    .await;

    // Trigger a Core feed download that resolves lists.example via settings.resolver:
    // u-v6 must be skipped with zero queries/errors, and u-v4 answers cleanly.
    provider(&c, "p1", "lists.example").await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await,
        "download succeeded via reachable IPv4 member"
    );

    // Core health for u-v6 reports skipped with zero queries/errors.
    let (st, h_v6) = get(&c, "/upstreams/u-v6/health?sender=core").await;
    assert_eq!(st, StatusCode::OK, "{h_v6}");
    let p_v6 = &h_v6["paths"][0];
    assert_eq!(p_v6["state"], "skipped", "{h_v6}");
    assert_eq!(p_v6["skipped_reason"], "No IPv6 route from this sender.");
    assert_eq!(p_v6["queries_24h"], 0);
    assert_eq!(p_v6["errors_24h"], 0);

    // Core health for u-v4 reports healthy with >=1 observed query and 0 errors.
    let (st, h_v4) = get(&c, "/upstreams/u-v4/health?sender=core").await;
    assert_eq!(st, StatusCode::OK, "{h_v4}");
    let p_v4 = &h_v4["paths"][0];
    assert_eq!(p_v4["state"], "healthy", "{h_v4}");
    assert!(p_v4["queries_24h"].as_u64().unwrap() >= 1, "{h_v4}");
    assert_eq!(p_v4["errors_24h"], 0);

    // Group health preserves member order [u-v6, u-v4].
    let (st, gh) = get(&c, "/upstream-groups/g-core/health?sender=core").await;
    assert_eq!(st, StatusCode::OK, "{gh}");
    let members = gh["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["upstream_id"], "u-v6");
    assert_eq!(members[0]["state"], "skipped");
    assert_eq!(members[1]["upstream_id"], "u-v4");
    assert_eq!(members[1]["state"], "healthy");

    // Offline edge reports state=offline on health endpoint.
    let (st, gh_off) = get(
        &c,
        &format!("/upstream-groups/g-core/health?sender={}", edge_off.id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{gh_off}");
    assert_eq!(gh_off["online"], false);
    assert_eq!(gh_off["members"][0]["state"], "offline");

    // On-demand proxy test: Core reaches local SOCKS5 proxy, edge-off is offline (allowed),
    // edge-dis is disabled (not in reachable_from.edges).
    send(
        &c,
        Method::POST,
        "/proxies",
        json!({
            "id": "px1",
            "name": "Local SOCKS",
            "protocol": "socks5",
            "address": socks.addr.to_string(),
            "reachable_from": {"core": true, "edges": [edge_off.id]}
        }),
    )
    .await;
    let r = common::feeds::ui(&c, Method::POST, "/proxies/px1/test")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let pt: Value = r.json().await.unwrap();
    let senders = pt["senders"].as_array().unwrap();
    let by_sender = |id: &str| senders.iter().find(|s| s["sender"] == id).unwrap();
    assert_eq!(by_sender("core")["state"], "reachable", "{pt}");
    assert_eq!(by_sender(&edge_off.id)["state"], "offline", "{pt}");
    assert_eq!(by_sender(&edge_dis.id)["state"], "disabled", "{pt}");
}
