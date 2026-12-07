//! #66 on core: groups and lookup providers route through named proxies, against local benign
//! fixtures (DoH servers, an HTTPS API and SOCKS5, HTTP and HTTPS CONNECT forwarders on
//! loopback).
//!
//! - Core's resolver dials its group's DoH member through the group's proxy: a direct feed
//!   provider's downloads resolve their host through it. With the proxy offline the lookup
//!   fails, nothing asks the member directly, and core raises `proxy_unreachable`.
//! - A `dns` lookup provider asks its group's member through the group's HTTPS proxy.
//! - An HTTP lookup provider sends its requests through its own proxy, the destination's name
//!   resolved by the proxy (core has no address for it).

use crate::common;

use base64::Engine;
use common::bundles::{get, put_entity};
use common::edge::eventually;
use common::proxy::{Kind, PROXY_NAME, Proxy, basic};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_core::modules::download::testkit::{Reply, TestServer};
use picket_lookup::{AsyncOptions, AsyncResult};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// A DoH server for `tls_name` answering every A query with 127.0.0.1, its CA as PEM.
async fn doh(tls_name: &str) -> (TestServer, String) {
    let srv = TestServer::start(&[tls_name], move |request| {
        let query = Message::from_vec(&request.body).unwrap();
        let question = query.queries.first().unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        if question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(question.name().clone(), 30, RData::A(A([127, 0, 0, 1].into()))));
        }
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let pem = pem_of(&srv.root_der);
    (srv, pem)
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
                m.queries
                    .iter()
                    .any(|q| q.name().to_string().trim_end_matches('.') == name && q.query_type() == RecordType::A)
            })
        })
        .count()
}

async fn send(c: &common::Core, method: Method, path: &str, body: Value) {
    let r = common::feeds::ui(c, method, path).json(&body).send().await.unwrap();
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
    count(c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'", feed).await
}

async fn checks(c: &common::Core, provider: &str) -> i64 {
    count(c, "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1", provider).await
}

async fn alert_open(c: &common::Core, key: &str) -> bool {
    count(c, "SELECT count(*) FROM alerts WHERE dedupe_key = ?1 AND state = 'open'", key).await > 0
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

/// Core's resolver group with a SOCKS5 route: a direct feed provider's host resolves through the
/// group's DoH member, dialed through the proxy to the member's address; with the proxy offline
/// a new name fails to resolve, the member isn't asked directly, and core raises
/// `proxy_unreachable` naming the proxy until a connection reaches it again.
#[tokio::test(flavor = "multi_thread")]
async fn cores_resolver_dials_its_group_through_the_groups_proxy() {
    let lists = TestServer::start(&["lists.example", "other.example"], |_| Reply::ok("a.example\n")).await;
    let (member, member_ca) = doh("resolver.example").await;
    let socks = Proxy::start(Kind::Socks5).await;
    let mut feed_http = lists.http_options();
    // Only the group's member can say where the lists are.
    feed_http.resolve.clear();
    feed_http.test_dns_port = lists.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "alerts": {"delays": {"proxy_unreachable": "0s"}}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http,
            ..Default::default()
        },
    )
    .await;
    send(&c, Method::POST, "/trust-stores", json!({"id": "member-ca", "name": "Member CA", "pem": member_ca})).await;
    send(&c, Method::POST, "/proxies", json!({"id": "relay", "name": "Relay", "protocol": "socks5",
        "address": socks.addr.to_string()}))
    .await;
    send(&c, Method::POST, "/upstreams", json!({"id": "doh-1", "name": "doh-1", "protocol": "doh",
        "ip": member.addr.ip(), "port": member.addr.port(), "tls_host": "resolver.example", "path": "/dns-query",
        "trust_store": "member-ca", "operator": "member"}))
    .await;
    send(&c, Method::POST, "/upstream-groups", json!({"id": "core-dns", "name": "Core DNS", "upstreams": ["doh-1"],
        "strategy": "failover", "proxy": "relay"}))
    .await;
    send(&c, Method::PUT, "/settings", json!({"resolver": {"group": "core-dns"}})).await;
    // The group's route and where it comes from.
    let (_, view) = get(&c, "/upstream-groups/core-dns/resolved").await;
    assert_eq!(view["effective"]["proxy"], "relay", "{view}");
    let (_, refs) = get(&c, "/references?kind=proxy&id=relay").await;
    assert!(
        refs["used_by"].as_array().unwrap().iter().any(|u| u["kind"] == "upstream_group" && u["id"] == "core-dns"),
        "{refs}"
    );

    provider(&c, "p1", "lists.example").await;
    assert!(eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await, "the download");
    assert!(asked(&member, "lists.example") >= 1, "the member resolved the host");
    assert!(
        socks.tunnels().contains(&member.addr.to_string()),
        "through the proxy, to the member's address: {:?}",
        socks.tunnels()
    );

    // The proxy goes offline; the member stays reachable directly.
    socks.offline().await;
    let before = member.seen().len();
    provider(&c, "p2", "other.example").await;
    assert!(eventually(|| async { checks(&c, "p2").await >= 1 && !c.state.feeds.is_checking("p2") }).await);
    assert_eq!(accepted_runs(&c, "p2").await, 0, "no download without the route's answer");
    assert_eq!(member.seen().len(), before, "nothing asked the member directly");
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(alert_open(&c, "proxy_unreachable:relay").await, "core can't reach the proxy");
}

/// A `dns` lookup provider asks its group's member through the group's HTTPS proxy (the proxy's
/// own certificate checked against its trust store, the member's inside the tunnel against the
/// member's); an HTTP lookup provider tunnels through its own HTTP proxy by name, core never
/// resolving the API's host; with that proxy offline its lookups fail and nothing reaches the
/// API directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_providers_route_their_dns_and_http_through_proxies_on_core() {
    let (member, member_ca) = doh("verdicts.example").await;
    let api = TestServer::start(&["api.example"], |_| Reply::ok(r#"{"risk": 9}"#)).await;
    let https = Proxy::start(Kind::Https).await;
    let http = Proxy::start(Kind::Http).await;
    let mut feed_http = api.http_options();
    // Core has no address for the API: only the proxy can reach it, by name.
    feed_http.resolve.clear();
    feed_http.extra_roots.push(member.root_der.clone());
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http,
            ..Default::default()
        },
    )
    .await;
    c.state.clock.pin(true);
    for (id, pem) in [("member-ca", &member_ca), ("proxy-ca", &https.pem)] {
        send(&c, Method::POST, "/trust-stores", json!({"id": id, "name": id, "pem": pem, "mozilla_roots": false})).await;
    }
    send(&c, Method::POST, "/proxies", json!({"id": "tls-relay", "name": "TLS relay", "protocol": "https",
        "address": https.addr.to_string(), "tls_server_name": PROXY_NAME, "trust_store": "proxy-ca"}))
    .await;
    send(&c, Method::POST, "/proxies", json!({"id": "api-relay", "name": "API relay", "protocol": "http",
        "address": http.addr.to_string()}))
    .await;
    put_entity(&c, "upstreams", "v1", json!({"id": "v1", "name": "v1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "verdicts.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "verdicts"}))
    .await;
    put_entity(&c, "upstream-groups", "verdicts", json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["v1"],
        "proxy": "tls-relay"}))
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
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "api", "name": "API", "module": "http_json", "proxy": "api-relay",
                "config": {"url": format!("https://api.example:{}/{{domain}}", api.addr.port()),
                           "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(c.state.lookups.reloaded(&c.state, std::time::Duration::from_secs(10)).await);

    // The dns provider: through the HTTPS proxy, to the member's address.
    let filter = c.state.lookups.client("filter").expect("core runs the provider");
    let a = filter.lookup_async("routed.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(asked(&member, "routed.example") >= 1);
    assert!(https.tunnels().contains(&member.addr.to_string()), "{:?}", https.tunnels());

    // The HTTP provider: through its own proxy, the API's name sent to the proxy.
    let client = c.state.lookups.client("api").expect("core runs the provider");
    let a = client.lookup_async("bad.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(api.seen().len(), 1, "the API answered through the proxy");
    assert_eq!(http.tunnels(), [format!("api.example:{}", api.addr.port())], "by name, never an address");

    // Its proxy goes offline: the lookup fails, and nothing reaches the API directly.
    http.offline().await;
    let a = client.lookup_async("other.example", AsyncOptions::default()).await;
    assert!(!matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert_eq!(api.seen().len(), 1, "nothing reached the API directly");
    // The DNS provider's route is another proxy: unaffected.
    let a = filter.lookup_async("still-routed.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
}

/// A feed provider routed through `proxy`, its list at `lists.example:<port>`.
async fn routed_provider(c: &common::Core, id: &str, proxy: &str, port: u16) {
    let r = common::feeds::ui(c, Method::POST, "/feed-providers")
        .json(&json!({"id": id, "name": id, "module": "http", "proxy": proxy,
                      "config": {"url": format!("https://lists.example:{port}/{id}.txt")},
                      "files": [{"match": "response", "feed": {"format": "plain"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

/// Checks feed provider `id` now and waits until that check is recorded and done.
async fn check_again(c: &common::Core, id: &str) {
    let before = checks(c, id).await;
    common::feeds::check_provider(c, id).await;
    assert!(eventually(|| async { checks(c, id).await > before && !c.state.feeds.is_checking(id) }).await);
}

/// Feed provider `id`'s check errors so far.
async fn check_errors(c: &common::Core, id: &str) -> Vec<String> {
    let id = id.to_string();
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare("SELECT coalesce(error, '') FROM feed_provider_checks WHERE provider_id = ?1 AND ok = 0")?;
            let rows = st.query_map([&id], |r| r.get::<_, String>(0))?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
        .unwrap()
}

fn failing(c: &common::Core, proxy: &str) -> Option<bool> {
    c.state
        .config
        .routes()
        .reach()
        .get(proxy)
        .filter(|r| r.observed)
        .map(|r| r.failing_since.is_some())
}

/// #66: what a feed provider's downloads through its own proxy tell core about the proxy. A
/// download that can't reach it makes core check the proxy itself, and `proxy_unreachable` is
/// raised; one that gets an answer through it again clears it, and the alert resolves. A proxy
/// that refuses the download's credentials answered: core checks it, finds it reachable and
/// raises nothing. The credentials are read from their secrets, the username's included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feed_downloads_tell_core_whether_their_proxy_is_reached() {
    let lists = TestServer::start(&["lists.example"], |_| Reply::ok("a.example\n")).await;
    let relay = Proxy::start(Kind::Http).await;
    let guarded = Proxy::start(Kind::Http).await;
    relay.require_basic("feed-user", "pw-1");
    guarded.require_basic("feed-user", "another password");
    let mut feed_http = lists.http_options();
    // Only the proxies know where the lists are.
    feed_http.resolve.clear();
    let port = lists.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "alerts": {"delays": {"proxy_unreachable": "0s"}}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http,
            ..Default::default()
        },
    )
    .await;
    for (n, v) in [("feed_user", "feed-user"), ("feed_pw", "pw-1")] {
        send(&c, Method::PUT, &format!("/secrets/{n}"), json!({"value": v})).await;
    }
    let auth = json!({"username_secret": "${secret:feed_user}", "password_secret": "${secret:feed_pw}"});
    for (id, p) in [("relay", &relay), ("guarded", &guarded)] {
        send(&c, Method::POST, "/proxies", json!({"id": id, "name": id, "protocol": "http",
            "address": p.addr.to_string(), "authentication": auth}))
        .await;
    }

    routed_provider(&c, "f1", "relay", port).await;
    assert!(
        eventually(|| async { accepted_runs(&c, "f1").await >= 1 }).await,
        "the download: {:?} {:?} {:?}",
        check_errors(&c, "f1").await,
        relay.tunnels(),
        relay.auths()
    );
    assert_eq!(relay.tunnels(), [format!("lists.example:{port}")]);
    assert_eq!(relay.auths(), [basic("feed-user", "pw-1")]);
    assert_eq!(failing(&c, "relay"), Some(false), "the answer came through the proxy");

    // Its credentials refused: the proxy answered, so core finds it reachable.
    let before = guarded.connections();
    routed_provider(&c, "f2", "guarded", port).await;
    assert!(eventually(|| async { checks(&c, "f2").await >= 1 && !c.state.feeds.is_checking("f2") }).await);
    assert_eq!(accepted_runs(&c, "f2").await, 0);
    assert!(guarded.tunnels().is_empty());
    assert!(
        eventually(|| async { guarded.connections() > before + 1 && failing(&c, "guarded").is_some() }).await,
        "the failed connect made core check the proxy itself"
    );
    assert_eq!(failing(&c, "guarded"), Some(false));
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(!alert_open(&c, "proxy_unreachable:guarded").await, "a refusal isn't unreachability");

    // Offline: the download can't reach it.
    let seen = lists.seen().len();
    relay.offline().await;
    check_again(&c, "f1").await;
    assert!(eventually(|| async { failing(&c, "relay") == Some(true) }).await);
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(alert_open(&c, "proxy_unreachable:relay").await);
    assert_eq!(lists.seen().len(), seen, "nothing reached the lists directly");

    // Back where it was: the next download's answer clears it, and the alert resolves.
    let back = Proxy::start_at(Kind::Http, relay.addr).await;
    back.require_basic("feed-user", "pw-1");
    check_again(&c, "f1").await;
    assert_eq!(back.tunnels(), [format!("lists.example:{port}")]);
    // The download's answer has core check the proxy's current endpoint, before any watch.
    assert!(eventually(|| async { failing(&c, "relay") == Some(false) }).await);
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(!alert_open(&c, "proxy_unreachable:relay").await);
}

/// #66: alerts a run left open are reconciled: a deleted proxy's resolves, and an existing
/// proxy nothing went through since the start is checked itself.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_alerts_left_open_are_reconciled_with_what_core_finds() {
    let quiet = Proxy::start(Kind::Socks5).await;
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "alerts": {"delays": {"proxy_unreachable": "0s"}}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    send(&c, Method::POST, "/proxies", json!({"id": "quiet", "name": "Quiet", "protocol": "socks5",
        "address": quiet.addr.to_string()}))
    .await;
    // Before the alerts: core's own watch may reconcile them before the pass below does.
    let before = quiet.connections();
    // As an earlier run left them: open for a proxy that's reachable now, and for one deleted.
    for id in ["quiet", "gone"] {
        let spec = picket_core::alerts::RaiseSpec::new(
            "proxy_unreachable",
            picket_core::alerts::Severity::Warning,
            format!("proxy_unreachable:{id}"),
            format!("Core can't reach proxy {id}"),
            json!({"proxy": id, "error": "earlier run"}),
        );
        c.state.alerts.raise(spec).await.unwrap();
        assert!(alert_open(&c, &format!("proxy_unreachable:{id}")).await);
    }
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(
        eventually(|| async { quiet.connections() > before }).await,
        "the proxy itself was checked"
    );
    assert!(!alert_open(&c, "proxy_unreachable:quiet").await);
    assert!(!alert_open(&c, "proxy_unreachable:gone").await);
}

/// One A query for `name`.
fn a_query(name: &str) -> Vec<u8> {
    let mut m = Message::new(7, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m.to_vec().unwrap()
}

/// #66: the DNSSEC audit asks its group's members through the group's proxy with the proxy's
/// credentials as they are now: queries on one revision share one session (one CONNECT); a
/// rotated password is a new revision, so the next query opens a new session with it, and the
/// session on the old one isn't used again. Another group with the same member through the
/// same proxy has sessions of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dnssec_audit_asks_through_its_groups_proxy_and_follows_a_rotation() {
    let (member, member_ca) = doh("audit.example").await;
    let relay = Proxy::start(Kind::Http).await;
    relay.require_basic("audit-user", "pw-1");
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    send(&c, Method::PUT, "/secrets/audit_pw", json!({"value": "pw-1"})).await;
    send(&c, Method::POST, "/trust-stores", json!({"id": "member-ca", "name": "Member CA", "pem": member_ca,
        "mozilla_roots": false}))
    .await;
    send(&c, Method::POST, "/proxies", json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string(),
        "authentication": {"username": "audit-user", "password_secret": "${secret:audit_pw}"}}))
    .await;
    put_entity(&c, "upstreams", "a1", json!({"id": "a1", "name": "a1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "audit.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "audit"}))
    .await;
    put_entity(&c, "upstream-groups", "audit", json!({"id": "audit", "name": "Audit", "upstreams": ["a1"],
        "proxy": "relay"}))
    .await;
    send(&c, Method::PUT, "/settings", json!({"dnssec": {"group": "audit"}})).await;
    let group = c.state.config.refs().dnssec.clone().expect("the audit's group");
    let m = group.members.first().expect("its member").clone();
    assert_eq!(m.route(), "relay");
    // The audit's own resolver, on core's production client; and another group with the same
    // member through the same proxy (as the cross-check's would be), asked on its own transport.
    use picket_core::dnssec::validator::ChainResolver as _;
    let resolver = picket_core::dnssec::resolver::GroupResolver::new(std::sync::Arc::downgrade(&c.state));
    let other = c.state.dnssec.group.client_for("other").expect("core's client");
    let timeout = std::time::Duration::from_secs(5);
    let audit = |name: &'static str| {
        let r = &resolver;
        async move {
            let a = r.query(&Name::from_ascii(name).unwrap(), RecordType::A).await.expect("an answer");
            assert!(!Message::from_vec(&a).unwrap().answers.is_empty());
        }
    };
    let ask_other = |name: &'static str| {
        let (o, server) = (&other, m.server.clone());
        async move {
            let a = o.query(&server, &a_query(name), timeout).await.expect("an answer");
            assert!(!Message::from_vec(&a).unwrap().answers.is_empty());
        }
    };

    audit("one.example.").await;
    audit("two.example.").await;
    assert_eq!(relay.tunnels(), [member.addr.to_string()], "one session for both, to the member's address");
    assert_eq!(relay.auths(), [basic("audit-user", "pw-1")]);
    // Another group's session is its own, reused for its own queries.
    ask_other("three.example.").await;
    ask_other("four.example.").await;
    assert_eq!(relay.tunnels().len(), 2, "{:?}", relay.tunnels());

    // A rotation: the proxy takes the new password only. Each group opens one new session.
    relay.require_basic("audit-user", "pw-2");
    send(&c, Method::PUT, "/secrets/audit_pw", json!({"value": "pw-2"})).await;
    audit("five.example.").await;
    audit("six.example.").await;
    ask_other("seven.example.").await;
    assert_eq!(relay.tunnels().len(), 4, "one new session each after the rotation: {:?}", relay.tunnels());
    assert_eq!(relay.auths()[2..], [basic("audit-user", "pw-2"), basic("audit-user", "pw-2")]);
    assert_eq!(asked(&member, "six.example"), 1);
}

/// #66: a `dns` lookup provider's route is its group's. A credential of the group's proxy
/// rotated in its secret is a new route revision for the provider on core (new connections, so
/// a call through the old route is neither joined nor stored), and its next lookup goes through
/// the proxy with the new credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_providers_group_route_rotation_is_a_new_provider_revision() {
    let (member, member_ca) = doh("verdicts.example").await;
    let relay = Proxy::start(Kind::Http).await;
    relay.require_basic("filter-user", "pw-1");
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await;
    c.state.clock.pin(true);
    send(&c, Method::PUT, "/secrets/filter_pw", json!({"value": "pw-1"})).await;
    send(&c, Method::POST, "/trust-stores", json!({"id": "member-ca", "name": "member-ca", "pem": member_ca,
        "mozilla_roots": false}))
    .await;
    send(&c, Method::POST, "/proxies", json!({"id": "relay", "name": "Relay", "protocol": "http",
        "address": relay.addr.to_string(),
        "authentication": {"username": "filter-user", "password_secret": "${secret:filter_pw}"}}))
    .await;
    put_entity(&c, "upstreams", "v1", json!({"id": "v1", "name": "v1", "protocol": "doh", "ip": member.addr.ip(),
        "port": member.addr.port(), "tls_host": "verdicts.example", "path": "/dns-query", "trust_store": "member-ca",
        "operator": "verdicts"}))
    .await;
    put_entity(&c, "upstream-groups", "verdicts", json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["v1"],
        "proxy": "relay"}))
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
    assert!(c.state.lookups.reloaded(&c.state, std::time::Duration::from_secs(10)).await);
    let filter = c.state.lookups.client("filter").expect("core runs the provider");
    let before = filter.route_revision();
    assert_ne!(before, 0, "its route is the group's proxy");
    let a = filter.lookup_async("one.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { storable: true, .. }), "{a:?}");
    assert_eq!(relay.auths(), [basic("filter-user", "pw-1")]);

    // The proxy's password rotates in its secret: the reach watch reads it, and the provider
    // gets the new revision.
    relay.require_basic("filter-user", "pw-2");
    send(&c, Method::PUT, "/secrets/filter_pw", json!({"value": "pw-2"})).await;
    picket_core::run::proxy_watch_pass(&c.state).await;
    assert!(eventually(|| async { filter.route_revision() != before }).await, "a new provider revision");
    let a = filter.lookup_async("two.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { storable: true, .. }), "{a:?}");
    assert_eq!(relay.auths().last(), Some(&basic("filter-user", "pw-2")));
    assert_eq!(asked(&member, "two.example"), 1);
}
