//! #11 "Shared resolver acceptance tests": DNS consumers resolve through a selected shared
//! upstream group, never through inline servers or the host's resolver.
//!
//! - Feed downloads (and SQS triggers, `feed_sqs::sqs_uses_the_configured_doh_resolver_…`)
//!   resolve their service hostnames through the group core's `resolver` names; an edit to the
//!   group moves the next lookup to its new member, with no change to the setting.
//! - A `dns` lookup provider that selects a group sends its verdict query to that group's member,
//!   while the profile forwards ordinary queries through another group.

use crate::common;

use std::sync::{Arc, Mutex};

use base64::Engine;
use common::bundles::{get, put_entity};
use common::edge::eventually;
use common::feeds::ui;
use hickory_proto::op::Message;
use hickory_proto::rr::{RData, Record, RecordType, rdata::A};
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_lookup::{AsyncOptions, AsyncResult};
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const LISTS: &str = "lists.example";

/// A DoH server for `tls_name` that answers A queries for `LISTS` with 127.0.0.1, with its own
/// CA as the PEM trust store an upstream names.
async fn doh(tls_name: &str) -> (TestServer, String) {
    let lists = common::zones::name(LISTS);
    let srv = TestServer::start(&[tls_name], move |request| {
        let query = Message::from_vec(&request.body).unwrap();
        let question = query.queries.first().unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.add_query(question.clone());
        if question.name() == &lists && question.query_type() == RecordType::A {
            reply.add_answer(Record::from_rdata(
                lists.clone(),
                30,
                RData::A(A([127, 0, 0, 1].into())),
            ));
        }
        Reply::ok(reply.to_vec().unwrap()).header("content-type", "application/dns-message")
    })
    .await;
    let ca = base64::engine::general_purpose::STANDARD.encode(&srv.root_der);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{ca}\n-----END CERTIFICATE-----\n");
    (srv, pem)
}

/// The A queries for `LISTS` a DoH server was asked.
fn asked_for_lists(srv: &TestServer) -> usize {
    let lists = common::zones::name(LISTS);
    srv.seen()
        .iter()
        .filter(|s| {
            Message::from_vec(&s.body).is_ok_and(|m| {
                m.queries
                    .iter()
                    .any(|q| q.name() == &lists && q.query_type() == RecordType::A)
            })
        })
        .count()
}

async fn send(c: &common::Core, method: Method, path: &str, body: Value) {
    let r = ui(c, method, path).json(&body).send().await.unwrap();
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

/// Adds an `http` provider for `https://LISTS/<id>.txt`; its first check starts at once.
async fn provider(c: &common::Core, id: &str) {
    let r = ui(c, Method::POST, "/feed-providers")
        .json(&json!({"id": id, "name": id, "module": "http", "config": {"url": format!("https://{LISTS}/{id}.txt")},
                      "files": [{"match": "response", "feed": {"format": "plain"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

/// Feed downloads resolve their host through the member of core's resolver group, each member
/// with its own trust store; an edit to the group's membership moves the next download to the
/// new member; and a member that can't be used stops downloads rather than falling back to the
/// host's resolver.
#[tokio::test(flavor = "multi_thread")]
async fn feed_downloads_resolve_through_cores_resolver_group() {
    let list = TestServer::start(&[LISTS], |_| Reply::ok("a.example\n")).await;
    let (d1, ca1) = doh("resolver-one.example").await;
    let (d2, ca2) = doh("resolver-two.example").await;
    // Only the group's members can say where `LISTS` is: no host override for it.
    let mut feed_http = picket_download::testkit::http_options(&list);
    feed_http.resolve.retain(|(host, _)| host != LISTS);
    feed_http.test_dns_port = list.addr.port();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http,
            ..Default::default()
        },
    )
    .await;
    // Each member trusts its own CA alone (a named trust store each, #11).
    for (id, ca) in [("ca-1", &ca1), ("ca-2", &ca2)] {
        send(
            &c,
            Method::POST,
            "/trust-stores",
            json!({"id": id, "name": id, "pem": ca}),
        )
        .await;
    }
    let upstream = |id: &str, srv: &TestServer, tls_host: &str, store: &str| {
        json!({"id": id, "name": id, "protocol": "doh", "ip": srv.addr.ip(), "port": srv.addr.port(),
               "tls_host": tls_host, "path": "/dns-query", "trust_store": store, "operator": id})
    };
    send(
        &c,
        Method::POST,
        "/upstreams",
        upstream("doh-1", &d1, "resolver-one.example", "ca-1"),
    )
    .await;
    send(
        &c,
        Method::POST,
        "/upstreams",
        upstream("doh-2", &d2, "resolver-two.example", "ca-2"),
    )
    .await;
    let group = |members: &[&str]| json!({"id": "core-dns", "name": "Core DNS", "upstreams": members, "strategy": "failover"});
    send(&c, Method::POST, "/upstream-groups", group(&["doh-1"])).await;
    send(
        &c,
        Method::PUT,
        "/settings",
        json!({"resolver": {"group": "core-dns"}}),
    )
    .await;
    let (_, refs) = get(&c, "/references?kind=upstream_group&id=core-dns").await;
    assert!(
        refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "settings" && u["role"] == "core_resolver"),
        "{refs}"
    );

    provider(&c, "p1").await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p1").await >= 1 }).await,
        "the download through doh-1"
    );
    assert!(asked_for_lists(&d1) >= 1, "doh-1 resolved the list's host");
    assert_eq!(asked_for_lists(&d2), 0, "doh-2 isn't in the group yet");

    // The group now holds doh-2 only: the setting is unchanged, the next download asks doh-2.
    send(&c, Method::PUT, "/upstream-groups/core-dns", group(&["doh-2"])).await;
    let before = asked_for_lists(&d1);
    provider(&c, "p2").await;
    assert!(
        eventually(|| async { accepted_runs(&c, "p2").await >= 1 }).await,
        "the download through doh-2"
    );
    assert!(
        asked_for_lists(&d2) >= 1,
        "doh-2 resolved the list's host after the group edit"
    );
    assert_eq!(
        asked_for_lists(&d1),
        before,
        "doh-1 left the group and isn't asked again"
    );

    // doh-2's upstream now names doh-1's CA: each member keeps its own roots, so the member's
    // certificate is refused, and nothing falls back to the host's resolver.
    send(
        &c,
        Method::PUT,
        "/upstreams/doh-2",
        upstream("doh-2", &d2, "resolver-two.example", "ca-1"),
    )
    .await;
    let asked = asked_for_lists(&d2);
    provider(&c, "p3").await;
    assert!(eventually(|| async { checks(&c, "p3").await >= 1 && !c.state.feeds.is_checking("p3") }).await);
    assert_eq!(
        asked_for_lists(&d2),
        asked,
        "a member that fails TLS answers nothing"
    );
    assert_eq!(
        accepted_runs(&c, "p3").await,
        0,
        "no download without the group's answer"
    );
}

/// A UDP DNS server on loopback that records the names it is asked and answers every A query
/// with 192.0.2.1 (NOERROR, TTL 60).
async fn recording_upstream() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let names: Arc<Mutex<Vec<String>>> = Default::default();
    let seen = names.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else {
                return;
            };
            let Ok(q) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let Some(question) = q.queries.first().cloned() else {
                continue;
            };
            seen.lock()
                .unwrap()
                .push(question.name().to_string().trim_end_matches('.').to_string());
            let mut reply = Message::response(q.metadata.id, q.metadata.op_code);
            reply.metadata.recursion_desired = true;
            reply.metadata.recursion_available = true;
            reply.add_query(question.clone());
            if question.query_type() == RecordType::A {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(A([192, 0, 2, 1].into())),
                ));
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test mock server I/O where the peer may be gone"
            )]
            let _ = s.send_to(&reply.to_vec().unwrap(), from).await;
        }
    });
    (addr, names)
}

/// A `dns` lookup provider whose `servers` name the `verdicts` group sends its verdict queries to
/// that group's member, while the profile forwards ordinary queries through the `forwarding`
/// group; an edit to `verdicts` moves the next verdict query to its new member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_lookup_provider_asks_its_own_group_not_the_forwarding_one() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let (fwd, fwd_names) = recording_upstream().await;
    let (v1, v1_names) = recording_upstream().await;
    let (v2, v2_names) = recording_upstream().await;
    for (id, addr) in [("fwd", fwd), ("v1", v1), ("v2", v2)] {
        put_entity(
            &c,
            "upstreams",
            id,
            json!({"id": id, "name": id, "protocol": "udp", "ip": "127.0.0.1",
            "port": addr.port(), "operator": "lan"}),
        )
        .await;
    }
    put_entity(
        &c,
        "upstream-groups",
        "forwarding",
        json!({"id": "forwarding", "name": "Forwarding", "upstreams": ["fwd"]}),
    )
    .await;
    put_entity(
        &c,
        "upstream-groups",
        "verdicts",
        json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["v1"]}),
    )
    .await;
    let (st, mut p) = get(&c, "/profiles/default").await;
    assert_eq!(st, 200, "{p}");
    p["upstream_group"] = json!("forwarding");
    put_entity(&c, "profiles", "default", p).await;
    // Its self-test runs on core when it is saved: the first verdict query.
    c.state
        .config
        .apply(
            EntityKind::LookupProvider,
            Op::Create(json!({"id": "filter", "name": "Filter", "module": "dns",
                "config": {"servers": {"group": "verdicts"},
                           "self_test": {"name": "selftest.example", "expect": "clean", "cron": "0 * * * *"}},
                "recheck": {"enabled": false}})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    let (_, refs) = get(&c, "/references?kind=upstream_group&id=verdicts").await;
    assert!(
        refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "lookup_provider"
                && u["id"] == "filter"
                && u["role"] == "verdict_servers"
                && u["field"] == "config.servers.group"),
        "{refs}"
    );
    let asked = |names: &Arc<Mutex<Vec<String>>>, name: &str| names.lock().unwrap().iter().any(|n| n == name);
    assert!(
        eventually(|| async { asked(&v1_names, "selftest.example") }).await,
        "the verdict query went to the provider's group"
    );
    // The edge's config carries the group's members as the provider's servers.
    let m = c.state.config.model().await.unwrap();
    let runs = picket_core::config::shared::runtime_lookup_config(&m, &m.lookup_providers["filter"]).unwrap();
    assert_eq!(runs["servers"][0]["port"], v1.port());
    assert_eq!(runs["servers"][0]["upstream"], "v1");
    assert_eq!(runs["group"], "verdicts");

    // A recheck-free lookup on core for a client's name: still the provider's group only.
    let client = c.state.lookups.client("filter").expect("core runs the provider");
    let answer = client
        .lookup_async("client-name.example", AsyncOptions::default())
        .await;
    assert!(matches!(answer.result, AsyncResult::Answer { .. }), "{answer:?}");
    assert!(asked(&v1_names, "client-name.example"));
    assert!(
        !asked(&fwd_names, "client-name.example"),
        "never through the forwarding group"
    );
    assert!(!asked(&fwd_names, "selftest.example"));

    // The group now holds v2: the provider's next verdict query goes there, with no edit to it.
    put_entity(
        &c,
        "upstream-groups",
        "verdicts",
        json!({"id": "verdicts", "name": "Verdicts", "upstreams": ["v2"]}),
    )
    .await;
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let cl = c
        .state
        .lookups
        .client("filter")
        .expect("core still runs the provider");
    let a = cl
        .lookup_async("after-edit.example", AsyncOptions::default())
        .await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "{a:?}");
    assert!(
        asked(&v2_names, "after-edit.example"),
        "the edited group's new member answers"
    );
    assert!(!asked(&v1_names, "after-edit.example"));
}
