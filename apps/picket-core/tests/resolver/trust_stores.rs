//! Named trust stores (#11, decision record 0220): a store's certificates are the only roots for
//! whatever names it.
//!
//! - CRUD at `/trust-stores`, with each certificate's subject and expiry in what a read returns.
//! - A store holds certificates only: a pasted private key is refused, and never echoed.
//! - A store something names can't be deleted (its "Used by" says what names it).
//! - An HTTPS proxy names a store for its own certificate, apart from its providers' stores for
//!   the destinations inside its tunnel; a SOCKS5 or plain proxy takes none.
//! - Rotating a store's certificates re-renders the edge configs that carry them.
//! - A feed provider's downloads and a lookup provider's requests trust their store alone.

use crate::common;

use base64::Engine;
use common::bundles::{get, put_entity};
use common::edge::eventually;
use common::feeds::ui;
use picket_lookup::{AsyncOptions, AsyncResult};
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const LISTS: &str = "lists.example";

/// A self-signed CA certificate, as PEM.
fn other_ca() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["other-ca.example".to_string()]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.self_signed(&key).unwrap().pem()
}

/// A test server's CA, as PEM.
fn ca_of(srv: &TestServer) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(&srv.root_der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

async fn send(c: &common::Core, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, method, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

#[track_caller]
fn refused_with(st: StatusCode, v: &Value, code: &str) {
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .is_some_and(|i| i.iter().any(|i| i["code"] == code)),
        "expected {code}: {v}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trust_store_crud_and_refusals() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let pem = other_ca();

    // Create: what comes back names each certificate.
    let (st, out) = send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": pem}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let certs = out["entity"]["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1, "{out}");
    assert!(
        certs[0]["not_after"].as_str().is_some_and(|s| !s.is_empty()),
        "{out}"
    );
    assert!(certs[0]["subject"].is_string(), "{out}");
    let (st, list) = get(&c, "/trust-stores").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["items"][0]["id"], "lan-ca");
    assert_eq!(list["items"][0]["certificates"].as_array().unwrap().len(), 1);
    let (_, one) = get(&c, "/trust-stores/lan-ca").await;
    assert_eq!(one["pem"], pem.as_str());

    // A private key pasted with the certificate is refused, and its body never comes back.
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": format!("{pem}{key}")}),
    )
    .await;
    refused_with(st, &v, "bad_trust_store");
    assert!(v.to_string().contains("PRIVATE KEY"), "{v}");
    let body_line = key.lines().nth(1).unwrap();
    assert!(
        !v.to_string().contains(body_line),
        "the key never comes back: {v}"
    );
    let (_, one) = get(&c, "/trust-stores/lan-ca").await;
    assert_eq!(one["pem"], pem.as_str(), "nothing was stored");
    let (st, v) = send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "junk", "name": "Junk", "pem": format!("{pem}trailing junk")}),
    )
    .await;
    refused_with(st, &v, "bad_trust_store");

    // An upstream names it; then it can't be deleted, and "Used by" says who names it.
    let (st, v) = send(&c, Method::POST, "/upstreams", json!({"id": "lan-dot", "name": "LAN DoT", "protocol": "dot",
        "ip": "192.168.1.53", "port": 853, "tls_host": "dns.home.arpa", "operator": "lan", "trust_store": "lan-ca"})).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "lan-udp", "name": "LAN", "protocol": "udp",
        "ip": "192.168.1.53", "port": 53, "operator": "lan", "trust_store": "lan-ca"}),
    )
    .await;
    refused_with(st, &v, "trust_store_plain");
    let (st, v) = send(&c, Method::POST, "/upstreams", json!({"id": "x", "name": "x", "protocol": "dot",
        "ip": "192.168.1.54", "port": 853, "tls_host": "x.home.arpa", "operator": "lan", "trust_store": "nope"})).await;
    refused_with(st, &v, "unknown_trust_store");
    let (_, refs) = get(&c, "/references?kind=trust_store&id=lan-ca").await;
    assert!(
        refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "upstream"
                && u["id"] == "lan-dot"
                && u["role"] == "trust"
                && u["field"] == "trust_store"),
        "{refs}"
    );
    let r = ui(&c, Method::DELETE, "/trust-stores/lan-ca")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let why = r.text().await.unwrap();
    assert!(
        why.contains(r#"trust store \"LAN CA\" is used by upstream \"LAN DoT\""#),
        "{why}"
    );
    assert_eq!(
        get(&c, "/trust-stores/lan-ca").await.0,
        StatusCode::OK,
        "still there"
    );

    // A feed provider names one through any proxy: it checks the destination inside the tunnel.
    // An HTTPS proxy names its own for its own certificate; a SOCKS5 or plain one takes none.
    for (id, protocol) in [("tls-proxy", "https"), ("socks", "socks5")] {
        let (st, v) = send(
            &c,
            Method::POST,
            "/proxies",
            json!({"id": id, "name": id, "protocol": protocol, "address": "192.0.2.10:3128"}),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
    }
    let (st, v) = send(
        &c,
        Method::PUT,
        "/proxies/tls-proxy",
        json!({"id": "tls-proxy", "name": "tls-proxy", "protocol": "https",
        "address": "192.0.2.10:3128", "trust_store": "lan-ca"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = send(
        &c,
        Method::PUT,
        "/proxies/socks",
        json!({"id": "socks", "name": "socks", "protocol": "socks5",
        "address": "192.0.2.10:3128", "trust_store": "lan-ca"}),
    )
    .await;
    refused_with(st, &v, "trust_store_not_https");
    let feed_provider = |proxy: &str| {
        json!({"id": "lists", "name": "Lists", "module": "http", "enabled": false, "proxy": proxy, "trust_store": "lan-ca",
               "config": {"url": format!("https://{LISTS}/a.txt")}, "files": [{"match": "response", "feed": {"format": "plain"}}]})
    };
    let (st, v) = send(&c, Method::POST, "/feed-providers", feed_provider("tls-proxy")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = send(&c, Method::PUT, "/feed-providers/lists", feed_provider("socks")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The HTTPS proxy can't turn plain while it names a store.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/proxies/tls-proxy",
        json!({"id": "tls-proxy", "name": "tls-proxy", "protocol": "http",
        "address": "192.0.2.10:3128", "trust_store": "lan-ca"}),
    )
    .await;
    refused_with(st, &v, "trust_store_not_https");

    // A lookup provider: an HTTP module can name one; a dns provider's servers carry their own.
    let lookup = |module: &str, config: Value| json!({"id": "lp", "name": "LP", "module": module, "trust_store": "lan-ca", "config": config});
    let (st, v) = send(
        &c,
        Method::POST,
        "/lookup-providers",
        lookup(
            "dns",
            json!({"servers": [{"ip": "192.168.1.53"}], "transport": "udp"}),
        ),
    )
    .await;
    refused_with(st, &v, "trust_store_dns");
    let (st, v) = send(&c, Method::POST, "/lookup-providers", lookup("http_json",
        json!({"url": "https://risk.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}))).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (_, lp) = get(&c, "/lookup-providers/lp").await;
    assert_eq!(lp["trust_store"], "lan-ca", "{lp}");
    let (_, resolved) = get(&c, "/lookup-providers/lp/resolved").await;
    assert!(
        resolved["provenance"].get("trust_store").is_none(),
        "managed, never inherited: {resolved}"
    );
    let (_, refs) = get(&c, "/references?kind=trust_store&id=lan-ca").await;
    let users: Vec<(String, String)> = refs["used_by"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| {
            (
                u["kind"].as_str().unwrap().to_string(),
                u["id"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    for want in [
        ("upstream", "lan-dot"),
        ("feed_provider", "lists"),
        ("lookup_provider", "lp"),
        ("proxy", "tls-proxy"),
    ] {
        assert!(users.contains(&(want.0.into(), want.1.into())), "{users:?}");
    }

    // A certificate close to its expiry is accepted with a warning.
    let soon = {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["soon.example".to_string()]).unwrap();
        let now = rcgen::date_time_ymd(1970, 1, 1)
            + std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
        p.not_after = now + std::time::Duration::from_secs(5 * 86_400);
        p.self_signed(&key).unwrap().pem()
    };
    let (st, v) = send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "soon", "name": "Soon", "pem": soon}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(
        v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "certificate_expiring"),
        "{v}"
    );

    // Unnamed everywhere, it can go.
    for path in [
        "/lookup-providers/lp",
        "/feeds/lists",
        "/feed-providers/lists",
        "/upstreams/lan-dot",
        "/proxies/tls-proxy",
    ] {
        let r = ui(&c, Method::DELETE, path).send().await.unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.text().await.unwrap());
    }
    let r = ui(&c, Method::DELETE, "/trust-stores/lan-ca")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(get(&c, "/trust-stores/lan-ca").await.0, StatusCode::NOT_FOUND);
}

/// Rotating a store's certificates is an edit of every upstream that names it: the edge configs
/// carrying those upstreams are rendered again with the new certificates, inline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_a_store_rerenders_the_edges_that_carry_it() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let edge = common::edge::FakeEdge::registered(&c, "e1").await;
    let (old, new) = (other_ca(), other_ca());
    put_entity(
        &c,
        "trust-stores",
        "lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": old}),
    )
    .await;
    put_entity(&c, "upstreams", "lan-dot", json!({"id": "lan-dot", "name": "LAN DoT", "protocol": "dot",
        "ip": "192.168.1.53", "port": 853, "tls_host": "dns.home.arpa", "operator": "lan", "trust_store": "lan-ca"})).await;
    put_entity(
        &c,
        "upstream-groups",
        "lan",
        json!({"id": "lan", "name": "LAN", "upstreams": ["lan-dot"]}),
    )
    .await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    p["upstream_group"] = json!("lan");
    put_entity(&c, "profiles", "default", p).await;
    let served = |c: &common::Core| {
        let p = c.state.edges.publisher.current(&edge.id).unwrap();
        let cfg: Value = serde_json::from_slice(&p.config_bytes).unwrap();
        (p.config_id.clone(), cfg)
    };
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let (first_id, cfg) = served(&c);
    assert_eq!(
        cfg["upstreams"]["lan-dot"]["trust_store"],
        old.as_str(),
        "the certificates, inline"
    );

    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": new}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The save alone republishes it (the configuration watcher renders; no explicit render).
    assert!(
        common::edge::eventually(|| async { served(&c).0 != first_id }).await,
        "the rotation republishes the edge's config"
    );
    let (_, cfg) = served(&c);
    assert_eq!(cfg["upstreams"]["lan-dot"]["trust_store"], new.as_str());
    // What the edge fetches is the new config.
    let (status, _, fetched) = edge.config(None).await;
    assert_eq!(status, 200);
    assert_eq!(fetched["upstreams"]["lan-dot"]["trust_store"], new.as_str());
}

/// A provider's HTTP client trusts its store alone when the store doesn't add Mozilla's roots: with
/// another CA's store its requests are refused even though the test server's CA is among the
/// client's extra roots; with the server's own CA as the store they succeed. For a feed provider's
/// downloads and for a lookup provider on core, and a rotation of the store reaches the running
/// clients, as does turning `mozilla_roots` on or off (#73).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_trust_only_their_store() {
    let srv = TestServer::start(&[LISTS], |req| {
        if req.path.starts_with("/risk/") {
            Reply::ok(r#"{"risk": 1}"#).header("content-type", "application/json")
        } else {
            Reply::ok("a.example\n")
        }
    })
    .await;
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            ..Default::default()
        },
    )
    .await;
    c.state.clock.pin(true);
    put_entity(
        &c,
        "trust-stores",
        "elsewhere",
        json!({"id": "elsewhere", "name": "Elsewhere", "pem": other_ca(), "mozilla_roots": false}),
    )
    .await;
    put_entity(
        &c,
        "trust-stores",
        "lists-ca",
        json!({"id": "lists-ca", "name": "Lists CA", "pem": ca_of(&srv), "mozilla_roots": false}),
    )
    .await;

    // Feed downloads.
    let count = |sql: &'static str| {
        let state = c.state.clone();
        async move {
            state
                .db
                .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap()
        }
    };
    let provider = |store: &str| {
        json!({"id": "lists", "name": "Lists", "module": "http", "trust_store": store,
               "config": {"url": format!("https://{LISTS}/a.txt")}, "files": [{"match": "response", "feed": {"format": "plain"}}]})
    };
    let (st, v) = send(&c, Method::POST, "/feed-providers", provider("elsewhere")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(
        eventually(|| async {
            count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists' AND ok = 0").await
                >= 1
        })
        .await,
        "the check with another CA's store fails"
    );
    assert_eq!(
        count("SELECT count(*) FROM feed_runs WHERE feed_id = 'lists' AND status = 'accepted'").await,
        0
    );
    let downloads = srv.seen().iter().filter(|s| s.path == "/a.txt").count();
    assert_eq!(downloads, 0, "no request reached the server");
    // The store's certificates become the server's CA: the next check downloads. The rotation
    // gives the provider a new route generation, so checks, redirects and SQS connections made
    // with the old roots stop and pooled clients are rebuilt.
    let route_gen = || count("SELECT proxy_gen FROM feed_provider_state WHERE provider_id = 'lists'");
    let before = route_gen().await;
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/elsewhere",
        json!({"id": "elsewhere", "name": "Elsewhere", "pem": ca_of(&srv), "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        route_gen().await > before,
        "a rotation renews the provider's route"
    );
    // Check now (past the provider's min_interval since the failed check).
    common::feeds::check_provider(&c, "lists").await;
    assert!(
        eventually(|| async {
            count("SELECT count(*) FROM feed_runs WHERE feed_id = 'lists' AND status = 'accepted'").await >= 1
        })
        .await,
        "the download trusts the rotated store"
    );
    // #73: turning the store's `mozilla_roots` on is a route change for the provider too (its
    // pooled clients are rebuilt with the public roots beside the store).
    let before = route_gen().await;
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/elsewhere",
        json!({"id": "elsewhere", "name": "Elsewhere", "pem": other_ca(), "mozilla_roots": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(route_gen().await > before, "the flag renews the provider's route");
    let failed =
        count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists' AND ok = 0").await;
    let checks = count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists'").await;
    common::feeds::check_provider(&c, "lists").await;
    assert!(
        eventually(|| async {
            count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists'").await > checks
        })
        .await,
        "another check ran"
    );
    assert_eq!(
        count("SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'lists' AND ok = 0").await,
        failed,
        "another CA's store beside the public (here: extra) roots still trusts the server"
    );

    // A lookup provider on core.
    let lookup = |store: &str| {
        json!({"id": "risk", "name": "Risk", "module": "http_json", "trust_store": store, "recheck": {"enabled": false},
               "config": {"url": format!("https://{LISTS}/risk/{{domain}}"), "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
    };
    let (st, v) = send(&c, Method::POST, "/lookup-providers", lookup("lists-ca")).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("risk").expect("core runs the provider");
    let a = client.lookup_async("one.example", AsyncOptions::default()).await;
    assert!(matches!(a.result, AsyncResult::Answer { .. }), "trusted: {a:?}");
    // Another CA's store: refused, whatever extra roots the client has.
    put_entity(
        &c,
        "trust-stores",
        "other",
        json!({"id": "other", "name": "Other", "pem": other_ca(), "mozilla_roots": false}),
    )
    .await;
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/risk", lookup("other")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("risk").unwrap();
    let a = client.lookup_async("two.example", AsyncOptions::default()).await;
    assert!(
        !matches!(a.result, AsyncResult::Answer { .. }),
        "not trusted: {a:?}"
    );
    assert!(
        !srv.seen().iter().any(|s| s.path == "/risk/two.example"),
        "no request reached the server"
    );
    // Rotating that store to the server's CA reaches the running client.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/other",
        json!({"id": "other", "name": "Other", "pem": ca_of(&srv), "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("risk").unwrap();
    let a = client
        .lookup_async("three.example", AsyncOptions::default())
        .await;
    assert!(
        matches!(a.result, AsyncResult::Answer { .. }),
        "the rotated store: {a:?}"
    );
    // #73: another CA's store that adds Mozilla's roots (the extra roots stand in for them here)
    // trusts the server again; turning the flag off alone reaches the running client too.
    // One CA for both updates, so the second changes the flag alone.
    let other = other_ca();
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/other",
        json!({"id": "other", "name": "Other", "pem": other, "mozilla_roots": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("risk").unwrap();
    let a = client.lookup_async("four.example", AsyncOptions::default()).await;
    assert!(
        matches!(a.result, AsyncResult::Answer { .. }),
        "beside Mozilla's roots: {a:?}"
    );
    let (st, v) = send(
        &c,
        Method::PUT,
        "/trust-stores/other",
        json!({"id": "other", "name": "Other", "pem": other, "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("risk").unwrap();
    let a = client.lookup_async("five.example", AsyncOptions::default()).await;
    assert!(
        !matches!(a.result, AsyncResult::Answer { .. }),
        "its certificates alone again: {a:?}"
    );
}

/// Open trust store certificate alerts: (kind, severity, dedupe key, details).
async fn open_cert_alerts(c: &common::Core) -> Vec<(String, String, String, Value)> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare(
                "SELECT kind, severity, dedupe_key, details_json FROM alerts
                 WHERE state = 'open' AND kind LIKE 'trust_store_certificate_%' ORDER BY dedupe_key",
            )?;
            let rows = st
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or(Value::Null),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .unwrap()
}

/// A self-signed certificate valid until `secs` from now, as PEM.
fn cert_valid_for(name: &str, secs: u64) -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec![format!("{name}.example")]).unwrap();
    p.distinguished_name.push(rcgen::DnType::CommonName, name);
    let now = rcgen::date_time_ymd(1970, 1, 1)
        + std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
    p.not_before = now - std::time::Duration::from_secs(3600);
    p.not_after = now + std::time::Duration::from_secs(secs);
    p.self_signed(&key).unwrap().pem()
}

/// core.md §9: a used store's certificate that expires within 30 days raises a warning, one that
/// has expired a critical alert, each naming the store, the certificate and what uses the store,
/// once per store and certificate fingerprint. They resolve on their own when the certificate
/// is replaced or the store is no longer used; an unused store raises nothing. Core checks after
/// each configuration change, so a save is enough; `check_expiry` is the daily check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_expiry_raises_and_resolves_alerts() {
    // The checks read core's clock: the test moves it past the certificate's end.
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    // A short-lived certificate: it expires a few seconds in.
    let short = cert_valid_for("short-lived", 3);
    put_entity(
        &c,
        "trust-stores",
        "lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": short}),
    )
    .await;
    picket_core::config::trust::check_expiry(&c.state).await.unwrap();
    assert!(
        open_cert_alerts(&c).await.is_empty(),
        "an unused store raises nothing"
    );

    put_entity(&c, "upstreams", "lan-dot", json!({"id": "lan-dot", "name": "LAN DoT", "protocol": "dot",
        "ip": "192.168.1.53", "port": 853, "tls_host": "dns.home.arpa", "operator": "lan", "trust_store": "lan-ca"})).await;
    assert!(
        eventually(|| async { open_cert_alerts(&c).await.len() == 1 }).await,
        "the save raised it: {:?}",
        open_cert_alerts(&c).await
    );
    let alerts = open_cert_alerts(&c).await;
    let (kind, severity, key, details) = &alerts[0];
    assert_eq!(
        (kind.as_str(), severity.as_str()),
        ("trust_store_certificate_expiring", "warning")
    );
    assert!(
        key.starts_with("trust_store_certificate_expiring:lan-ca:SHA256:"),
        "{key}"
    );
    assert_eq!(details["trust_store"], "lan-ca");
    assert!(
        details["subject"].as_str().unwrap().contains("short-lived"),
        "{details}"
    );
    assert_eq!(details["used_by"][0]["kind"], "upstream");
    assert_eq!(details["used_by"][0]["id"], "lan-dot");
    // Checked again: still one alert, raised once.
    picket_core::config::trust::check_expiry(&c.state).await.unwrap();
    assert_eq!(open_cert_alerts(&c).await.len(), 1);

    // It expires: the daily check moves it to the critical kind.
    time.step_wall(jiff::SignedDuration::from_hours(1));
    picket_core::config::trust::check_expiry(&c.state).await.unwrap();
    let alerts = open_cert_alerts(&c).await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(
        (alerts[0].0.as_str(), alerts[0].1.as_str()),
        ("trust_store_certificate_expired", "critical")
    );
    assert_eq!(
        alerts[0].2,
        key.replace("expiring", "expired"),
        "the same store and certificate"
    );

    // Replaced: resolved at once by the save.
    let fresh = cert_valid_for("fresh", 400 * 86_400);
    put_entity(
        &c,
        "trust-stores",
        "lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": fresh}),
    )
    .await;
    assert!(
        eventually(|| async { open_cert_alerts(&c).await.is_empty() }).await,
        "{:?}",
        open_cert_alerts(&c).await
    );

    // An expiring one again, then the store left unused: resolved.
    put_entity(
        &c,
        "trust-stores",
        "lan-ca",
        json!({"id": "lan-ca", "name": "LAN CA", "pem": cert_valid_for("soon", 5 * 86_400)}),
    )
    .await;
    assert!(eventually(|| async { open_cert_alerts(&c).await.len() == 1 }).await);
    put_entity(
        &c,
        "upstreams",
        "lan-dot",
        json!({"id": "lan-dot", "name": "LAN DoT", "protocol": "dot",
        "ip": "192.168.1.53", "port": 853, "tls_host": "dns.home.arpa", "operator": "lan"}),
    )
    .await;
    assert!(
        eventually(|| async { open_cert_alerts(&c).await.is_empty() }).await,
        "{:?}",
        open_cert_alerts(&c).await
    );
    let (_, kinds) = get(&c, "/alert-kinds").await;
    for kind in [
        "trust_store_certificate_expiring",
        "trust_store_certificate_expired",
    ] {
        assert!(
            kinds
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["kind"] == kind && k["area"] == "health"),
            "{kind}"
        );
    }
}
