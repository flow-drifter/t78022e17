//! LAN CA certificate requests (core.md §11; security.md §2): a CSR signed only for an assigned
//! managed listener, bound to the registration it was pinned to across key changes, deletions and
//! re-creations, within its allowance, and asked to retry when its registration or release can't be
//! decided in time.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn csr_signs_only_assigned_managed_listeners_with_names_from_core() {
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    for (id, edge, managed) in [
        ("lan-dot", &a.id, true),
        ("plain-dns", &a.id, false),
        ("b-dot", &b.id, true),
    ] {
        let mut body = json!({"id": id, "name": id, "proto": if managed { "dot" } else { "dns" },
            "bind": if id == "b-dot" { "192.168.1.2:853" } else if managed { "192.168.1.1:853" } else { "192.168.1.1:5335" },
            "edges": [edge]});
        if managed {
            body["tls"] = json!({"managed": if id == "b-dot" { "b.home.arpa" } else { "dns.home.arpa" }});
        }
        c.state
            .config
            .apply(EntityKind::Listener, Op::Create(body), Actor::cli(), None)
            .await
            .unwrap();
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = rcgen::CertificateParams::new(vec!["evil.example.com".to_string()])
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let post = |e: &FakeEdge, listener: &str, pem: &str| {
        e.http
            .post(e.url("/v1/csr"))
            .json(&json!({"csr_pem": pem, "listener": listener}))
            .send()
    };
    let r = post(&a, "lan-dot", &csr).await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    let pem = v["cert_pem"].as_str().unwrap();
    let der = picket_core::identity::pem_to_der(pem, "CERTIFICATE").unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let sans: Vec<String> = cert
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|g| format!("{g:?}"))
        .collect();
    let joined = sans.join(" ");
    assert!(
        joined.contains("dns.home.arpa") && joined.contains("*.dns.home.arpa"),
        "{joined}"
    );
    assert!(
        joined.contains("192.168.1.1") || joined.contains("[192, 168, 1, 1]"),
        "{joined}"
    );
    assert!(
        !joined.contains("evil"),
        "names come from the listener, never the CSR"
    );
    assert!(v["chain_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    assert!(v["not_after"].as_str().is_some());

    // Another edge's listener, an unmanaged one, an unknown one: 403.
    assert_eq!(post(&a, "b-dot", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&b, "lan-dot", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&a, "plain-dns", &csr).await.unwrap().status(), 403);
    assert_eq!(post(&a, "nope", &csr).await.unwrap().status(), 403);
    // A CSR that doesn't parse or verify: 400.
    assert_eq!(post(&a, "lan-dot", "garbage").await.unwrap().status(), 400);
    // A leaf that would cover core's own address is refused.
    c.state
        .core_ips
        .store(std::sync::Arc::new(vec!["192.168.1.1".parse().unwrap()]));
    let r = post(&a, "lan-dot", &csr).await.unwrap();
    assert_eq!(r.status(), 403);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "conflict");
}

/// A managed (LAN CA) listener `id` named `name` on `edge`.
async fn managed_listener(c: &common::Core, id: &str, edge: &str, bind: &str, name: &str) {
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Create(
                json!({"id": id, "name": id, "proto": "dot", "bind": bind, "edges": [edge],
                              "tls": {"managed": name}}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// A CSR's `POST /v1/csr` body for `listener` (a fresh key).
fn csr_body(listener: &str) -> Value {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pem = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    json!({"csr_pem": pem, "listener": listener})
}

/// Sends the rest of a [`partial_post`]'s body and reads its response.
async fn finish_post(
    mut post: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    rest: &[u8],
) -> String {
    use tokio::io::AsyncWriteExt;
    post.write_all(rest).await.unwrap();
    post.flush().await.unwrap();
    response_within(&mut post, Duration::from_secs(10)).await
}

/// Waits until core's CSR handler has read the first bytes of a body
/// ([`picket_core::edge_api::api::CsrLimiter::notify_body_read`]).
async fn body_read(read: &tokio::sync::Notify) {
    tokio::time::timeout(Duration::from_secs(10), read.notified())
        .await
        .expect("core reads the CSR's body");
}

/// The incarnation core gives `edge`'s registration with `key` now.
fn incarnation(c: &common::Core, edge: &str, key: &str) -> u64 {
    c.state
        .edges
        .hub
        .incarnations()
        .of(edge, key)
        .expect("the edge is registered with the key")
}

/// Points managed listener `id` at `edge` again (deleting an edge drops it from its listeners).
async fn assign_listener(c: &common::Core, id: &str, edge: &str, bind: &str, name: &str) {
    c.state
        .config
        .apply(
            EntityKind::Listener,
            Op::Update(
                id.to_string(),
                json!({"id": id, "name": id, "proto": "dot", "bind": bind, "edges": [edge],
                       "tls": {"managed": name}}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
}

/// Deletes edge `id` and adds it again under the same id, name and key, `lan-dot` its listener
/// again: the same credentials, a new registration.
async fn re_create(c: &common::Core, id: &str, name: &str, key: &str) {
    let config = &c.state.config;
    config
        .apply(EntityKind::Edge, Op::Delete(id.to_string()), Actor::cli(), None)
        .await
        .unwrap();
    let def = picket_core::config::model::EdgeDef {
        id: id.to_string(),
        name: name.to_string(),
        key: key.to_string(),
        ..Default::default()
    };
    config
        .apply(
            EntityKind::Edge,
            Op::Create(serde_json::to_value(&def).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assign_listener(c, "lan-dot", id, "192.168.1.1:853", "dns.home.arpa").await;
}

/// `e`'s CSR for `lan-dot`.
fn post_csr(e: &FakeEdge) -> impl std::future::Future<Output = reqwest::Result<reqwest::Response>> + '_ {
    e.http.post(e.url("/v1/csr")).json(&csr_body("lan-dot")).send()
}

/// The response refuses the CSR because its registration is over.
async fn ended(r: reqwest::Response) {
    assert_eq!(r.status(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["message"], "this key is no longer registered");
}

/// Runs `change` once the CSR `e` sends reaches `point`, then lets the CSR go on; its response.
async fn csr_across<F: std::future::Future<Output = ()>>(
    c: &common::Core,
    e: &FakeEdge,
    point: picket_core::edge_api::api::CsrPoint,
    change: F,
) -> reqwest::Response {
    let held = c.state.edges.csr.pause_at(point);
    let meanwhile = async {
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR reaches the point");
        change.await;
        held.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(e), meanwhile);
    r.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_key_was_replaced_or_edge_deleted_while_its_body_arrived_is_not_signed() {
    // api.md §1 Key change (#132): the key is checked again once a CSR's body is in, so a request
    // that began before the key change, then took its time over the body, gets no certificate;
    // the replaced registration's count goes with it, and the new one's allowance is whole.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let headers = "Content-Type: application/json\r\n";
    // The same body, its first half read before the rest is sent, the key unchanged: signed (the
    // refusal below is the key's alone), and one CSR of the registration's allowance taken.
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 200"), "signed: {r:?}");
    assert!(r.contains("BEGIN CERTIFICATE"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1);

    // The key replaced once core has read part of the body.
    let read = csr.notify_body_read();
    let post = partial_post(&a, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 403"), "refused: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
    assert!(!r.contains("BEGIN CERTIFICATE"), "{r:?}");
    let inew = incarnation(&c, &a.id, &new.fingerprint);
    assert!(inew > ia);
    assert_eq!(csr.held().0, 0, "the replaced registration's count went with it");
    // The edge's new key gets its certificate, from an allowance of its own.
    assert_eq!(post_csr(&new).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, inew), per - 1);

    // An edge deleted once core has read part of the body: the same.
    let d = FakeEdge::registered(&c, "edge-d").await;
    managed_listener(&c, "d-dot", &d.id, "192.168.1.2:853", "d.home.arpa").await;
    let body = csr_body("d-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&d, "/v1/csr", headers, &body, head.len()).await;
    body_read(&read).await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 403"), "refused: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
    assert_eq!(csr.held().0, 1, "edge-a's window only");

    // A whole body that isn't a CSR request: 400 while the key holds, 403 once the key was
    // replaced as it arrived. The registration is checked before the body is parsed, not only at
    // admission.
    let junk = format!("{{\"listener\": \"lan-dot\", \"csr_pem\": \"{}\"", "x".repeat(64)).into_bytes();
    let (head, rest) = junk.split_at(junk.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(&new, "/v1/csr", headers, &junk, head.len()).await;
    body_read(&read).await;
    let r = finish_post(post, rest).await;
    assert!(r.starts_with("HTTP/1.1 400"), "not a CSR request: {r:?}");
    let read = csr.notify_body_read();
    let post = partial_post(&new, "/v1/csr", headers, &junk, head.len()).await;
    body_read(&read).await;
    let newer = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &newer.fingerprint).await;
    let r = finish_post(post, rest).await;
    assert!(
        r.starts_with("HTTP/1.1 403"),
        "refused before the body is parsed: {r:?}"
    );
    assert!(r.contains("this key is no longer registered"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_signed_as_its_key_was_replaced_or_edge_deleted_is_not_released() {
    // api.md §1 Key change (#132): the registration must still authorise the key when the LAN CA
    // has signed; a change committed while the leaf was signed drops it, and its count with it.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    ended(csr_across(&c, &a, AfterSigning, replace_key(&c, &a.id, &new.fingerprint)).await).await;
    assert_eq!(csr.held().0, 0);
    assert_eq!(
        csr.remaining(&a.id, incarnation(&c, &a.id, &new.fingerprint)),
        per
    );

    // The new key, its edge deleted while the leaf is signed: refused too.
    let delete = async {
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
    };
    ended(csr_across(&c, &new, AfterSigning, delete).await).await;
    assert_eq!(csr.held().0, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_released_only_on_the_registration_core_db_has_committed() {
    // api.md §1 Key change (#132): a commit refreshes the key registry just after it commits, so
    // for a moment the registry still pins a key core.db no longer holds. The last check before a
    // certificate is released reads core.db first. The fixture is that moment held open: the key
    // changed in core.db without the configuration store's commit hook, so the registry still
    // pins the old key and the incarnations haven't followed.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    let change = async {
        let (id, fp) = (a.id.clone(), new.fingerprint.clone());
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE edges SET key_sha256 = ?1 WHERE id = ?2", [fp, id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        assert!(
            c.state.edges.hub.pins(&a.id, &a.fingerprint),
            "the registry hasn't caught up with core.db"
        );
        assert!(
            c.state
                .edges
                .hub
                .incarnations()
                .of(&a.id, &a.fingerprint)
                .is_some()
        );
    };
    ended(csr_across(&c, &a, AfterSigning, change).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_pending_across_a_re_creation_or_a_key_changed_away_and_back_is_not_released() {
    // #132: a CSR is bound to the registration it began under. An edge deleted and added again
    // with the same id and key, or its key changed away and back, is a new registration: the
    // CSR pending across it gets nothing from it (core.db alone would show the same id and key)
    // and costs it nothing, held after signing or before its admission.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, BeforeAdmission};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    let away_and_back = || {
        let (c, a, other) = (&c, &a, &other);
        async move {
            replace_key(c, &a.id, &other.fingerprint).await;
            replace_key(c, &a.id, &a.fingerprint).await;
        }
    };
    let mut seen = vec![incarnation(&c, &a.id, &a.fingerprint)];

    ended(
        csr_across(
            &c,
            &a,
            AfterSigning,
            re_create(&c, &a.id, "edge-a", &a.fingerprint),
        )
        .await,
    )
    .await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(csr_across(&c, &a, AfterSigning, away_and_back()).await).await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(
        csr_across(
            &c,
            &a,
            BeforeAdmission,
            re_create(&c, &a.id, "edge-a", &a.fingerprint),
        )
        .await,
    )
    .await;
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    ended(csr_across(&c, &a, BeforeAdmission, away_and_back()).await).await;
    let now = incarnation(&c, &a.id, &a.fingerprint);
    seen.push(now);
    assert!(
        seen.windows(2).all(|w| w[0] < w[1]),
        "a new registration each time: {seen:?}"
    );
    assert_eq!(csr.held().0, 0, "no count of an ended registration is kept");
    assert_eq!(csr.remaining(&a.id, now), per);
    // The registration as it is now gets its certificate.
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_re_created_registration_starts_with_a_whole_allowance() {
    // #132: an edge that spent its allowance, deleted and added again with the same id and key,
    // or with its key changed away and back, is a new registration: its first CSR is admitted
    // and the rest of the allowance is whole; the old count is gone.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for _ in 0..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
    re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
    assert_eq!(csr.held().0, 0);
    assert_eq!(
        post_csr(&a).await.unwrap().status(),
        200,
        "the first CSR of the new registration"
    );
    assert_eq!(
        csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint)),
        per - 1
    );
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
    let other = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &other.fingerprint).await;
    replace_key(&c, &a.id, &a.fingerprint).await;
    assert_eq!(
        post_csr(&a).await.unwrap().status(),
        200,
        "away and back: new again"
    );
    assert_eq!(
        csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint)),
        per - 1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn edits_that_keep_the_key_keep_the_registration_its_allowance_and_pending_csrs() {
    // #132: renaming the edge or editing its listener leaves the registration as it is: the same
    // incarnation, the count kept, and a CSR pending across the edits gets its certificate.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 0..5 {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    let edits = async {
        let def = picket_core::config::model::EdgeDef {
            id: a.id.clone(),
            name: "edge-a-renamed".into(),
            key: a.fingerprint.clone(),
            ..Default::default()
        };
        c.state
            .config
            .apply(
                EntityKind::Edge,
                Op::Update(a.id.clone(), serde_json::to_value(&def).unwrap()),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
        assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
        managed_listener(&c, "other-dot", &a.id, "192.168.1.3:853", "other.home.arpa").await;
    };
    assert_eq!(csr_across(&c, &a, AfterSigning, edits).await.status(), 200);
    assert_eq!(incarnation(&c, &a.id, &a.fingerprint), ia);
    assert_eq!(csr.remaining(&a.id, ia), per - 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn csr_windows_stay_bounded_through_registration_churn() {
    // README §2 Bounded (#132): each commit that ends a registration retires its CSR count, so
    // edges added and deleted, re-created with the same id and key, or given keys away and back
    // leave no window behind: at most one per live registration that asked.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    for round in 0..8 {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
        assert_eq!(csr.held().0, 1);
        if round % 2 == 0 {
            re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
        } else {
            replace_key(&c, &a.id, &other.fingerprint).await;
            replace_key(&c, &a.id, &a.fingerprint).await;
        }
        assert_eq!(
            csr.held().0,
            0,
            "round {round}: the ended registration's count is gone"
        );
        // An edge of its own, added, asking, deleted.
        let e = FakeEdge::registered(&c, &format!("churn-{round}")).await;
        assign_listener(&c, "lan-dot", &e.id, "192.168.1.1:853", "dns.home.arpa").await;
        assert_eq!(post_csr(&e).await.unwrap().status(), 200);
        assert_eq!(csr.held().0, 1);
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(e.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
        assert_eq!(csr.held().0, 0, "round {round}: the deleted edge's count is gone");
        assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    }
}

/// A well-formed key fingerprint for test registrations, distinct for each `(a, b)`.
fn test_key(a: u64, b: u64) -> String {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&a.to_be_bytes());
    hash[8..16].copy_from_slice(&b.to_be_bytes());
    picket_api::ids::fingerprint_from_hash(&hash)
}

/// A key registry over `edges` rows `(id, key)` in a database of its own, followed as a commit's
/// hook does, with the CSR limiter it retires windows from.
struct Fleet {
    db: rusqlite::Connection,
    hub: std::sync::Arc<picket_core::edges::hub::Hub>,
    csr: picket_core::edge_api::api::CsrLimiter,
}

impl Fleet {
    fn new() -> Self {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE edges (id TEXT PRIMARY KEY, name TEXT, key_sha256 TEXT UNIQUE)")
            .unwrap();
        let hub = std::sync::Arc::new(picket_core::edges::hub::Hub::new());
        Self {
            db,
            hub: hub.clone(),
            csr: picket_core::edge_api::api::CsrLimiter::new(hub),
        }
    }

    /// Runs `sql` with each `(id, key)` as one commit, then follows it.
    fn commit<'a>(&mut self, sql: &str, rows: impl IntoIterator<Item = (&'a str, &'a str)>) {
        let tx = self.db.transaction().unwrap();
        for (id, key) in rows {
            tx.execute(sql, [id, key]).unwrap();
        }
        tx.commit().unwrap();
        picket_core::edges::follow_registry(&self.hub, &self.csr, &self.db).unwrap();
    }

    /// Runs `sql` as one commit and follows it, whatever rows can be read: whether every row could.
    fn change(&mut self, sql: &str) -> bool {
        self.db.execute_batch(sql).unwrap();
        picket_core::edges::follow_registry(&self.hub, &self.csr, &self.db).is_ok()
    }

    /// One CSR of `edge` with `key` whose request was pinned to `incarnation`.
    fn take(&self, edge: &str, key: &str, incarnation: u64) -> picket_core::edge_api::api::CsrAdmission {
        self.csr.admit(edge, key, incarnation)
    }

    fn incarnation(&self, edge: &str, key: &str) -> u64 {
        self.hub.incarnations().of(edge, key).unwrap()
    }
}

const ADD: &str = "INSERT INTO edges(id, name, key_sha256) VALUES (?1, ?1, ?2)";
const SET_KEY: &str = "UPDATE edges SET key_sha256 = ?2 WHERE id = ?1";
const DELETE: &str = "DELETE FROM edges WHERE id = ?1 AND key_sha256 = ?2";

#[tokio::test(start_paused = true)]
async fn csr_allowances_hold_for_a_whole_fleet_through_key_changes_re_creations_and_staggered_windows() {
    // README §2 Bounded (#132): every edge core can register (MAX_ENTITIES, above the 4096 the
    // limiter once held) has its registration's whole allowance, never refused for room. A key
    // change or a re-creation with the same id and key is a new registration: a whole allowance,
    // the old count retired with the commit, the old registration's late CSRs refused even when
    // pinned before the change. Windows that start at different
    // times end on their own; ended windows are dropped once a window.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent};
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CSR_WINDOW};
    let fleet = picket_core::config::validate::MAX_ENTITIES;
    assert!(fleet > 4096);
    let half = fleet / 2;
    let per = CSR_PER_WINDOW;
    let ids: Vec<String> = (0..fleet).map(|e| format!("edge-{e}")).collect();
    let keys = |generation: usize| -> Vec<String> {
        (0..fleet)
            .map(|e| test_key(generation as u64, e as u64))
            .collect()
    };
    let (first, second) = (keys(0), keys(1));
    let mut f = Fleet::new();
    f.commit(
        ADD,
        ids.iter()
            .map(String::as_str)
            .zip(first.iter().map(String::as_str)),
    );
    let spend_all = |f: &Fleet, edge: &str, key: &str| {
        let i = f.incarnation(edge, key);
        for _ in 0..per {
            assert_eq!(f.take(edge, key, i), Admitted);
        }
        assert_eq!(f.take(edge, key, i), Spent);
    };
    // Staggered: half the fleet spends its allowance now, the other half half a window later.
    for (edge, key) in ids.iter().zip(&first).take(half) {
        spend_all(&f, edge, key);
    }
    tokio::time::advance(CSR_WINDOW / 2).await;
    for (edge, key) in ids.iter().zip(&first).skip(half) {
        spend_all(&f, edge, key);
    }
    assert_eq!(f.csr.held(), (fleet, 1), "a window per edge, one pass");

    // A window after the first half began, its windows have ended and the second half's not: one
    // pass drops the first half's.
    tokio::time::advance(CSR_WINDOW / 2).await;
    let i = f.incarnation(&ids[half], &first[half]);
    assert_eq!(f.take(&ids[half], &first[half], i), Spent);
    assert_eq!(f.csr.held(), (fleet - half, 2));

    // The second half's keys change, in one commit: their windows retire with it. Each new key
    // has its whole allowance, exactly; the old keys' CSRs are refused, also those whose
    // pinned before the change, with no window left; no window is added.
    let old: Vec<u64> = (half..fleet).map(|e| f.incarnation(&ids[e], &first[e])).collect();
    f.commit(
        SET_KEY,
        ids.iter()
            .map(String::as_str)
            .zip(second.iter().map(String::as_str))
            .skip(half),
    );
    assert_eq!(f.csr.held(), (0, 2));
    for (e, was) in (half..fleet).zip(old) {
        let new = f.incarnation(&ids[e], &second[e]);
        assert!(new > was);
        assert_eq!(
            f.take(&ids[e], &first[e], was),
            Ended,
            "pinned before the change, no window"
        );
        assert_eq!(f.csr.window_of(&ids[e]), None);
        assert_eq!(f.take(&ids[e], &second[e], new), Admitted);
        assert_eq!(f.take(&ids[e], &first[e], was), Ended);
        for _ in 1..per {
            assert_eq!(f.take(&ids[e], &second[e], new), Admitted);
        }
        assert_eq!(f.take(&ids[e], &second[e], new), Spent);
        assert_eq!(f.csr.remaining(&ids[e], new), 0);
    }
    assert_eq!(f.csr.held(), (fleet - half, 2));

    // The first half, its windows ended, has whole allowances again.
    for (edge, key) in ids.iter().zip(&first).take(half) {
        spend_all(&f, edge, key);
    }
    assert_eq!(f.csr.held(), (fleet, 2), "no pass within the window");

    // The first half deleted and added again with the same ids and keys, in two commits: each a
    // new registration with a whole allowance; the deletion retired the old counts.
    let pairs = || {
        ids.iter()
            .map(String::as_str)
            .zip(first.iter().map(String::as_str))
            .take(half)
    };
    let old: Vec<u64> = pairs().map(|(e, k)| f.incarnation(e, k)).collect();
    f.commit(DELETE, pairs());
    assert_eq!(f.csr.held(), (fleet - half, 2));
    f.commit(ADD, pairs());
    for ((edge, key), was) in pairs().zip(old) {
        let new = f.incarnation(edge, key);
        assert!(new > was);
        assert_eq!(f.take(edge, key, was), Ended);
        assert_eq!(f.take(edge, key, new), Admitted);
        assert_eq!(f.csr.remaining(edge, new), per - 1);
    }
    assert_eq!(f.csr.held(), (fleet, 2));
}

#[tokio::test]
async fn a_replaced_registrations_late_admission_leaves_the_new_allowance_exactly_intact() {
    // #132: a CSR of the old registration, pinned before a key change, admitted after the new
    // registration has spent part of its allowance, is refused and changes nothing of it; with admissions of both racing, the new registration's
    // successes are exactly what was left. A refresh that fails leaves admissions unsettled until
    // one succeeds, which gives every registration a new incarnation.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent, Unsettled};
    let per = CSR_PER_WINDOW;
    let (old, new) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", old.as_str())]);
    let io = f.incarnation("edge-a", &old);
    for _ in 0..7 {
        assert_eq!(f.take("edge-a", &old, io), Admitted);
    }
    f.commit(SET_KEY, [("edge-a", new.as_str())]);
    let i_new = f.incarnation("edge-a", &new);
    for _ in 0..10 {
        assert_eq!(f.take("edge-a", &new, i_new), Admitted);
    }
    assert_eq!(f.take("edge-a", &old, io), Ended, "pinned before the change");
    assert_eq!(f.csr.remaining("edge-a", i_new), per - 10);

    let f = std::sync::Arc::new(f.csr);
    let threads = 8;
    let start = std::sync::Arc::new(std::sync::Barrier::new(threads));
    let racing: Vec<_> = (0..threads)
        .map(|t| {
            let (l, start, old, new) = (f.clone(), start.clone(), old.clone(), new.clone());
            std::thread::spawn(move || {
                start.wait();
                let (mut new_won, mut old_won) = (0u32, 0u32);
                for i in 0..50 {
                    if (t + i) % 2 == 0 {
                        new_won += u32::from(l.admit("edge-a", &new, i_new) == Admitted);
                    } else {
                        old_won += u32::from(l.admit("edge-a", &old, io) == Admitted);
                    }
                }
                (new_won, old_won)
            })
        })
        .collect();
    let (new_won, old_won) = racing
        .into_iter()
        .map(|h| h.join().unwrap())
        .fold((0, 0), |(n, o), (a, b)| (n + a, o + b));
    assert_eq!(
        new_won,
        per - 10,
        "the new registration never gets more than its allowance"
    );
    assert_eq!(old_won, 0);
    assert_eq!(f.remaining("edge-a", i_new), 0);
    assert_eq!(f.admit("edge-a", &new, i_new), Spent);

    // A refresh that fails: unsettled until one succeeds, then a new incarnation for everyone.
    let mut g = Fleet::new();
    g.commit(ADD, [("edge-a", new.as_str())]);
    let was = g.incarnation("edge-a", &new);
    g.db.execute_batch("ALTER TABLE edges RENAME TO gone").unwrap();
    assert!(picket_core::edges::follow_registry(&g.hub, &g.csr, &g.db).is_err());
    assert!(g.hub.incarnations().doubted());
    assert_eq!(g.take("edge-a", &new, was), Unsettled);
    g.db.execute_batch("ALTER TABLE gone RENAME TO edges").unwrap();
    picket_core::edges::follow_registry(&g.hub, &g.csr, &g.db).unwrap();
    let renewed = g.incarnation("edge-a", &new);
    assert!(renewed > was);
    assert_eq!(
        g.take("edge-a", &new, was),
        Unsettled,
        "pinned before: unconfirmed, retried"
    );
    assert_eq!(g.take("edge-a", &new, renewed), Admitted);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_keys_csr_admitted_late_spends_none_of_the_new_registrations_allowance() {
    // api.md §1 Key change, README §2 Bounded (#132): the old key's CSR passes every check while
    // its key is registered, then is held before its admission. Meanwhile the key change commits
    // in core.db, with the registry following a moment later (held open here: the key changed in
    // core.db without the configuration store's commit hook). The new key's CSR waits for its
    // registration to settle (503) rather than being admitted under the old one's; once the
    // registry follows, as a commit's hook does, it takes 3 CSRs. Reaching its admission late,
    // the old key's CSR is refused, counting nowhere, the new registration's allowance exactly as
    // it was; the new key then gets exactly its allowance in all.
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CsrPoint};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = c.state.edges.hub.clone();
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    let meanwhile = async {
        let (id, fp) = (a.id.clone(), new.fingerprint.clone());
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE edges SET key_sha256 = ?1 WHERE id = ?2", [fp, id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let r = post_csr(&new).await.unwrap();
        assert_eq!(r.status(), 503, "not settled yet");
        assert_eq!(r.headers()["retry-after"], "1");
        assert_eq!(csr.held().0, 0);
        // The registry follows, on the writer, as a commit's hook does it.
        let (h, l) = (hub.clone(), csr.clone());
        c.state
            .db
            .write(move |db| {
                picket_core::edges::follow_registry(&h, &l, db)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        for _ in 0..3 {
            assert_eq!(post_csr(&new).await.unwrap().status(), 200);
        }
        let inew = incarnation(&c, &a.id, &new.fingerprint);
        assert_eq!(csr.remaining(&a.id, inew), per - 3);
    };
    ended(csr_across(&c, &a, CsrPoint::BeforeAdmission, meanwhile).await).await;
    let inew = incarnation(&c, &a.id, &new.fingerprint);
    assert_eq!(csr.remaining(&a.id, inew), per - 3, "exactly as it was");
    assert_eq!(csr.held().0, 1);
    let mut signed = 3;
    loop {
        match post_csr(&new).await.unwrap().status().as_u16() {
            200 => signed += 1,
            429 => break,
            other => panic!("unexpected {other}"),
        }
        assert!(signed <= per, "more than the allowance");
    }
    assert_eq!(signed, per);
}

#[test]
fn a_csr_pinned_before_a_retirement_opens_no_window_after_it() {
    // #132: the commit hook publishes the registrations, then retires the windows of those that
    // ended. A CSR pinned to an ended registration, admitted after the retirement with no window
    // left for its edge (the new registration hasn't asked yet), is refused and opens none: the
    // admission reads the registrations under the windows lock, not a copy from before it.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended};
    let (k1, k2) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    assert_eq!(f.csr.window_of("edge-a"), Some(i1));
    // A key change: published, then i1's window retired; no replacement window yet.
    f.commit(SET_KEY, [("edge-a", k2.as_str())]);
    assert_eq!(f.csr.window_of("edge-a"), None);
    assert_eq!(f.take("edge-a", &k1, i1), Ended);
    assert_eq!(
        f.csr.window_of("edge-a"),
        None,
        "no window re-opened for the ended registration"
    );
    // A deletion and a re-creation with the same id and key: the same.
    let i2 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i2), Admitted);
    f.commit(DELETE, [("edge-a", k2.as_str())]);
    f.commit(ADD, [("edge-a", k2.as_str())]);
    assert_eq!(f.csr.window_of("edge-a"), None);
    assert_eq!(f.take("edge-a", &k2, i2), Ended);
    assert_eq!(f.csr.window_of("edge-a"), None);
    let i3 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i3), Admitted);
    assert_eq!(f.csr.window_of("edge-a"), Some(i3));
}

#[test]
fn admissions_racing_publication_and_retirement_leave_no_ended_window() {
    // #132: admissions of whatever registration was pinned last, racing a stream of key changes
    // (each published, then retired, as a commit's hook does it): once a change has been made and
    // an admission has run after it, the edge's window, if any, counts the registration current
    // then, never one the change ended. The wait for the racer is bounded, and the racer is
    // stopped and joined before any failure is reported.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{TrySendError, sync_channel};
    let key = |n: u64| test_key(0, n);
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", key(0).as_str())]);
    let csr = std::sync::Arc::new(std::mem::replace(
        &mut f.csr,
        picket_core::edge_api::api::CsrLimiter::new(f.hub.clone()),
    ));
    let hub = f.hub.clone();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    // One message per admission made, at most one unread; closed when the racer ends.
    let (progress, admissions) = sync_channel::<()>(1);
    let (running, exited) = std::sync::mpsc::channel::<()>();
    let racer = {
        let (csr, hub, stop) = (csr.clone(), hub.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut pinned = None;
            while !stop.load(Ordering::Acquire) {
                // Pinned now, admitted a moment later: across a key change at times.
                let now = hub.incarnations();
                let current = (0..)
                    .take(4096)
                    .map(key)
                    .find_map(|k| now.of("edge-a", &k).map(|i| (k, i)));
                drop(now);
                if let Some(p) = current {
                    pinned = Some(p);
                }
                for _ in 0..8 {
                    if let Some((k, i)) = &pinned {
                        let _ = csr.admit("edge-a", k, *i);
                    }
                    match progress.try_send(()) {
                        Ok(()) | Err(TrySendError::Full(())) => {}
                        Err(TrySendError::Disconnected(())) => return,
                    }
                }
            }
            drop(running);
        })
    };
    let outcome = change_keys_under_admissions(&f, &hub, &csr, &admissions, &key);
    stop.store(true, Ordering::Release);
    drop(admissions);
    // The sender drops on normal exit, early return or panic. Bound cleanup even if admit stalls.
    assert!(
        matches!(
            exited.recv_timeout(Duration::from_secs(10)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ),
        "the admission racer did not stop: {outcome:?}"
    );
    let joined = racer.join();
    if let Err(e) = outcome {
        panic!("{e}");
    }
    joined.expect("the racer ran until it was stopped");
}

/// Changes `edge-a`'s key 399 times, each followed as a commit's hook does it, waiting (10 s at
/// most) for two `admissions` after each: the edge's window, if any, must count the registration
/// current then.
fn change_keys_under_admissions(
    f: &Fleet,
    hub: &picket_core::edges::hub::Hub,
    csr: &picket_core::edge_api::api::CsrLimiter,
    admissions: &std::sync::mpsc::Receiver<()>,
    key: &dyn Fn(u64) -> String,
) -> Result<(), String> {
    use std::sync::mpsc::RecvTimeoutError;
    for n in 1..400u64 {
        f.db.execute(SET_KEY, ["edge-a", key(n).as_str()])
            .map_err(|e| e.to_string())?;
        picket_core::edges::follow_registry(hub, csr, &f.db).map_err(|e| e.to_string())?;
        let current = hub
            .incarnations()
            .of("edge-a", &key(n))
            .ok_or_else(|| format!("change {n}: no current registration"))?;
        // Two admissions reported after the change: the second began after it.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        if admissions.try_recv() == Err(std::sync::mpsc::TryRecvError::Disconnected) {
            return Err(format!("change {n}: the racer ended"));
        }
        for _ in 0..2 {
            admissions
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .map_err(|e| match e {
                    RecvTimeoutError::Timeout => format!("change {n}: no admission within 10 s"),
                    RecvTimeoutError::Disconnected => format!("change {n}: the racer ended"),
                })?;
        }
        let window = csr.window_of("edge-a");
        if window.is_some() && window != Some(current) {
            return Err(format!("change {n}: window {window:?}, current {current}"));
        }
    }
    Ok(())
}

/// Makes the registry vouch for no key and core.db's edges unreadable (`true`), or undoes that
/// and follows core.db as a commit's hook does (`false`).
async fn registration_unreadable(c: &common::Core, unreadable: bool) {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            if unreadable {
                db.execute_batch("ALTER TABLE edges RENAME TO edges_away")?;
                hub.mark_registry_stale();
            } else {
                db.execute_batch("ALTER TABLE edges_away RENAME TO edges")?;
                picket_core::edges::follow_registry(&hub, &csr, db)?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// The raw response asks to retry because the registration can't be checked now.
fn asked_to_retry(r: &str) {
    assert!(r.starts_with("HTTP/1.1 503"), "{r:?}");
    assert!(r.to_ascii_lowercase().contains("\r\nretry-after: 5\r\n"), "{r:?}");
    assert!(r.contains("can't be checked now"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_registration_cant_be_checked_is_asked_to_retry_and_other_requests_keep_their_answer() {
    // #132: when the registry doesn't vouch for a key and core.db can't be read, whether the key
    // is still registered isn't known: a CSR is asked to retry (503, Retry-After), not refused as
    // if its key had gone. Every other request keeps its answer (refused); a confirmed denial stays
    // 403 (the CSR tests above).
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    // Connections admitted while core.db can be read (an answer refused before its body was read
    // may close one, so each is used once while it can't).
    let mut for_csr = connect_tls(&a).await;
    let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut for_other = connect_tls(&a).await;
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 "), "{r:?}");
    let mut for_get_csr = connect_tls(&a).await;
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
    registration_unreadable(&c, true).await;
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    assert!(!r.to_ascii_lowercase().contains("\r\nretry-after:"));
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    registration_unreadable(&c, false).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_registration_cant_be_checked_after_its_body_or_signing_is_asked_to_retry() {
    // #132: the same once the body is in, and at release: nothing counted, nothing released, and
    // the CSR gets its certificate once the registration can be checked again.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(
        &a,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        head.len(),
    )
    .await;
    body_read(&read).await;
    registration_unreadable(&c, true).await;
    asked_to_retry(&finish_post(post, rest).await);
    assert_eq!(csr.held().0, 0, "nothing counted");
    registration_unreadable(&c, false).await;

    let r = csr_across(&c, &a, AfterSigning, registration_unreadable(&c, true)).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "unavailable");
    registration_unreadable(&c, false).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificates_release_is_decided_on_the_writer_in_commit_order() {
    // #132: the last check before a certificate is released runs as one task on core.db's writer,
    // where each configuration commit runs with the registry refresh its hook makes. A release
    // asked while the writer works on a change waits for it and is decided on what the change
    // left: refused after the edge was deleted and added again with the same id and key (two
    // commits, each published as its hook does it), released when the registration is as it was.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, ReleaseQueued};
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for re_create in [true, false] {
        let held = c.state.edges.csr.pause_at(AfterSigning);
        let queued = c.state.edges.csr.pause_at(ReleaseQueued);
        let csr = tokio::spawn(a.http.post(a.url("/v1/csr")).json(&csr_body("lan-dot")).send());
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR is signed");
        let (busy_tx, busy_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (db, hub, limiter, id) = (
            c.state.db.clone(),
            c.state.edges.hub.clone(),
            c.state.edges.csr.clone(),
            a.id.clone(),
        );
        let writer = tokio::spawn(async move {
            db.write(move |conn| {
                busy_tx.send(()).map_err(anyhow::Error::from)?;
                go_rx
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(anyhow::Error::from)?;
                if re_create {
                    conn.execute_batch("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE 0")?;
                    conn.execute("INSERT INTO temp.kept SELECT * FROM edges WHERE id = ?1", [&id])?;
                    conn.execute("DELETE FROM edges WHERE id = ?1", [&id])?;
                    picket_core::edges::follow_registry(&hub, &limiter, conn)?;
                    conn.execute_batch("INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;")?;
                    picket_core::edges::follow_registry(&hub, &limiter, conn)?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
        });
        tokio::task::spawn_blocking(move || busy_rx.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the change holds the writer");
        held.resume.notify_one();
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the certificate release entered the writer queue");
        queued.resume.notify_one();
        go_tx.send(()).unwrap();
        writer.await.unwrap().unwrap();
        let r = csr.await.unwrap().unwrap();
        if re_create {
            ended(r).await;
        } else {
            assert_eq!(r.status(), 200);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_is_bound_to_the_registration_its_request_was_pinned_to() {
    // #132: the registration is read when the request is pinned, before the pin check can wait.
    // A change between the pin and the handler (an edge re-created with the same id and key, its
    // key changed away and back) is a registration the CSR isn't bound to: refused, though the
    // handler, run after it, would find the same id and key registered. An edit that keeps the
    // key keeps the registration across the same boundary.
    use picket_core::edge_api::api::CsrPoint::Entered;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    ended(csr_across(&c, &a, Entered, re_create(&c, &a.id, "edge-a", &a.fingerprint)).await).await;
    let away_and_back = async {
        replace_key(&c, &a.id, &other.fingerprint).await;
        replace_key(&c, &a.id, &a.fingerprint).await;
    };
    ended(csr_across(&c, &a, Entered, away_and_back).await).await;
    assert_eq!(csr.held().0, 0);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    let keep = assign_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa");
    assert_eq!(csr_across(&c, &a, Entered, keep).await.status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_admitted_after_its_registration_retired_finds_no_window_and_opens_none() {
    // #132: a CSR held before its admission while its edge is deleted, or deleted and re-created
    // with the same id and key, and the new registration hasn't asked yet: the commit retired the
    // old window, and the late admission opens none; the new registration's first CSR then
    // starts a whole allowance.
    use picket_core::edge_api::api::CsrPoint::BeforeAdmission;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(ia));
    let re_created = async {
        re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
        assert_eq!(csr.window_of(&a.id), None, "retired with the commit");
    };
    ended(csr_across(&c, &a, BeforeAdmission, re_created).await).await;
    assert_eq!(csr.window_of(&a.id), None, "the late admission opened none");
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(now));
    assert_eq!(csr.remaining(&a.id, now), per - 1);

    // Deleted for good: the same, and nothing is left.
    let deleted = async {
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
    };
    let r = csr_across(&c, &a, BeforeAdmission, deleted).await;
    ended(r).await;
    assert_eq!(csr.held().0, 0);
}

#[test]
fn registrations_readable_on_their_own_are_followed_while_another_row_cant_be_read() {
    // #132: an `edges` row that can't be read fails the refresh, as before, but makes only its own
    // edge's registration unknown (every edge missing from the rows, while some row's id can't be
    // read); every registration whose id and key can be read keeps its incarnation and its count,
    // and each change to one is still a new registration. Only rows that can't be read at all
    // leave every registration unknown.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Unsettled};
    use picket_core::edges::hub::Registration::{Current, Gone, Unknown};
    let key = |n: u32| test_key(0, u64::from(n));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", key(1).as_str()), ("edge-b", key(2).as_str())]);
    let (ia, ib) = (f.incarnation("edge-a", &key(1)), f.incarnation("edge-b", &key(2)));
    for _ in 0..3 {
        assert_eq!(f.take("edge-a", &key(1), ia), Admitted);
    }
    // One row's name can't be read, one's key, one's id.
    let bad = format!(
        "INSERT INTO edges VALUES ('edge-name', NULL, '{}'); INSERT INTO edges VALUES ('edge-key', 'edge-key', NULL);
         INSERT INTO edges VALUES (NULL, 'ghost', '{}');",
        key(3),
        key(4)
    );
    assert!(!f.change(&bad), "the refresh fails, as before");
    let now = f.hub.incarnations();
    assert!(!now.doubted());
    assert_eq!(now.status("edge-a", &key(1)), Current(ia), "unaffected");
    assert_eq!(now.status("edge-b", &key(2)), Current(ib));
    assert!(
        matches!(now.status("edge-name", &key(3)), Current(_)),
        "its id and key can be read"
    );
    assert_eq!(now.status("edge-key", &key(5)), Unknown);
    assert_eq!(
        now.status("edge-x", &key(6)),
        Unknown,
        "it may be the row whose id can't be read"
    );
    assert_eq!(f.take("edge-a", &key(1), ia), Admitted);
    assert_eq!(
        f.csr.remaining("edge-a", ia),
        CSR_PER_WINDOW - 4,
        "its count kept"
    );

    // Changes go on being followed: edge-b's key away and back, edge-a deleted and added again.
    assert!(!f.change(&format!(
        "UPDATE edges SET key_sha256 = '{}' WHERE id = 'edge-b'",
        key(7)
    )));
    assert!(!f.change(&format!(
        "UPDATE edges SET key_sha256 = '{}' WHERE id = 'edge-b'",
        key(2)
    )));
    let ib2 = f.incarnation("edge-b", &key(2));
    assert!(ib2 > ib);
    assert_eq!(f.take("edge-b", &key(2), ib), Ended);
    assert!(!f.change("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE id = 'edge-a'; DELETE FROM edges WHERE id = 'edge-a';"));
    assert_eq!(
        f.hub.incarnations().status("edge-a", &key(1)),
        Unknown,
        "gone, or the row without an id"
    );
    assert!(!f.change("INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;"));
    // Its deletion couldn't be told from the row without an id: back with the same key, it is
    // the same lineage, its count kept, and requests pinned before are unconfirmed.
    let ia2 = f.incarnation("edge-a", &key(1));
    assert!(ia2 > ia);
    assert_eq!(f.take("edge-a", &key(1), ia), Unsettled);
    assert_eq!(f.take("edge-a", &key(1), ia2), Admitted);
    assert_eq!(
        f.csr.remaining("edge-a", ia2),
        CSR_PER_WINDOW - 5,
        "its count carried over"
    );
    // Every id readable again: an edge missing from the rows is gone.
    assert!(!f.change("DELETE FROM edges WHERE id IS NULL;"));
    assert_eq!(f.hub.incarnations().status("edge-x", &key(6)), Gone);
    assert_eq!(f.hub.incarnations().status("edge-a", &key(1)), Current(ia2));

    // The rows can't be read at all: every registration is unknown, until they can.
    assert!(!f.change("ALTER TABLE edges RENAME TO edges_away;"));
    assert!(f.hub.incarnations().doubted());
    assert_eq!(f.take("edge-a", &key(1), ia2), Unsettled);
    assert!(!f.change("ALTER TABLE edges_away RENAME TO edges;"));
    let ia3 = f.incarnation("edge-a", &key(1));
    assert!(ia3 > ia2, "renewed: what changed meanwhile isn't known");
    assert_eq!(
        f.csr.remaining("edge-a", ia3),
        CSR_PER_WINDOW - 5,
        "the same lineage: its count kept"
    );
    assert!(f.change("DELETE FROM edges WHERE id IN ('edge-name', 'edge-key');"));
}

#[tokio::test(start_paused = true)]
async fn a_registry_read_failure_keeps_unchanged_registrations_counts_and_window_ends() {
    // #132: when the rows can't be read at all, or one edge's row, the registrations are renewed
    // once they can: every request pinned before is unconfirmed (retried, neither granted nor
    // refused as gone), but a registration that comes back with the same id and key is the same
    // lineage, its CSR count and its window's end carried over, partly used or spent. A key
    // replaced meanwhile is a new registration with an allowance of its own; a deletion seen
    // drops the count. A re-creation with the same id and key while the rows couldn't be read
    // can't be told from no change: its count is kept, which grants nothing.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Spent, Unsettled};
    use picket_core::edge_api::api::{CSR_PER_WINDOW, CSR_WINDOW};
    use picket_core::edges::hub::Registration::{Gone, Unknown};
    let per = CSR_PER_WINDOW;
    let key = |n: u32| test_key(0, u64::from(n));
    let mut f = Fleet::new();
    let edges = [
        ("part", 1),
        ("spent", 2),
        ("rekeyed", 3),
        ("recreated", 4),
        ("deleted", 5),
        ("row", 6),
    ];
    let keys: Vec<String> = edges.iter().map(|(_, n)| key(*n)).collect();
    f.commit(
        ADD,
        edges.iter().map(|(e, _)| *e).zip(keys.iter().map(String::as_str)),
    );
    let i = |f: &Fleet, e: &str, k: &str| f.incarnation(e, k);
    let (ip, is, ir, ic, id, iw) = (
        i(&f, "part", &key(1)),
        i(&f, "spent", &key(2)),
        i(&f, "rekeyed", &key(3)),
        i(&f, "recreated", &key(4)),
        i(&f, "deleted", &key(5)),
        i(&f, "row", &key(6)),
    );
    let take_n = |f: &Fleet, e: &str, k: &str, n: u64, times: u32| {
        for _ in 0..times {
            assert_eq!(f.take(e, k, n), Admitted, "{e}");
        }
    };
    take_n(&f, "part", &key(1), ip, 10);
    take_n(&f, "spent", &key(2), is, per);
    assert_eq!(f.take("spent", &key(2), is), Spent);
    take_n(&f, "rekeyed", &key(3), ir, 4);
    take_n(&f, "recreated", &key(4), ic, per);
    take_n(&f, "deleted", &key(5), id, 1);
    take_n(&f, "row", &key(6), iw, 7);

    // Half a window on, the rows can't be read at all; meanwhile one key is replaced, one edge is
    // deleted and added again with the same id and key, one is deleted.
    tokio::time::advance(CSR_WINDOW / 2).await;
    assert!(!f.change("ALTER TABLE edges RENAME TO edges_away;"));
    assert!(f.hub.incarnations().doubted());
    assert_eq!(f.take("part", &key(1), ip), Unsettled);
    assert_eq!(f.csr.held().0, 6, "nothing retired while nothing is known");
    let meanwhile = format!(
        "UPDATE edges_away SET key_sha256 = '{}' WHERE id = 'rekeyed';
         DELETE FROM edges_away WHERE id = 'recreated';
         INSERT INTO edges_away VALUES ('recreated', 'recreated', '{}');
         DELETE FROM edges_away WHERE id = 'deleted';",
        key(7),
        key(4)
    );
    assert!(!f.change(&meanwhile));
    assert!(f.change("ALTER TABLE edges_away RENAME TO edges;"));
    assert_eq!(
        f.csr.held().0,
        4,
        "the replaced key's and the deleted edge's counts dropped"
    );

    // Unchanged: a new number, the same lineage; pins from before unconfirmed.
    let ip2 = i(&f, "part", &key(1));
    assert!(ip2 > ip);
    assert_eq!(
        f.take("part", &key(1), ip),
        Unsettled,
        "pinned before the failure"
    );
    assert_eq!(
        f.csr.remaining("part", ip2),
        per - 10,
        "partly used: its count kept"
    );
    assert_eq!(f.take("part", &key(1), ip2), Admitted);
    let is2 = i(&f, "spent", &key(2));
    assert_eq!(f.take("spent", &key(2), is2), Spent, "spent: still spent");
    // A real replacement: its own whole allowance; the old key's pins gone.
    let ir2 = i(&f, "rekeyed", &key(7));
    assert_eq!(f.take("rekeyed", &key(3), ir), Ended);
    assert_eq!(f.take("rekeyed", &key(7), ir2), Admitted);
    assert_eq!(f.csr.remaining("rekeyed", ir2), per - 1);
    // Re-created with the same id and key while nothing could be read: as if unchanged.
    let ic2 = i(&f, "recreated", &key(4));
    assert_eq!(f.take("recreated", &key(4), ic), Unsettled);
    assert_eq!(f.take("recreated", &key(4), ic2), Spent);
    assert_eq!(f.hub.incarnations().status("deleted", &key(5)), Gone);
    assert_eq!(f.csr.window_of("deleted"), None);

    // One edge's own row: its key can't be read for a while, then can, unchanged.
    assert!(!f.change("UPDATE edges SET key_sha256 = NULL WHERE id = 'row';"));
    assert_eq!(f.hub.incarnations().status("row", &key(6)), Unknown);
    assert_eq!(f.take("row", &key(6), iw), Unsettled);
    assert_eq!(f.take("part", &key(1), ip2), Admitted, "the others unaffected");
    assert!(f.change(&format!(
        "UPDATE edges SET key_sha256 = '{}' WHERE id = 'row';",
        key(6)
    )));
    let iw2 = i(&f, "row", &key(6));
    assert!(iw2 > iw);
    assert_eq!(f.take("row", &key(6), iw), Unsettled);
    assert_eq!(f.csr.remaining("row", iw2), per - 7, "its count kept");

    // The windows end when they would have: half a window after the failure.
    tokio::time::advance(CSR_WINDOW / 2).await;
    assert_eq!(
        f.take("spent", &key(2), is2),
        Admitted,
        "its original window ended"
    );
    assert_eq!(f.take("recreated", &key(4), ic2), Admitted);
    assert_eq!(f.take("part", &key(1), ip2), Admitted);
    assert_eq!(f.csr.remaining("part", ip2), per - 1, "a new window");
    assert_eq!(f.take("row", &key(6), iw2), Admitted);
    assert_eq!(f.csr.remaining("row", iw2), per - 1);
}

#[tokio::test(start_paused = true)]
async fn an_admitted_csr_given_back_returns_only_to_its_own_window_and_only_so_often() {
    // #132: a CSR core answered 503 without a certificate is given back to the window it was
    // taken from: the same registration, the same window, at most CSR_GIVEN_BACK_PER_WINDOW times
    // in it, so signing stays at most CSR_PER_WINDOW plus that per registration and window; never
    // to a later window, nor to the registration that replaced it.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Spent};
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW, CSR_WINDOW};
    let per = CSR_PER_WINDOW;
    let (k1, k2) = (test_key(0, 1), test_key(0, 2));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    let early = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    for _ in 2..per {
        assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    }
    let last = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    assert_eq!(f.csr.remaining("edge-a", i1), 0);
    assert!(f.csr.give_back(last), "core failed it: given back");
    assert_eq!(f.csr.remaining("edge-a", i1), 1);
    let mut signed = per;
    for _ in 1..CSR_GIVEN_BACK_PER_WINDOW {
        let t = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
        signed += 1;
        assert!(f.csr.give_back(t));
    }
    let t = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    signed += 1;
    assert!(!f.csr.give_back(t), "given back only so often in a window");
    assert_eq!(f.take("edge-a", &k1, i1), Spent);
    assert_eq!(signed, per + CSR_GIVEN_BACK_PER_WINDOW);

    // A later window: a ticket of the window before gives it nothing.
    tokio::time::advance(CSR_WINDOW).await;
    assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    assert!(!f.csr.give_back(early));
    assert_eq!(f.csr.remaining("edge-a", i1), per - 1);
    // The registration replaced: its ticket gives its replacement nothing.
    let replaced = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    f.commit(SET_KEY, [("edge-a", k2.as_str())]);
    let i2 = f.incarnation("edge-a", &k2);
    assert_eq!(f.take("edge-a", &k2, i2), Admitted);
    assert!(!f.csr.give_back(replaced));
    assert_eq!(f.csr.remaining("edge-a", i2), per - 1);
}

/// Runs `sql` on core.db's writer as a commit's hook would follow it: the registry marked stale
/// while it reads, then followed and ended CSR windows retired. Whether every row could be read.
async fn as_a_commit(c: &common::Core, sql: String) -> bool {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&sql)?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(picket_core::edges::follow_registry(&hub, &csr, db).is_ok())
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_renews_its_certificates_while_another_edges_row_cant_be_read() {
    // #132: rows of other edges that can't be read (bytes that aren't UTF-8: one's name, one's
    // key) fail the registry refresh as before, so requests ask core.db, but a registration
    // whose own id and key can be read keeps its incarnation: its CSRs are admitted, counted and
    // released. Its re-creation with the same id and key, or its key changed away and back, is
    // still a new registration that ends a CSR pending across it.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edges::hub::Registration::{Current, Unknown};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = c.state.edges.hub.clone();
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let key = |n: u32| test_key(0, u64::from(n));
    let cols = "(id, name, key_sha256, platform, settings_json, created_at)";
    // (A row whose id can't be read is in the hub's own test: while one is there, an edge's
    // deletion can't be told from it, so a re-creation is the same lineage.)
    let bad = format!(
        "INSERT INTO edges {cols} VALUES
           ('edge-name', CAST(X'FF' AS TEXT), '{}', 'debian', '{{}}', '2026-01-01T00:00:00Z'),
           ('edge-key', 'edge-key', CAST(X'FE' AS TEXT), 'debian', '{{}}', '2026-01-01T00:00:00Z');",
        key(3)
    );
    assert!(
        !as_a_commit(&c, bad).await,
        "the refresh fails, as a commit's would"
    );
    assert!(hub.registry_stale(), "requests ask core.db, as before");
    assert_eq!(hub.incarnations().status(&a.id, &a.fingerprint), Current(ia));
    assert_eq!(hub.incarnations().status("edge-key", &key(5)), Unknown);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, ia), per - 2);

    let id = a.id.clone();
    let re_created = async {
        as_a_commit(
            &c,
            format!("CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE id = '{id}'; DELETE FROM edges WHERE id = '{id}';"),
        )
        .await;
        as_a_commit(
            &c,
            "INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;".into(),
        )
        .await;
    };
    ended(csr_across(&c, &a, AfterSigning, re_created).await).await;
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
    let away_and_back = async {
        as_a_commit(
            &c,
            format!("UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';", key(6)),
        )
        .await;
        as_a_commit(
            &c,
            format!(
                "UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';",
                a.fingerprint
            ),
        )
        .await;
    };
    ended(csr_across(&c, &a, AfterSigning, away_and_back).await).await;
    assert!(incarnation(&c, &a.id, &a.fingerprint) > now);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);

    // The rows gone: every row read again.
    let cleared = "DELETE FROM edges WHERE id IN ('edge-name', 'edge-key');";
    assert!(as_a_commit(&c, cleared.into()).await);
    assert!(!hub.registry_stale());
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

/// Makes core.db's `edges` table unreadable for a moment (`true`), or readable again: nothing
/// else changes, so the registry and the incarnations stay as they were.
async fn edges_away(c: &common::Core, away: bool) {
    let sql = if away {
        "ALTER TABLE edges RENAME TO edges_away"
    } else {
        "ALTER TABLE edges_away RENAME TO edges"
    };
    c.state
        .db
        .write(move |db| Ok::<_, anyhow::Error>(db.execute_batch(sql)?))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_held_back_by_core_at_the_allowance_limit_leaves_the_allowance_and_failures_stay_bounded()
 {
    // #132: a CSR signed but held back because its release couldn't be checked (core.db's edges
    // unreadable for a moment) is answered 503 and given back: at its allowance's last CSR the
    // edge still gets its certificate once core recovers. Releases that keep failing are given
    // back at most CSR_GIVEN_BACK_PER_WINDOW times a window, so signing stays bounded.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    let held_back = |n: usize| {
        let (c, a) = (&c, &a);
        async move {
            let r = csr_across(c, a, AfterSigning, edges_away(c, true)).await;
            edges_away(c, false).await;
            assert_eq!(r.status(), 503, "failure {n}");
            assert_eq!(r.headers()["retry-after"], "5");
        }
    };
    held_back(1).await;
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    assert_eq!(incarnation(&c, &a.id, &a.fingerprint), ia);
    assert_eq!(
        post_csr(&a).await.unwrap().status(),
        200,
        "the last CSR, once core recovers"
    );
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);

    // Another edge whose releases keep failing at its limit.
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let ib = incarnation(&c, &b.id, &b.fingerprint);
    let post_b = || b.http.post(b.url("/v1/csr")).json(&csr_body("b-dot")).send();
    for _ in 1..per {
        assert_eq!(post_b().await.unwrap().status(), 200);
    }
    for n in 0..=CSR_GIVEN_BACK_PER_WINDOW {
        let held = csr.pause_at(AfterSigning);
        let change = async {
            tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
                .await
                .expect("the CSR is signed");
            edges_away(&c, true).await;
            held.resume.notify_one();
        };
        let (r, ()) = tokio::join!(post_b(), change);
        edges_away(&c, false).await;
        assert_eq!(r.unwrap().status(), 503);
        let left = if n < CSR_GIVEN_BACK_PER_WINDOW { 1 } else { 0 };
        assert_eq!(csr.remaining(&b.id, ib), left, "failure {n}");
    }
    assert_eq!(post_b().await.unwrap().status(), 429, "signing stays bounded");
}

#[tokio::test(start_paused = true)]
async fn a_csr_failed_at_the_last_allowance_is_given_back_across_a_renewal_and_to_no_other_window() {
    // #132: the accounting window an admitted CSR is given back to is named by its serial, not by
    // the registration's number: kept when the same lineage is renewed under a new number (its row
    // couldn't be read for a while, then could, unchanged), so a CSR failed at the last allowance
    // gets it back; new when a window begins again, or a new registration (the same id and key
    // after its deletion was seen, or another key) opens one. The limit on giving back holds
    // across the renewal.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Spent};
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW, CSR_WINDOW};
    let per = CSR_PER_WINDOW;
    let key = |n: u32| test_key(0, u64::from(n));
    let (k1, k2, k3) = (key(1), key(2), key(3));
    let mut f = Fleet::new();
    f.commit(ADD, [("edge-a", k1.as_str())]);
    let i1 = f.incarnation("edge-a", &k1);
    for _ in 1..per {
        assert_eq!(f.take("edge-a", &k1, i1), Admitted);
    }
    let last = f.csr.admit_ticket("edge-a", &k1, i1).unwrap();
    assert_eq!(f.csr.remaining("edge-a", i1), 0);
    assert!(!f.change("UPDATE edges SET key_sha256 = NULL WHERE id = 'edge-a';"));
    assert!(f.change(&format!(
        "UPDATE edges SET key_sha256 = '{k1}' WHERE id = 'edge-a';"
    )));
    let i2 = f.incarnation("edge-a", &k1);
    assert!(i2 > i1);
    assert_eq!(
        f.csr.window_of("edge-a"),
        Some(i2),
        "the same window under the new number"
    );
    assert!(f.csr.give_back(last), "given back across the renewal");
    assert_eq!(f.csr.remaining("edge-a", i2), 1);
    for _ in 1..CSR_GIVEN_BACK_PER_WINDOW {
        let t = f.csr.admit_ticket("edge-a", &k1, i2).unwrap();
        assert!(f.csr.give_back(t));
    }
    let t = f.csr.admit_ticket("edge-a", &k1, i2).unwrap();
    assert!(
        !f.csr.give_back(t),
        "the limit counts what was given back before the renewal"
    );
    assert_eq!(f.take("edge-a", &k1, i2), Spent);

    // A window begun again in place: one that ended after the last pass over the windows.
    f.commit(ADD, [("edge-b", k2.as_str())]);
    let ib = f.incarnation("edge-b", &k2);
    tokio::time::advance(Duration::from_secs(1)).await;
    let early = f.csr.admit_ticket("edge-b", &k2, ib).unwrap();
    tokio::time::advance(CSR_WINDOW - Duration::from_millis(500)).await;
    assert_eq!(
        f.take("edge-a", &k1, i2),
        Admitted,
        "a pass over the windows; edge-a's ended"
    );
    assert_eq!(f.csr.window_of("edge-b"), Some(ib), "edge-b's hasn't");
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(f.take("edge-b", &k2, ib), Admitted);
    assert!(!f.csr.give_back(early), "a window begun again");
    assert_eq!(f.csr.remaining("edge-b", ib), per - 1);
    let before = f.csr.admit_ticket("edge-b", &k2, ib).unwrap();
    f.commit(DELETE, [("edge-b", k2.as_str())]);
    f.commit(ADD, [("edge-b", k2.as_str())]);
    let ib2 = f.incarnation("edge-b", &k2);
    assert!(ib2 > ib);
    assert_eq!(f.take("edge-b", &k2, ib2), Admitted);
    assert!(
        !f.csr.give_back(before),
        "the same id and key after its deletion was seen"
    );
    assert_eq!(f.csr.remaining("edge-b", ib2), per - 1);
    let before = f.csr.admit_ticket("edge-b", &k2, ib2).unwrap();
    f.commit(SET_KEY, [("edge-b", k3.as_str())]);
    let ib3 = f.incarnation("edge-b", &k3);
    assert_eq!(f.take("edge-b", &k3, ib3), Admitted);
    assert!(!f.csr.give_back(before), "another key");
    assert_eq!(f.csr.remaining("edge-b", ib3), per - 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_whose_own_key_cant_be_decoded_is_asked_to_retry_while_others_renew() {
    // #132: when the registry doesn't vouch for a key, the edge's row is read by its id, so a
    // key of its own that can't be decoded is uncertain (a CSR is asked to retry), not another
    // key (refused). Every other request keeps its answer, and a healthy edge renews; once the
    // key can be read again, the edge renews too.
    use picket_core::edges::hub::Registration::Unknown;
    let c = common::start_core(plain()).await;
    let hub = c.state.edges.hub.clone();
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_csr = connect_tls(&a).await;
    let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut for_other = connect_tls(&a).await;
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 "), "{r:?}");
    let id = a.id.clone();
    let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
    assert!(!as_a_commit(&c, undecodable).await);
    assert_eq!(hub.incarnations().status(&a.id, &a.fingerprint), Unknown);
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    let r = b
        .http
        .post(b.url("/v1/csr"))
        .json(&csr_body("b-dot"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "a healthy edge renews");
    let decodable = format!(
        "UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';",
        a.fingerprint
    );
    assert!(as_a_commit(&c, decodable).await);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_held_back_at_the_last_allowance_while_its_key_cant_be_decoded_keeps_it() {
    // #132: the last CSR of an edge's allowance, signed while the edge's own key can't be decoded
    // at release, is asked to retry and given back. So is one signed while the key goes
    // undecodable and comes back unchanged: the edge is renewed under a new number, its pin is
    // from before (unconfirmed), and the unit goes back to the same accounting window under the
    // new number. Once the registration can be checked, the edge gets its last certificate.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    let id = a.id.clone();
    let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
    let decodable = format!(
        "UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';",
        a.fingerprint
    );
    let retry = |r: reqwest::Response| {
        assert_eq!(r.status(), 503);
        assert_eq!(r.headers()["retry-after"], "5");
    };

    let held = async {
        assert!(!as_a_commit(&c, undecodable.clone()).await);
    };
    retry(csr_across(&c, &a, AfterSigning, held).await);
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    assert!(as_a_commit(&c, decodable.clone()).await);
    let i2 = incarnation(&c, &a.id, &a.fingerprint);
    assert!(i2 > ia);
    assert_eq!(csr.remaining(&a.id, i2), 1, "the same window, renewed");

    let away_and_back = async {
        assert!(!as_a_commit(&c, undecodable.clone()).await);
        assert!(as_a_commit(&c, decodable.clone()).await);
    };
    retry(csr_across(&c, &a, AfterSigning, away_and_back).await);
    let i3 = incarnation(&c, &a.id, &a.fingerprint);
    assert!(i3 > i2);
    assert_eq!(
        csr.remaining(&a.id, i3),
        1,
        "given back to the same window under its new number"
    );
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_name_refuses_ordinary_requests_as_before_and_admits_csr_submissions() {
    // #132: with the registry stale (an edge's row can't be read whole: its name), ordinary
    // requests on an established connection keep the full registration check they had, refused
    // while the row can't be read; so does GET /v1/csr. Only a CSR submission (POST /v1/csr)
    // judges the edge by its own id and key, which can be read: it is admitted and released.
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_get = connect_tls(&a).await;
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert!(
        r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"),
        "{r:?}"
    );
    let healthy_status = r.lines().next().unwrap().to_owned();
    let mut for_get_csr = connect_tls(&a).await;
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
    let mut for_post = connect_tls(&a).await;
    let r = exchange(&mut for_post, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let id = a.id.clone();
    assert!(
        !as_a_commit(
            &c,
            format!("UPDATE edges SET name = CAST(X'FF' AS TEXT) WHERE id = '{id}';")
        )
        .await
    );
    assert!(c.state.edges.hub.registry_stale());
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "ordinary request: {r:?}");
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "GET /v1/csr: {r:?}");
    let r = exchange(&mut for_post, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "POST /v1/csr: {r:?}");
    assert!(as_a_commit(&c, format!("UPDATE edges SET name = 'edge-a' WHERE id = '{id}';")).await);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let r = exchange(&mut for_get, "GET", &a.config_path(), b"").await;
    assert_eq!(r.lines().next(), Some(healthy_status.as_str()));
    let r = exchange(&mut for_get_csr, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_row_is_missing_while_its_id_cant_be_read_is_asked_to_retry_across_recovery() {
    // #132: an edge's row read by id is missing while its id can't be read. Should the registry
    // recover while the CSR's check judges that read (before the handler, or once the body is
    // in), the read is not judged against the registrations as they are after it: it is
    // uncertain (retry), not a deletion. At release, on the writer, the same row is uncertain too
    // (and its unit given back). A deletion the registrations have followed is still refused.
    use picket_core::edge_api::api::CsrPoint::{AfterSigning, RowRead};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let id = a.id.clone();
    let id_unreadable = format!("UPDATE edges SET id = CAST(X'FD' AS TEXT) WHERE id = '{id}';");
    let id_readable = format!("UPDATE edges SET id = '{id}' WHERE id = CAST(X'FD' AS TEXT);");
    let recovered_while_judged = |held: std::sync::Arc<picket_core::logs::analysis::Pause>| {
        let (c, sql) = (&c, id_readable.clone());
        async move {
            tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
                .await
                .expect("the row is read");
            assert!(as_a_commit(c, sql).await);
            held.resume.notify_one();
        }
    };

    // Before the handler.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(
        exchange(&mut s, "POST", "/v1/csr", &body),
        recovered_while_judged(held)
    );
    asked_to_retry(&r);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "recovered");

    // Once the body is in.
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(
        &a,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        head.len(),
    )
    .await;
    body_read(&read).await;
    assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(finish_post(post, rest), recovered_while_judged(held));
    asked_to_retry(&r);

    // A row missing while the registrations haven't followed the commit yet (they still have the
    // edge; held open here: the id changed in core.db without the commit's hook, and the stale
    // registry's retry held until the row is restored and followed): uncertain too.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    c.state.edges.hub.hold_registry_retry(true);
    let (sql, hub) = (id_unreadable.clone(), c.state.edges.hub.clone());
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&sql)?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert!(
        c.state
            .edges
            .hub
            .incarnations()
            .of(&a.id, &a.fingerprint)
            .is_some()
    );
    asked_to_retry(&exchange(&mut s, "POST", "/v1/csr", &body).await);
    assert!(as_a_commit(&c, id_readable.clone()).await);
    c.state.edges.hub.hold_registry_retry(false);

    // At release: uncertain while the id can't be read, its unit given back.
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let left = csr.remaining(&a.id, ia);
    let unreadable = async {
        assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    };
    let r = csr_across(&c, &a, AfterSigning, unreadable).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert!(as_a_commit(&c, id_readable.clone()).await);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(csr.remaining(&a.id, now), left, "given back");

    // A deletion the registrations followed: refused.
    let mut s = connect_tls(&a).await;
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
}

/// Deletes `edge`'s row in core.db without the commit's hook (the registry marked stale, not
/// followed): the registrations haven't followed the deletion yet, nor will until the test has
/// them follow it (the stale registry's retry held).
async fn deleted_not_followed(c: &common::Core, edge: &str) {
    c.state.edges.hub.hold_registry_retry(true);
    let (edge, hub) = (edge.to_string(), c.state.edges.hub.clone());
    c.state
        .db
        .write(move |db| {
            db.execute("DELETE FROM edges WHERE id = ?1", [&edge])?;
            hub.mark_registry_stale();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Once the CSR held at `held` (its row read) waits, the registry follows core.db as a commit's
/// hook does, publishing what changed; then the CSR goes on.
async fn published_while_judged(c: &common::Core, held: std::sync::Arc<picket_core::logs::analysis::Pause>) {
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
        .await
        .expect("the row is read");
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            picket_core::edges::follow_registry(&hub, &csr, db)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    held.resume.notify_one();
}

// #132: a CSR's row is missing on its read by id (the edge deleted in core.db, the registry not
// following yet), and the deletion is published before the read is judged. The read and the
// registrations that would judge it are of different moments, so the CSR is asked to retry (503,
// Retry-After). A retry whose read is judged with nothing published meanwhile is refused (403):
// the deletion is confirmed.

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_published_while_the_intake_judges_a_missing_row_asks_to_retry_then_refuses() {
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut first = connect_tls(&a).await;
    let r = exchange(&mut first, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let mut retry = connect_tls(&a).await;
    let r = exchange(&mut retry, "GET", &a.config_path(), b"").await;
    assert!(
        r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"),
        "{r:?}"
    );
    deleted_not_followed(&c, &a.id).await;
    let held = c.state.edges.csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(
        exchange(&mut first, "POST", "/v1/csr", &body),
        published_while_judged(&c, held)
    );
    asked_to_retry(&r);
    let r = exchange(&mut retry, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "a stable retry: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_published_while_a_missing_row_is_judged_after_the_body_asks_to_retry_then_refuses() {
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let body = csr_body("b-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let mut retry = connect_tls(&b).await;
    let r = exchange(&mut retry, "GET", &b.config_path(), b"").await;
    assert!(
        r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"),
        "{r:?}"
    );
    let read = csr.notify_body_read();
    let post = partial_post(
        &b,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        head.len(),
    )
    .await;
    body_read(&read).await;
    deleted_not_followed(&c, &b.id).await;
    let held = csr.pause_at(RowRead);
    let (r, ()) = tokio::join!(finish_post(post, rest), published_while_judged(&c, held));
    asked_to_retry(&r);
    let r = exchange(&mut retry, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "a stable retry: {r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_key_that_isnt_a_key_is_uncertain_and_keeps_the_edges_count_until_it_recovers() {
    // #132: an edge's stored key that decodes but isn't a key (an incomplete fingerprint) is as
    // uncertain as one that can't be decoded: its CSR is asked to retry, its registration's
    // lineage and count are kept until the key reads again. Ordinary requests answer as before
    // (refused: no row holds the edge's key), and a healthy edge renews.
    use picket_core::edges::hub::Registration::Unknown;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    managed_listener(&c, "b-dot", &b.id, "192.168.1.2:853", "b.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut for_csr = connect_tls(&a).await;
    let mut for_other = connect_tls(&a).await;
    for _ in 0..3 {
        let r = exchange(&mut for_csr, "POST", "/v1/csr", &body).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    }
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(
        r.starts_with("HTTP/1.1 ") && !r.starts_with("HTTP/1.1 403"),
        "{r:?}"
    );
    let id = a.id.clone();
    assert!(
        as_a_commit(
            &c,
            format!("UPDATE edges SET key_sha256 = 'SHA256:abc' WHERE id = '{id}';")
        )
        .await
    );
    assert_eq!(
        c.state.edges.hub.incarnations().status(&a.id, &a.fingerprint),
        Unknown
    );
    asked_to_retry(&exchange(&mut for_csr, "POST", "/v1/csr", &body).await);
    let r = exchange(&mut for_other, "GET", &a.config_path(), b"").await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
    let r = b
        .http
        .post(b.url("/v1/csr"))
        .json(&csr_body("b-dot"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "a healthy edge renews");
    assert!(
        as_a_commit(
            &c,
            format!(
                "UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';",
                a.fingerprint
            )
        )
        .await
    );
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(
        csr.remaining(&a.id, now),
        per - 3,
        "the same lineage: its count kept"
    );
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_give_back_limit_spans_a_renewal_of_the_window() {
    // #132: an edge at its last allowance whose releases keep failing on core's side: units are
    // given back to the same accounting window before its registration is renewed, across the
    // renewal, and after it, CSR_GIVEN_BACK_PER_WINDOW in all; the next failure is charged.
    use picket_core::edge_api::api::CsrPoint::AfterSigning;
    use picket_core::edge_api::api::{CSR_GIVEN_BACK_PER_WINDOW, CSR_PER_WINDOW};
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    for _ in 1..per {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    let left = || csr.remaining(&a.id, incarnation(&c, &a.id, &a.fingerprint));
    assert_eq!(left(), 1);
    let fail = || {
        let (c, a) = (&c, &a);
        async move {
            let r = csr_across(c, a, AfterSigning, edges_away(c, true)).await;
            edges_away(c, false).await;
            assert_eq!(r.status(), 503);
        }
    };
    let before = 2;
    for _ in 0..before {
        fail().await;
        assert_eq!(left(), 1);
    }
    let id = a.id.clone();
    let renewed = async {
        let undecodable = format!("UPDATE edges SET key_sha256 = CAST(X'FE' AS TEXT) WHERE id = '{id}';");
        assert!(!as_a_commit(&c, undecodable).await);
        let decodable = format!(
            "UPDATE edges SET key_sha256 = '{}' WHERE id = '{id}';",
            a.fingerprint
        );
        assert!(as_a_commit(&c, decodable).await);
    };
    assert_eq!(csr_across(&c, &a, AfterSigning, renewed).await.status(), 503);
    assert_eq!(left(), 1, "given back across the renewal");
    for _ in before + 1..CSR_GIVEN_BACK_PER_WINDOW {
        fail().await;
        assert_eq!(left(), 1);
    }
    fail().await;
    assert_eq!(left(), 0, "the limit reached: charged");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[test]
fn suspended_registrations_and_their_windows_stay_bounded_while_an_id_cant_be_read() {
    // #132: while some row's id can't be read, an edge missing from the rows may be that row, so
    // its registration is kept suspended (and its CSR window with it) to renew it should it come
    // back unchanged. At most SUSPENDED_MAX are kept, the newest, and so at most that many
    // windows: through churn, a lineage let go loses its window, and should its edge come back it
    // starts a lineage of its own (a pin from before refused, its ticket given nothing back); a
    // lineage kept is renewed with its window, and its ticket is still given back.
    use picket_core::edge_api::api::CsrAdmission::{Admitted, Ended, Unsettled};
    use picket_core::edges::hub::SUSPENDED_MAX;
    let mut f = Fleet::new();
    f.commit(ADD, [("oldest", test_key(1, 0).as_str())]);
    let ids: Vec<String> = (0..SUSPENDED_MAX).map(|e| format!("edge-{e}")).collect();
    let keys: Vec<String> = (0..SUSPENDED_MAX).map(|e| test_key(2, e as u64)).collect();
    f.commit(
        ADD,
        ids.iter()
            .map(String::as_str)
            .zip(keys.iter().map(String::as_str)),
    );
    let i_oldest = f.incarnation("oldest", &test_key(1, 0));
    let t_oldest = f.csr.admit_ticket("oldest", &test_key(1, 0), i_oldest).unwrap();
    // The newest of the first edges: kept through all the churn below.
    let (kept, kept_key, i_kept) = ids
        .iter()
        .zip(&keys)
        .map(|(e, k)| (e.clone(), k.clone(), f.incarnation(e, k)))
        .max_by_key(|(_, _, n)| *n)
        .unwrap();
    let t_kept = f.csr.admit_ticket(&kept, &kept_key, i_kept).unwrap();
    for (e, k) in ids.iter().zip(&keys).filter(|(e, _)| **e != kept) {
        assert_eq!(f.take(e, k, f.incarnation(e, k)), Admitted);
    }
    assert_eq!(f.csr.held().0, SUSPENDED_MAX + 1);

    assert!(!f.change("INSERT INTO edges VALUES (NULL, 'ghost', NULL);"));
    assert!(!f.change("DELETE FROM edges WHERE id IS NOT NULL;"));
    let bounds = |f: &Fleet| {
        assert_eq!(f.hub.incarnations().suspended(), SUSPENDED_MAX);
        assert_eq!(
            f.csr.held().0,
            SUSPENDED_MAX,
            "a window per lineage kept, no more"
        );
    };
    bounds(&f);
    assert_eq!(f.csr.window_of("oldest"), None, "let go: its window with it");
    assert_eq!(f.csr.window_of(&kept), Some(i_kept));

    // Churn: newer edges come, ask, and go, three times, pushing older lineages out.
    for round in 0..3u64 {
        let new_ids: Vec<String> = (0..100).map(|e| format!("churn-{round}-{e}")).collect();
        let new_keys: Vec<String> = (0..100).map(|e| test_key(3 + round, e)).collect();
        let rows: Vec<String> = new_ids
            .iter()
            .zip(&new_keys)
            .map(|(e, k)| format!("('{e}', '{e}', '{k}')"))
            .collect();
        assert!(!f.change(&format!("INSERT INTO edges VALUES {};", rows.join(", "))));
        for (e, k) in new_ids.iter().zip(&new_keys) {
            assert_eq!(f.take(e, k, f.incarnation(e, k)), Admitted);
        }
        assert!(!f.change("DELETE FROM edges WHERE id IS NOT NULL;"));
        bounds(&f);
        assert_eq!(f.csr.window_of(&kept), Some(i_kept), "round {round}: still kept");
    }

    // Back, unchanged: the edge let go starts afresh; the edge kept is renewed with its window.
    assert!(!f.change(&format!(
        "INSERT INTO edges VALUES ('oldest', 'oldest', '{}'), ('{kept}', '{kept}', '{kept_key}');",
        test_key(1, 0)
    )));
    assert_eq!(
        f.take("oldest", &test_key(1, 0), i_oldest),
        Ended,
        "let go: a lineage of its own"
    );
    assert!(!f.csr.give_back(t_oldest), "its window is gone");
    assert_eq!(
        f.take(&kept, &kept_key, i_kept),
        Unsettled,
        "kept: renewed, the pin unconfirmed"
    );
    let renewed = f.incarnation(&kept, &kept_key);
    assert_eq!(f.csr.window_of(&kept), Some(renewed));
    assert!(f.csr.give_back(t_kept), "kept: its ticket is still given back");
    assert_eq!(
        f.csr.remaining(&kept, renewed),
        picket_core::edge_api::api::CSR_PER_WINDOW
    );
}

/// Holds core.db's writer with a task of its own (once this returns, it holds it) until `go` is
/// sent, 30 s at most: what is queued behind it waits.
async fn hold_writer(c: &common::Core) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (busy_tx, busy_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let db = c.state.db.clone();
    let task = tokio::spawn(async move {
        db.write(move |_| {
            busy_tx.send(()).map_err(anyhow::Error::from)?;
            go_rx
                .recv_timeout(Duration::from_secs(30))
                .map_err(anyhow::Error::from)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    });
    tokio::task::spawn_blocking(move || busy_rx.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the writer is held");
    (go_tx, task)
}

/// Lets the held writer go, and waits until everything queued behind it so far has run.
async fn let_writer_go(c: &common::Core, go: std::sync::mpsc::Sender<()>, held: tokio::task::JoinHandle<()>) {
    go.send(()).unwrap();
    held.await.unwrap();
    c.state.db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap();
}

/// Spends all but the last CSR of `a`'s allowance (`lan-dot`); its incarnation.
async fn at_the_last_allowance(c: &common::Core, a: &FakeEdge) -> u64 {
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    for _ in 1..per {
        assert_eq!(post_csr(a).await.unwrap().status(), 200);
    }
    let ia = incarnation(c, &a.id, &a.fingerprint);
    assert_eq!(c.state.edges.csr.remaining(&a.id, ia), 1);
    ia
}

/// The response asks to retry because the release couldn't be decided in time.
fn retried_in_time(r: &reqwest::Response, asked: tokio::time::Instant) {
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert!(
        asked.elapsed() < Duration::from_secs(10),
        "answered well within the edge's wait"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_kept_waiting_by_a_busy_writer_is_asked_to_retry_in_time_and_keeps_the_last_allowance() {
    // #132: the last CSR of an edge's allowance is signed and its release check queued on core.db's
    // writer, which is busy past the release deadline. The edge is answered 503 (retry) before
    // its own wait for an answer ends, nothing is released, and the unit is given back; once the
    // writer is free, the abandoned check is skipped (it reads nothing), and the edge's retry
    // gets its last certificate. The budget is cut short only once the CSR is held there, before
    // it waits for the answer, so however slowly the CSR got there, the deadline ends that wait.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let asked = tokio::time::Instant::now();
    let in_queue = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        csr.set_release_within(Duration::from_millis(300));
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), in_queue);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    let_writer_go(&c, go, held).await;
    assert_eq!(csr.remaining(&a.id, ia), 1, "the late completion changed nothing");
    assert_eq!(csr.release_reads(), reads, "the abandoned check read nothing");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(
        post_csr(&a).await.unwrap().status(),
        200,
        "the last allowance, once drained"
    );
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_waiting_for_a_place_in_a_full_writer_queue_is_asked_to_retry_in_time() {
    // #132: the same while the writer's queue is full, so the release check can't even be
    // queued: it waits for a place, the edge is answered 503 in time, the check is never queued,
    // the unit is given back, and once the queue drains the edge's retry gets its last
    // certificate. The budget is cut short only once the check waits for a place.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let places = c.state.db.write_queue_free();
    let fillers: Vec<_> = (0..places + 8)
        .map(|_| {
            let db = c.state.db.clone();
            tokio::spawn(async move { db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap() })
        })
        .collect();
    let full = tokio::time::timeout(Duration::from_secs(10), async {
        while c.state.db.write_queue_free() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(full.is_ok(), "the writer's queue fills");
    let waits = csr.notify_queue_wait();
    let queued = csr.pause_at(ReleaseQueued);
    let asked = tokio::time::Instant::now();
    let waiting = async {
        tokio::time::timeout(Duration::from_secs(10), waits.notified())
            .await
            .expect("the release check waits for a place in the queue");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(post_csr(&a), waiting);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), queued.reached.notified())
            .await
            .is_err(),
        "never queued"
    );
    queued.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    let_writer_go(&c, go, held).await;
    for f in fillers {
        f.await.unwrap();
    }
    assert_eq!(csr.remaining(&a.id, ia), 1);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(
        post_csr(&a).await.unwrap().status(),
        200,
        "the last allowance, once drained"
    );
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_dropped_while_its_release_waits_gives_the_last_allowance_back() {
    // #132: the edge gives up on a CSR whose release waits for the busy writer (its connection
    // closes before an answer): the request is dropped with its unit, which goes back to its
    // window; its check, still queued and well within its deadline, is skipped once the writer is
    // free (it reads nothing); and the edge's retry gets its last certificate.
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = partial_post(
        &a,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        body.len(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
        .await
        .expect("the release check is queued on the writer");
    assert_eq!(csr.remaining(&a.id, ia), 0, "admitted: the unit is taken");
    drop(post);
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        while csr.remaining(&a.id, ia) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "the dropped request gave its unit back");
    queued.resume.notify_one();
    let_writer_go(&c, go, held).await;
    assert_eq!(
        csr.release_reads(),
        reads,
        "the dropped request's check read nothing"
    );
    assert_eq!(csr.remaining(&a.id, ia), 1);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_the_writer_decides_after_its_deadline_is_held_back_though_seen_at_once() {
    // #132: the writer decides a CSR's release only after the release deadline: it reaches the
    // check once the deadline has passed, or the deadline passes while it reads. The CSR, held
    // before its wait for the answer, sees the answer as soon as it goes on. The writer decides by
    // the deadline or not at all: nothing is released, the edge is asked to retry, and the unit
    // is given back.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::ReleaseQueued;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;

    // Reached after the deadline: decided without a read.
    let (go, held) = hold_writer(&c).await;
    let queued = csr.pause_at(ReleaseQueued);
    let reads = csr.release_reads();
    let late = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        csr.set_release_within(Duration::ZERO);
        let_writer_go(&c, go, held).await;
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), late);
    let r = r.unwrap();
    assert_eq!(r.status(), 503, "not released");
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.release_reads(), reads, "decided without a read: too late");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");

    // The deadline passes while the writer reads: decided once read, as too late.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let queued = csr.pause_at(ReleaseQueued);
    let budget = c.state.edges.csr.clone();
    csr.on_release_read(move || budget.set_release_within(Duration::ZERO));
    let decided = async {
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        // Everything queued so far has run: the check has decided.
        c.state.db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap();
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), decided);
    let r = r.unwrap();
    assert_eq!(r.status(), 503, "not released");
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.release_reads(), reads + 1, "read in time");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");

    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

/// Has the registry follow core.db as a commit's hook does (its stale mark cleared).
async fn followed(c: &common::Core) {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            picket_core::edges::follow_registry(&hub, &csr, db)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_retry_already_on_its_way_when_held_follows_nothing() {
    // #132 (tests): a stale registry's retry that set out before the hold, its job queued behind
    // a busy writer, sees the hold when its turn comes and leaves the registry as it is, so a test
    // that holds the retry has core.db followed only when it chooses.
    let c = common::start_core(plain()).await;
    let hub = &c.state.edges.hub;
    let (go, held) = hold_writer(&c).await;
    let free = c.state.db.write_queue_free();
    let began = hub.notify_registry_retry();
    hub.mark_registry_stale();
    tokio::time::timeout(Duration::from_secs(10), began.notified())
        .await
        .expect("a retry sets out");
    let queued = tokio::time::timeout(Duration::from_secs(10), async {
        while c.state.db.write_queue_free() >= free {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(queued.is_ok(), "its job is queued");
    hub.hold_registry_retry(true);
    let_writer_go(&c, go, held).await;
    assert!(hub.registry_stale(), "the held retry followed nothing");
    hub.hold_registry_retry(false);
    followed(&c).await;
    assert!(!hub.registry_stale());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csrs_pin_check_stalled_on_core_db_is_asked_to_retry_without_waiting_for_it() {
    // #132: a CSR's pin check reads core.db (the registry doesn't vouch for its key), and the read
    // doesn't finish: as the request arrives, or again once its body is in. Either way the edge is
    // asked to retry once the release budget ends, while the read is still held, and nothing is
    // admitted. The budget is cut short only once the read is held.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::RowRead;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    hub.hold_registry_retry(true);

    // As the request arrives.
    hub.mark_registry_stale();
    let stalled = csr.pause_at(RowRead);
    let asked = tokio::time::Instant::now();
    let stalls = async {
        tokio::time::timeout(Duration::from_secs(10), stalled.reached.notified())
            .await
            .expect("the pin check's read is held");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), post_csr(&a)),
        stalls
    );
    let r = r.expect("answered while the read is held").unwrap();
    retried_in_time(&r, asked);
    stalled.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "nothing admitted");

    // Once the body is in (the registry vouched for the key as the request arrived).
    followed(&c).await;
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (head, rest) = body.split_at(body.len() / 2);
    let read = csr.notify_body_read();
    let post = partial_post(
        &a,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        head.len(),
    )
    .await;
    body_read(&read).await;
    hub.mark_registry_stale();
    let stalled = csr.pause_at(RowRead);
    let stalls = async {
        tokio::time::timeout(Duration::from_secs(10), stalled.reached.notified())
            .await
            .expect("the pin check's read after the body is held");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), finish_post(post, rest)),
        stalls
    );
    asked_to_retry(&r.expect("answered while the read is held"));
    stalled.resume.notify_one();
    assert_eq!(csr.remaining(&a.id, ia), 1, "nothing admitted");

    followed(&c).await;
    hub.hold_registry_retry(false);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_release_deadline_counts_a_csrs_wait_at_its_pin_check() {
    // #132: a CSR's pin check reads core.db (the registry doesn't vouch for its key) for a while
    // before the handler begins. The budget counts from the request's arrival, not from the
    // handler: as the writer decides, the budget is set to one that has ended counted from the
    // arrival, though not from the handler's start. Nothing is released, the edge is asked to
    // retry, and the unit is given back. The CSR sees the writer's decision only once it is made.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::{ReleaseQueued, RowRead};
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    hub.hold_registry_retry(true);
    hub.mark_registry_stale();
    let pin = csr.pause_at(RowRead);
    let queued = csr.pause_at(ReleaseQueued);
    let held_for = Duration::from_millis(400);
    let reads = csr.release_reads();
    let asked = tokio::time::Instant::now();
    let waits = async {
        tokio::time::timeout(Duration::from_secs(10), pin.reached.notified())
            .await
            .expect("the pin check reads the row");
        // The request arrived before this; the handler begins after `resumed`.
        tokio::time::sleep(held_for).await;
        let resumed = tokio::time::Instant::now();
        // As the writer decides: ended `held_for` / 2 ago counted from the arrival, `held_for` / 2
        // to go counted from the handler's start.
        let budget = c.state.edges.csr.clone();
        csr.on_release_read(move || budget.set_release_within(resumed.elapsed() + held_for / 2));
        pin.resume.notify_one();
        tokio::time::timeout(Duration::from_secs(10), queued.reached.notified())
            .await
            .expect("the release check is queued on the writer");
        // Everything queued so far has run: the check has decided.
        c.state.db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap();
        queued.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), waits);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.release_reads(), reads + 1, "decided by the writer");
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    followed(&c).await;
    hub.hold_registry_retry(false);
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_budget_ends_before_its_admission_is_asked_to_retry_and_takes_nothing() {
    // #132: the edge's wait for an answer includes sending the body, so a body still arriving
    // when the release budget ends is asked to retry (503, Retry-After), not timed out later; and
    // a CSR whose budget has ended by its admission, or while it waits for the allowance's lock,
    // takes nothing from the allowance (nothing given back either).
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    use picket_core::edge_api::api::CsrPoint::BeforeAdmission;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let ia = incarnation(&c, &a.id, &a.fingerprint);

    // A body cut off halfway: answered once the budget ends.
    let body = csr_body("lan-dot").to_string().into_bytes();
    let read = csr.notify_body_read();
    let post = partial_post(
        &a,
        "/v1/csr",
        "Content-Type: application/json\r\n",
        &body,
        body.len() / 2,
    )
    .await;
    body_read(&read).await;
    csr.set_release_within(Duration::from_millis(300));
    let r = tokio::time::timeout(Duration::from_secs(10), finish_post(post, b""))
        .await
        .expect("answered while the body is still due");
    assert!(r.starts_with("HTTP/1.1 503"), "{r:?}");
    assert!(r.to_ascii_lowercase().contains("\r\nretry-after: 5\r\n"), "{r:?}");
    assert!(r.contains("couldn't answer in time"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");

    // Ended by the admission.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let held = csr.pause_at(BeforeAdmission);
    let ended = async {
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified())
            .await
            .expect("the CSR reaches its admission");
        csr.set_release_within(Duration::ZERO);
        held.resume.notify_one();
    };
    let (r, ()) = tokio::join!(post_csr(&a), ended);
    let r = r.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");
    assert_eq!(csr.given_back(&a.id), 0, "nor given back");

    // Ended while it waited for the allowance's lock: checked again under it.
    csr.set_release_within(CSR_RELEASE_WITHIN);
    let budget = c.state.edges.csr.clone();
    csr.on_admission(move || budget.set_release_within(Duration::ZERO));
    let r = post_csr(&a).await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");
    assert_eq!(csr.given_back(&a.id), 0, "nor given back");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_signing_outlasts_its_deadline_gives_its_unit_back_only_once_signed() {
    // #132: the signing of a CSR's last allowance runs past its release deadline. The edge is
    // asked to retry in time, and nothing is released; the unit stays with the signing, which
    // still holds a blocking thread, and is given back once it ends.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (began, go) = csr.hold_signing();
    let asked = tokio::time::Instant::now();
    let signing = async {
        tokio::time::timeout(Duration::from_secs(10), began.notified())
            .await
            .expect("the CSR is being signed");
        csr.set_release_within(Duration::from_millis(300));
    };
    let (r, ()) = tokio::join!(post_csr(&a), signing);
    let r = r.unwrap();
    retried_in_time(&r, asked);
    assert_eq!(csr.remaining(&a.id, ia), 0, "still with the signing");
    go.send(()).unwrap();
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        while csr.remaining(&a.id, ia) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "given back once signed");
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}
