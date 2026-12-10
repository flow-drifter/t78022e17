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

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// `e`'s `POST /v1/csr` of a `body` still to come, on a connection of its own ([`pinned_on`]).
async fn pinned_post(e: &FakeEdge, body: &[u8]) -> Tls {
    pinned_on(connect_tls(e).await, body).await
}

/// A `POST /v1/csr` of a `body` still to come: core has pinned the request to its registration and
/// waits for the body (it answered `100 Continue`, as it does once the handler reads it).
async fn pinned_on(mut s: Tls, body: &[u8]) -> Tls {
    use tokio::io::AsyncWriteExt;
    let head = format!(
        "POST /v1/csr HTTP/1.1\r\nHost: core\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let r = response_within(&mut s, Duration::from_secs(10)).await;
    assert!(r.starts_with("HTTP/1.1 100"), "{r:?}");
    s
}

/// A connection core has admitted `e`'s key on (which reads core.db).
async fn admitted_tls(e: &FakeEdge) -> Tls {
    let mut s = connect_tls(e).await;
    let r = exchange(&mut s, "GET", "/v1/csr", b"").await;
    assert!(r.starts_with("HTTP/1.1 405"), "{r:?}");
    s
}

/// Sends the `rest` of a POST's body and reads its response.
async fn finish_post(mut post: Tls, rest: &[u8]) -> String {
    use tokio::io::AsyncWriteExt;
    post.write_all(rest).await.unwrap();
    post.flush().await.unwrap();
    response_within(&mut post, Duration::from_secs(10)).await
}

/// The raw response refuses the CSR because its registration is over.
fn refused(r: &str) {
    assert!(r.starts_with("HTTP/1.1 403"), "refused: {r:?}");
    assert!(r.contains("this key is no longer registered"), "{r:?}");
    assert!(!r.contains("BEGIN CERTIFICATE"), "{r:?}");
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
async fn post_csr(e: &FakeEdge) -> reqwest::Result<reqwest::Response> {
    post_csr_for(e, "lan-dot").await
}

/// `e`'s CSR for `listener`.
async fn post_csr_for(e: &FakeEdge, listener: &str) -> reqwest::Result<reqwest::Response> {
    e.http
        .post(e.url("/v1/csr"))
        .json(&csr_body(listener))
        .send()
        .await
}

/// The response refuses the CSR because its registration is over.
async fn ended(r: reqwest::Response) {
    assert_eq!(r.status(), 403);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["message"], "this key is no longer registered");
}

/// Waits until a CSR has been admitted: fewer than `left` of `edge`'s allowance remain. Well
/// within the release deadline and [`hold_writer`]'s limit.
async fn taken(csr: &picket_core::edge_api::api::CsrLimiter, edge: &str, incarnation: u64, left: u32) {
    let taken = || async { csr.remaining(edge, incarnation) < left };
    assert!(
        common::wait::poll_within(Duration::from_secs(15), taken).await,
        "the CSR is admitted"
    );
}

/// The response to a CSR `e` sends for `listener`, its registration checked for the last time only
/// after `change`: a write to core.db (queued when first polled, as [`as_commits`] is). The
/// writer is held until the CSR has been admitted, `change` queued on it ahead of the CSR's
/// release check.
async fn csr_across<F: std::future::Future<Output = ()>>(
    c: &common::Core,
    e: &FakeEdge,
    listener: &str,
    change: F,
) -> reqwest::Response {
    let (go, held) = hold_writer(c).await;
    let csr = &c.state.edges.csr;
    let ie = incarnation(c, &e.id, &e.fingerprint);
    let left = csr.remaining(&e.id, ie);
    let admitted = async {
        taken(csr, &e.id, ie, left).await;
        go.send(()).unwrap();
    };
    // Polled in this order: the change is queued before the CSR is sent.
    let ((), r, (), ()) = tokio::join!(biased; change, post_csr_for(e, listener), admitted, held);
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
    // The key unchanged: signed (the refusal below is the key's alone), and one CSR of the
    // registration's allowance taken.
    let post = pinned_post(&a, &body).await;
    let r = finish_post(post, &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "signed: {r:?}");
    assert!(r.contains("BEGIN CERTIFICATE"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1);

    let post = pinned_post(&a, &body).await;
    let new = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &new.fingerprint).await;
    refused(&finish_post(post, &body).await);
    let inew = incarnation(&c, &a.id, &new.fingerprint);
    assert!(inew > ia);
    assert_eq!(csr.held(), 0, "the replaced registration's count went with it");
    // The edge's new key gets its certificate, from an allowance of its own.
    assert_eq!(post_csr(&new).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, inew), per - 1);

    // An edge deleted: the same.
    let d = FakeEdge::registered(&c, "edge-d").await;
    managed_listener(&c, "d-dot", &d.id, "192.168.1.2:853", "d.home.arpa").await;
    let body = csr_body("d-dot").to_string().into_bytes();
    let post = pinned_post(&d, &body).await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(d.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    refused(&finish_post(post, &body).await);
    assert_eq!(csr.held(), 1, "edge-a's window only");

    // A whole body that isn't a CSR request: 400 while the key holds, 403 once the key was
    // replaced as it arrived. The registration is checked before the body is parsed, not only at
    // admission.
    let junk = format!("{{\"listener\": \"lan-dot\", \"csr_pem\": \"{}\"", "x".repeat(64)).into_bytes();
    let post = pinned_post(&new, &junk).await;
    let r = finish_post(post, &junk).await;
    assert!(r.starts_with("HTTP/1.1 400"), "not a CSR request: {r:?}");
    let post = pinned_post(&new, &junk).await;
    let newer = FakeEdge::new(&c, "edge-a");
    replace_key(&c, &a.id, &newer.fingerprint).await;
    refused(&finish_post(post, &junk).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_signed_as_its_key_was_replaced_or_edge_deleted_is_not_released() {
    // api.md §1 Key change (#132): the registration must still authorise the key when the LAN CA
    // has signed; a change committed while the leaf was signed drops it, and its count with it.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let mut new = FakeEdge::new(&c, "edge-a");
    new.id.clone_from(&a.id);
    let replaced = async { assert!(as_commits(&c, [set_key(&a.id, &new.fingerprint)]).await) };
    ended(csr_across(&c, &a, "lan-dot", replaced).await).await;
    assert_eq!(csr.held(), 0);
    assert_eq!(
        csr.remaining(&a.id, incarnation(&c, &a.id, &new.fingerprint)),
        per
    );

    // The new key, its edge deleted while the leaf is signed: refused too.
    let deleted =
        async { assert!(as_commits(&c, [format!("DELETE FROM edges WHERE id = '{}';", a.id)]).await) };
    ended(csr_across(&c, &new, "lan-dot", deleted).await).await;
    assert_eq!(csr.held(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_released_only_on_the_registration_core_db_has_committed() {
    // api.md §1 Key change (#132): a commit refreshes the key registry just after it commits, so
    // for a moment the registry still pins a key core.db no longer holds. The last check before a
    // certificate is released reads core.db first. The fixture is that moment held open: the key
    // changed in core.db without the configuration store's commit hook, so the registry still
    // pins the old key and the incarnations haven't followed.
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
    ended(csr_across(&c, &a, "lan-dot", change).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_pending_across_a_re_creation_or_a_key_changed_away_and_back_is_not_released() {
    // #132: a CSR is bound to the registration its request was pinned to. An edge deleted and
    // added again with the same id and key, or its key changed away and back, is a new
    // registration: the CSR pending across it gets nothing from it (core.db alone would show the
    // same id and key) and costs it nothing, whether its body was still to come or it was
    // already admitted.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let other = FakeEdge::new(&c, "edge-a");
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut seen = vec![incarnation(&c, &a.id, &a.fingerprint)];

    let post = pinned_post(&a, &body).await;
    re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
    refused(&finish_post(post, &body).await);
    seen.push(incarnation(&c, &a.id, &a.fingerprint));
    let post = pinned_post(&a, &body).await;
    replace_key(&c, &a.id, &other.fingerprint).await;
    replace_key(&c, &a.id, &a.fingerprint).await;
    refused(&finish_post(post, &body).await);
    seen.push(incarnation(&c, &a.id, &a.fingerprint));

    for commits in [
        re_created(&a.id),
        [set_key(&a.id, &other.fingerprint), set_key(&a.id, &a.fingerprint)],
    ] {
        let change = async { assert!(as_commits(&c, commits).await) };
        ended(csr_across(&c, &a, "lan-dot", change).await).await;
        seen.push(incarnation(&c, &a.id, &a.fingerprint));
    }
    assert!(
        seen.windows(2).all(|w| w[0] < w[1]),
        "a new registration each time: {seen:?}"
    );
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(csr.held(), 0, "no count of an ended registration is kept");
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
    assert_eq!(csr.held(), 0);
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
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    for _ in 0..5 {
        assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    }
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = pinned_post(&a, &body).await;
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
    let r = finish_post(post, &body).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
    let renamed = async {
        let sql = format!("UPDATE edges SET name = 'edge-a' WHERE id = '{}';", a.id);
        assert!(as_commits(&c, [sql]).await);
    };
    assert_eq!(csr_across(&c, &a, "lan-dot", renamed).await.status(), 200);
    assert_eq!(incarnation(&c, &a.id, &a.fingerprint), ia);
    assert_eq!(csr.remaining(&a.id, ia), per - 7);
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
        assert_eq!(csr.held(), 1);
        if round % 2 == 0 {
            re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
        } else {
            replace_key(&c, &a.id, &other.fingerprint).await;
            replace_key(&c, &a.id, &a.fingerprint).await;
        }
        assert_eq!(
            csr.held(),
            0,
            "round {round}: the ended registration's count is gone"
        );
        // An edge of its own, added, asking, deleted.
        let e = FakeEdge::registered(&c, &format!("churn-{round}")).await;
        assign_listener(&c, "lan-dot", &e.id, "192.168.1.1:853", "dns.home.arpa").await;
        assert_eq!(post_csr(&e).await.unwrap().status(), 200);
        assert_eq!(csr.held(), 1);
        c.state
            .config
            .apply(EntityKind::Edge, Op::Delete(e.id.clone()), Actor::cli(), None)
            .await
            .unwrap();
        assert_eq!(csr.held(), 0, "round {round}: the deleted edge's count is gone");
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
    assert_eq!(f.csr.held(), fleet, "a window per edge");

    // A window after the first half began, its windows have ended and the second half's not: one
    // pass drops the first half's.
    tokio::time::advance(CSR_WINDOW / 2).await;
    let i = f.incarnation(&ids[half], &first[half]);
    assert_eq!(f.take(&ids[half], &first[half], i), Spent);
    assert_eq!(f.csr.held(), fleet - half);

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
    assert_eq!(f.csr.held(), 0);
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
    assert_eq!(f.csr.held(), fleet - half);

    // The first half, its windows ended, has whole allowances again.
    for (edge, key) in ids.iter().zip(&first).take(half) {
        spend_all(&f, edge, key);
    }
    assert_eq!(f.csr.held(), fleet);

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
    assert_eq!(f.csr.held(), fleet - half);
    f.commit(ADD, pairs());
    for ((edge, key), was) in pairs().zip(old) {
        let new = f.incarnation(edge, key);
        assert!(new > was);
        assert_eq!(f.take(edge, key, was), Ended);
        assert_eq!(f.take(edge, key, new), Admitted);
        assert_eq!(f.csr.remaining(edge, new), per - 1);
    }
    assert_eq!(f.csr.held(), fleet);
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
    // #132: the old key's CSR is pinned while its key
    // is registered, its body still to come. Meanwhile the key change commits
    // in core.db, with the registry following a moment later (held open here: the key changed in
    // core.db without the configuration store's commit hook). The new key's CSR waits for its
    // registration to settle (503) rather than being admitted under the old one's; once the
    // registry follows, as a commit's hook does, it takes 3 CSRs. Its body in at last,
    // the old key's CSR is refused, counting nowhere, the new registration's allowance exactly as
    // it was; the new key then gets exactly its allowance in all.
    use picket_core::edge_api::api::CSR_PER_WINDOW;
    let per = CSR_PER_WINDOW;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = c.state.edges.hub.clone();
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let new = FakeEdge::new(&c, "edge-a");
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = pinned_post(&a, &body).await;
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
    assert_eq!(csr.held(), 0);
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
    refused(&finish_post(post, &body).await);
    assert_eq!(csr.remaining(&a.id, inew), per - 3, "exactly as it was");
    assert_eq!(csr.held(), 1);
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
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = pinned_post(&a, &body).await;
    registration_unreadable(&c, true).await;
    asked_to_retry(&finish_post(post, &body).await);
    assert_eq!(csr.held(), 0, "nothing counted");
    registration_unreadable(&c, false).await;

    let r = csr_across(&c, &a, "lan-dot", registration_unreadable(&c, true)).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "unavailable");
    registration_unreadable(&c, false).await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_continued_after_its_registration_retired_finds_no_window_and_opens_none() {
    // #132: a CSR whose edge is deleted, or deleted and re-created with the same id and key,
    // before its body is in, and the new registration hasn't asked yet: the commit retired the old
    // window, and the late CSR opens none; the new registration's first CSR then starts a whole
    // allowance.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(ia));
    let body = csr_body("lan-dot").to_string().into_bytes();
    let post = pinned_post(&a, &body).await;
    re_create(&c, &a.id, "edge-a", &a.fingerprint).await;
    assert_eq!(csr.window_of(&a.id), None, "retired with the commit");
    refused(&finish_post(post, &body).await);
    assert_eq!(csr.window_of(&a.id), None, "the late CSR opened none");
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.window_of(&a.id), Some(now));
    assert_eq!(csr.remaining(&a.id, now), per - 1);

    // Deleted for good: the same, and nothing is left.
    let post = pinned_post(&a, &body).await;
    c.state
        .config
        .apply(EntityKind::Edge, Op::Delete(a.id.clone()), Actor::cli(), None)
        .await
        .unwrap();
    refused(&finish_post(post, &body).await);
    assert_eq!(csr.held(), 0);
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
    assert_eq!(f.csr.held(), 6, "nothing retired while nothing is known");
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
        f.csr.held(),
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

/// Runs `sqls` on core.db's writer as one commit each, with nothing between them, each followed as a
/// commit's hook would: the registry marked stale while it reads, then followed and ended CSR
/// windows retired. Whether every row could be read after the last.
async fn as_commits<const N: usize>(c: &common::Core, sqls: [String; N]) -> bool {
    let (hub, csr) = (c.state.edges.hub.clone(), c.state.edges.csr.clone());
    c.state
        .db
        .write(move |db| {
            let mut followed = false;
            for sql in sqls {
                db.execute_batch(&sql)?;
                hub.mark_registry_stale();
                followed = picket_core::edges::follow_registry(&hub, &csr, db).is_ok();
            }
            Ok::<_, anyhow::Error>(followed)
        })
        .await
        .unwrap()
}

/// [`as_commits`] of one commit.
async fn as_a_commit(c: &common::Core, sql: String) -> bool {
    as_commits(c, [sql]).await
}

/// Edge `id`'s key changed to `key`.
fn set_key(id: &str, key: &str) -> String {
    format!("UPDATE edges SET key_sha256 = '{key}' WHERE id = '{id}';")
}

/// Edge `id` deleted, then added again as it was.
fn re_created(id: &str) -> [String; 2] {
    [
        format!(
            "CREATE TEMP TABLE kept AS SELECT * FROM edges WHERE id = '{id}'; DELETE FROM edges WHERE id = '{id}';"
        ),
        "INSERT INTO edges SELECT * FROM temp.kept; DROP TABLE temp.kept;".into(),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_renews_its_certificates_while_another_edges_row_cant_be_read() {
    // #132: rows of other edges that can't be read (bytes that aren't UTF-8: one's name, one's
    // key) fail the registry refresh as before, so requests ask core.db, but a registration
    // whose own id and key can be read keeps its incarnation: its CSRs are admitted, counted and
    // released. Its re-creation with the same id and key, or its key changed away and back, is
    // still a new registration that ends a CSR pending across it.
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

    // (Other rows still can't be read, so neither commit is followed whole.)
    let re_created = async { assert!(!as_commits(&c, re_created(&a.id)).await) };
    ended(csr_across(&c, &a, "lan-dot", re_created).await).await;
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert!(now > ia);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    assert_eq!(csr.remaining(&a.id, now), per - 1);
    let commits = [set_key(&a.id, &key(6)), set_key(&a.id, &a.fingerprint)];
    let away_and_back = async { assert!(!as_commits(&c, commits).await) };
    ended(csr_across(&c, &a, "lan-dot", away_and_back).await).await;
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
            let r = csr_across(c, a, "lan-dot", edges_away(c, true)).await;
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
    let post_b = || post_csr_for(&b, "b-dot");
    for _ in 1..per {
        assert_eq!(post_b().await.unwrap().status(), 200);
    }
    for n in 0..=CSR_GIVEN_BACK_PER_WINDOW {
        let r = csr_across(&c, &b, "b-dot", edges_away(&c, true)).await;
        edges_away(&c, false).await;
        assert_eq!(r.status(), 503);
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
    retry(csr_across(&c, &a, "lan-dot", held).await);
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    assert!(as_a_commit(&c, decodable.clone()).await);
    let i2 = incarnation(&c, &a.id, &a.fingerprint);
    assert!(i2 > ia);
    assert_eq!(csr.remaining(&a.id, i2), 1, "the same window, renewed");

    let away_and_back = async {
        assert!(as_commits(&c, [undecodable.clone(), decodable.clone()]).await);
    };
    retry(csr_across(&c, &a, "lan-dot", away_and_back).await);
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

/// Commits `sql` to core.db without the registry following it (held open here: marked stale, as a
/// commit's hook does first, and the writer held right after, which its retry needs): until the
/// returned writer is let go.
async fn committed_not_followed(
    c: &common::Core,
    sql: String,
) -> (std::sync::mpsc::Sender<()>, impl std::future::Future<Output = ()>) {
    // Queued behind a held writer, so the retry can't get between the two.
    let (go, first) = hold_writer(c).await;
    let hub = c.state.edges.hub.clone();
    let commit = c.state.db.write(move |db| {
        db.execute_batch(&sql)?;
        hub.mark_registry_stale();
        Ok::<_, anyhow::Error>(())
    });
    let ((), committed, held, ()) = tokio::join!(biased; first, commit, hold_writer(c), async {
        go.send(()).unwrap();
    });
    committed.unwrap();
    held
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_row_is_missing_is_asked_to_retry_until_its_deletion_is_known() {
    // #132: an edge's row read by its id is missing while the id can't be read, or while the
    // registrations haven't followed the commit that deleted it. Either way the CSR is asked to
    // retry, as it arrives or at release, on the writer (its unit given back). Once the
    // registrations have followed the deletion, it is refused.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let id = a.id.clone();
    let id_unreadable = format!("UPDATE edges SET id = CAST(X'FD' AS TEXT) WHERE id = '{id}';");
    let id_readable = format!("UPDATE edges SET id = '{id}' WHERE id = CAST(X'FD' AS TEXT);");
    // A connection core admitted while the row was there, used once while it isn't (an answer
    // refused before its body was read may close it).
    let admitted = || async {
        let mut s = connect_tls(&a).await;
        let r = exchange(&mut s, "POST", "/v1/csr", &body).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r:?}");
        s
    };

    let mut s = admitted().await;
    let (go, held) = committed_not_followed(&c, id_unreadable.clone()).await;
    assert!(
        c.state
            .edges
            .hub
            .incarnations()
            .of(&a.id, &a.fingerprint)
            .is_some()
    );
    asked_to_retry(&exchange(&mut s, "POST", "/v1/csr", &body).await);
    go.send(()).unwrap();
    held.await;
    assert!(as_a_commit(&c, id_readable.clone()).await);

    // At release: its unit given back.
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let left = csr.remaining(&a.id, ia);
    let unreadable = async {
        assert!(!as_a_commit(&c, id_unreadable.clone()).await);
    };
    let r = csr_across(&c, &a, "lan-dot", unreadable).await;
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "5");
    assert!(as_a_commit(&c, id_readable.clone()).await);
    let now = incarnation(&c, &a.id, &a.fingerprint);
    assert_eq!(csr.remaining(&a.id, now), left, "given back");

    // Deleted: uncertain until the registrations follow, also for one whose body comes then.
    let (mut first, mut retry) = (admitted().await, admitted().await);
    let post = pinned_post(&a, &body).await;
    let (go, held) = committed_not_followed(&c, format!("DELETE FROM edges WHERE id = '{id}';")).await;
    asked_to_retry(&exchange(&mut first, "POST", "/v1/csr", &body).await);
    asked_to_retry(&finish_post(post, &body).await);
    go.send(()).unwrap();
    held.await;
    followed(&c).await;
    let r = exchange(&mut retry, "POST", "/v1/csr", &body).await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r:?}");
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
            let r = csr_across(c, a, "lan-dot", edges_away(c, true)).await;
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
        assert!(as_commits(&c, [undecodable, set_key(&id, &a.fingerprint)]).await);
    };
    assert_eq!(csr_across(&c, &a, "lan-dot", renewed).await.status(), 503);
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
    assert_eq!(f.csr.held(), SUSPENDED_MAX + 1);

    assert!(!f.change("INSERT INTO edges VALUES (NULL, 'ghost', NULL);"));
    assert!(!f.change("DELETE FROM edges WHERE id IS NOT NULL;"));
    let bounds = |f: &Fleet| {
        assert_eq!(f.hub.incarnations().suspended(), SUSPENDED_MAX);
        assert_eq!(f.csr.held(), SUSPENDED_MAX, "a window per lineage kept, no more");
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
/// sent, 30 s at most: what is queued behind it waits. Queued when first polled.
async fn hold_writer(
    c: &common::Core,
) -> (
    std::sync::mpsc::Sender<()>,
    impl std::future::Future<Output = ()> + use<>,
) {
    let (busy_tx, busy_rx) = tokio::sync::oneshot::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let db = c.state.db.clone();
    let mut task = Box::pin(async move {
        db.write(move |_| {
            busy_tx.send(()).ok();
            go_rx
                .recv_timeout(Duration::from_secs(30))
                .map_err(anyhow::Error::from)
        })
        .await
        .unwrap();
    });
    tokio::select! {
        biased;
        () = &mut task => unreachable!("held until `go` is sent"),
        busy = tokio::time::timeout(Duration::from_secs(10), busy_rx) => {
            busy.expect("the writer gets to it").expect("the writer is held");
        }
    }
    (go_tx, task)
}

/// Holds every reader of core.db (once this returns) until the returned sender is dropped, 30 s at
/// most: what reads it waits.
async fn hold_readers(c: &common::Core) -> tokio::sync::watch::Sender<()> {
    let readers = picket_core::db::DbOptions::core(c.dir.path()).readers;
    let (go, _) = tokio::sync::watch::channel(());
    let held = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    for _ in 0..readers {
        let (db, held, mut gone) = (c.state.db.clone(), held.clone(), go.subscribe());
        tokio::spawn(async move {
            db.read(move |_| {
                held.add_permits(1);
                let wait = tokio::time::timeout(Duration::from_secs(30), gone.changed());
                tokio::runtime::Handle::current().block_on(wait).ok();
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        });
    }
    common::wait::poll("the readers are held", || async {
        held.available_permits() == readers
    })
    .await;
    go
}

/// Lets the held writer go, and waits until everything queued behind it so far has run.
async fn let_writer_go(
    c: &common::Core,
    go: std::sync::mpsc::Sender<()>,
    held: impl std::future::Future<Output = ()>,
) {
    go.send(()).unwrap();
    held.await;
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
    // #132: the last CSR of an edge's allowance is admitted and signed, and its release check has
    // to wait for core.db's writer, busy past the release deadline; also while the writer's queue
    // is full, so the check can't even be queued. The edge is answered 503 (retry) before its own
    // wait for an answer ends, nothing is released, and the unit is given back; once the writer is
    // free, the edge's retry gets its last certificate.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    for queue_full in [false, true] {
        let (go, held) = hold_writer(&c).await;
        let fillers: Vec<_> = (0..if queue_full {
            picket_core::db::WRITE_QUEUE + 8
        } else {
            0
        })
            .map(|_| {
                let db = c.state.db.clone();
                tokio::spawn(async move { db.write(|_| Ok::<_, anyhow::Error>(())).await.unwrap() })
            })
            .collect();
        if queue_full {
            common::wait::poll("the writer's queue fills", || async {
                c.state.db.pending_writes() == picket_core::db::WRITE_QUEUE
            })
            .await;
        }
        csr.set_release_within(Duration::from_secs(3));
        let asked = tokio::time::Instant::now();
        let (r, ()) = tokio::join!(post_csr(&a), taken(csr, &a.id, ia, 1));
        retried_in_time(&r.unwrap(), asked);
        assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
        let_writer_go(&c, go, held).await;
        for f in fillers {
            f.await.unwrap();
        }
        assert_eq!(csr.remaining(&a.id, ia), 1, "the late check changed nothing");
        csr.set_release_within(CSR_RELEASE_WITHIN);
    }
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
    // window, and the edge's retry gets its last certificate once the writer is free.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (go, held) = hold_writer(&c).await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let queued = c.state.db.pending_writes();
    let asked = tokio::time::Instant::now();
    let headers = "Content-Type: application/json\r\n";
    let post = partial_post(&a, "/v1/csr", headers, &body, body.len()).await;
    taken(csr, &a.id, ia, 1).await;
    let release_queued = || async { c.state.db.pending_writes() > queued };
    assert!(
        common::wait::poll_within(Duration::from_secs(15), release_queued).await,
        "its release waits for the writer"
    );
    drop(post);
    let given_back = || async { csr.remaining(&a.id, ia) != 0 };
    // Before the release deadline, which would give it back as well.
    let cutoff = CSR_RELEASE_WITHIN - Duration::from_secs(5);
    assert!(
        common::wait::poll_within(cutoff.saturating_sub(asked.elapsed()), given_back).await,
        "the dropped request gives its unit back"
    );
    let_writer_go(&c, go, held).await;
    assert_eq!(csr.remaining(&a.id, ia), 1);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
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
async fn a_csrs_pin_check_stalled_on_core_db_is_asked_to_retry_without_waiting_for_it() {
    // #132: a CSR's pin check reads core.db (the registry doesn't vouch for its key), and the read
    // doesn't finish: as the request arrives, or again once its body is in. Either way the edge is
    // asked to retry once the release budget ends, while the read is still held, and nothing is
    // admitted.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let body = csr_body("lan-dot").to_string().into_bytes();
    let (mut s, post) = (admitted_tls(&a).await, admitted_tls(&a).await);
    // The writer held as well: the registry's retry would have it vouch for the key again.
    let (go, held) = hold_writer(&c).await;
    let readers = hold_readers(&c).await;
    csr.set_release_within(Duration::from_secs(3));
    let post = pinned_on(post, &body).await;
    hub.mark_registry_stale();
    let (arriving, with_its_body) = tokio::join!(
        exchange(&mut s, "POST", "/v1/csr", &body),
        finish_post(post, &body)
    );
    asked_to_retry(&arriving);
    asked_to_retry(&with_its_body);
    assert_eq!(csr.remaining(&a.id, ia), 1, "nothing admitted");
    drop(readers);
    let_writer_go(&c, go, held).await;
    followed(&c).await;
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_release_deadline_counts_a_csrs_wait_at_its_pin_check() {
    // #132: a CSR's pin check waits for core.db (the registry doesn't vouch for its key) for a
    // while before the handler begins, then its release for the writer. The budget counts from the
    // request's arrival, not from the handler: the edge is asked to retry when it ends, and the
    // unit is given back.
    use picket_core::edge_api::api::CSR_RELEASE_WITHIN;
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let hub = &c.state.edges.hub;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    let ia = at_the_last_allowance(&c, &a).await;
    let (budget, stall) = (Duration::from_secs(5), Duration::from_secs(3));
    csr.set_release_within(budget);
    let body = csr_body("lan-dot").to_string().into_bytes();
    let mut s = admitted_tls(&a).await;
    let (go, held) = hold_writer(&c).await;
    let readers = hold_readers(&c).await;
    hub.mark_registry_stale();
    let asked = tokio::time::Instant::now();
    let stalled = async {
        common::wait::poll("the stall passes", || async { asked.elapsed() >= stall }).await;
        assert_eq!(csr.remaining(&a.id, ia), 1, "still at its pin check");
        drop(readers);
        taken(csr, &a.id, ia, 1).await;
    };
    let (r, ()) = tokio::join!(exchange(&mut s, "POST", "/v1/csr", &body), stalled);
    let took = asked.elapsed();
    asked_to_retry(&r);
    assert!(
        took < budget + stall,
        "counted from the handler's start: {took:?}"
    );
    assert_eq!(csr.remaining(&a.id, ia), 1, "given back");
    let_writer_go(&c, go, held).await;
    followed(&c).await;
    csr.set_release_within(CSR_RELEASE_WITHIN);
    assert_eq!(post_csr(&a).await.unwrap().status(), 200, "the last allowance");
    assert_eq!(post_csr(&a).await.unwrap().status(), 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_csr_whose_budget_ends_before_its_body_is_in_is_asked_to_retry_and_takes_nothing() {
    // #132: the edge's wait for an answer includes sending the body, so a body still arriving
    // when the release budget ends is asked to retry (503, Retry-After), not timed out later, and
    // takes nothing from the allowance.
    let c = common::start_core(plain()).await;
    let csr = &c.state.edges.csr;
    let per = picket_core::edge_api::api::CSR_PER_WINDOW;
    let a = FakeEdge::registered(&c, "edge-a").await;
    managed_listener(&c, "lan-dot", &a.id, "192.168.1.1:853", "dns.home.arpa").await;
    assert_eq!(post_csr(&a).await.unwrap().status(), 200);
    let ia = incarnation(&c, &a.id, &a.fingerprint);
    let body = csr_body("lan-dot").to_string().into_bytes();
    csr.set_release_within(Duration::from_millis(300));
    let headers = "Content-Type: application/json\r\n";
    let post = partial_post(&a, "/v1/csr", headers, &body, body.len() / 2).await;
    let r = finish_post(post, b"").await;
    assert!(r.starts_with("HTTP/1.1 503"), "{r:?}");
    assert!(r.to_ascii_lowercase().contains("\r\nretry-after: 5\r\n"), "{r:?}");
    assert!(r.contains("couldn't answer in time"), "{r:?}");
    assert_eq!(csr.remaining(&a.id, ia), per - 1, "nothing taken");
}
