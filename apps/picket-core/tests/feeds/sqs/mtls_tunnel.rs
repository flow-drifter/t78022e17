//! #327: a provider routed through an mTLS tunnel. The relay forwards every session to its one
//! origin (here the lists and the fake SQS on one server), so its downloads and the AWS SDK's
//! signed receives and deletes run inside it, their own TLS checked as without it.
use super::*;
use picket_core::modules::download::testkit::TestRelay;
use std::sync::atomic::Ordering;

#[tokio::test(flavor = "multi_thread")]
async fn downloads_and_signed_queue_operations_go_through_an_mtls_tunnel() {
    let (server, queue, _) = servers().await;
    let direct = TestServer::start(&[LISTS, SQS], |_| Reply::status(503)).await;
    let relay = TestRelay::start(server.addr).await;
    let mut feed_http = picket_download::testkit::http_options(&direct);
    feed_http.extra_roots.push(server.root_der.clone());
    let c = common::start_core_with(
        Some(json!({"web":{"tls":"off"}})),
        picket_core::run::StartOptions {
            feed_http,
            ..Default::default()
        },
    )
    .await;
    secrets(&c).await;
    // The key as a single-line field keeps it: without its line breaks.
    save_config(
        &c,
        Method::PUT,
        "/secrets/relay-key",
        &json!({"value": relay.client_key_pem.replace('\n', "")}),
    )
    .await;
    save_config(
        &c,
        Method::POST,
        "/trust-stores",
        &json!({"id": "relay-ca", "name": "Relay CA", "pem": relay.root_pem, "mozilla_roots": false}),
    )
    .await;
    save_config(
        &c,
        Method::POST,
        "/proxies",
        &json!({"id": "relay", "name": "Relay", "protocol": "mtls_tunnel", "address": relay.addr,
            "tls_server_name": "relay.test", "trust_store": "relay-ca",
            "authentication": {"client_certificate": relay.client_pem, "client_key_secret": "${secret:relay-key}"}}),
    )
    .await;
    // The queue and the provider's downloads each go through the relay.
    let mut q_def = super::queue("q", QUEUE);
    q_def["proxy"] = json!("relay");
    save_config(&c, Method::POST, "/sqs-queues", &q_def).await;
    let mut feed = provider("1m", "1h");
    feed["proxy"] = json!("relay");
    save_config(&c, Method::POST, "/feed-providers", &feed).await;
    wait_receives(&queue, 1).await;
    wait_until("initial download", || async {
        server.seen().iter().any(|r| r.host == LISTS)
    })
    .await;
    quiet(&c, "q", "the initial check and its ingest").await;
    queue.lock().unwrap().push("relayed");
    wait_until("signed delete through the relay", || async {
        !queue.lock().unwrap().deleted.is_empty()
    })
    .await;
    assert!(queue.lock().unwrap().bad_auth.is_empty(), "the signatures held");
    assert!(relay.forwarded.load(Ordering::SeqCst) >= 2);
    assert!(direct.seen().is_empty(), "a request escaped the relay");
    c.stop.cancel();
}
