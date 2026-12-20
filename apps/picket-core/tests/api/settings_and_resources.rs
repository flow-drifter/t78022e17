//! Integration tests for issue #996: secret display names (local rename preserving references,
//! external source-defined names), complete consumer references including UniFi controllers,
//! Core proxy reachability checks, reported enrolment address, metrics port validation, and
//! listener port bind failure recovery.

use std::sync::Arc;

use crate::common;
use common::bundles::{get, ui};
use common::edge::FakeEdge;
use picket_core::config::sources::testing::ReadOnly;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn send(c: &common::Core, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, method, path).json(&body).send().await.unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    (st, v)
}

fn self_signed_ca_pem(cn: &str) -> String {
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().pem()
}

/// Separate local secret display names preserve `${secret:name}` references without exposing or
/// rotating stored values, revisions, or UniFi/proxy generations; external source names stay
/// source-defined and read-only; references and delete protection cover all consumers including
/// UniFi controllers, Core proxies, SQS queues, feed providers, and lookup providers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_display_names_preserve_references_and_external_names_stay_source_defined() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    let edge = FakeEdge::registered(&c, "gateway-main").await;

    // Attach an external read-only source with a source-defined display name.
    let ext = Arc::new(ReadOnly {
        id: "vault".into(),
        ..Default::default()
    });
    ext.values
        .lock()
        .unwrap()
        .insert("ext_unifi".into(), ("ext-secret-val".into(), "ext-rev-1".into()));
    ext.display_names
        .lock()
        .unwrap()
        .insert("ext_unifi".into(), "Vault UniFi Key".into());
    c.state.config.secret_sources().add(ext);

    // 1. Create a local secret with create_only=true and a separate display name; value is never echoed back.
    let (st, meta) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred?create_only=true",
        json!({"value": "super-secret-v1", "display_name": "Shared Gateway Token"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{meta}");
    assert_eq!(meta["name"], json!("shared_cred"));
    assert_eq!(meta["display_name"], json!("Shared Gateway Token"));
    assert_eq!(meta["has_value"], json!(true));
    assert!(!meta.to_string().contains("super-secret-v1"));

    // Duplicate create_only=true must fail with 409 secret_exists without mutating the existing secret.
    let (st, dup) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred?create_only=true",
        json!({"value": "hijack-value", "display_name": "Hijacked"}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dup}");
    assert_eq!(dup["error"]["code"], "secret_exists", "{dup}");
    let val_after_dup = c
        .state
        .config
        .secret_values(vec!["shared_cred".into()])
        .await
        .unwrap();
    assert_eq!(
        val_after_dup.get("shared_cred").map(String::as_str),
        Some("super-secret-v1")
    );

    // Create a trust store with a real CA cert and verify certificate summaries.
    let ca1 = self_signed_ca_pem("Picket Test Root 1");
    let ca2 = self_signed_ca_pem("Picket Test Root 2");
    let (st, ts_out) = send(
        &c,
        Method::POST,
        "/trust-stores",
        json!({"id": "lan-ts", "name": "LAN Trust", "pem": ca1, "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ts_out}");
    let (st, ts_view) = get(&c, "/trust-stores/lan-ts").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ts_view["certificates"].as_array().unwrap().len(), 1);
    assert!(
        ts_view["certificates"][0]["subject"]
            .as_str()
            .unwrap()
            .contains("Picket Test Root 1")
    );

    // Wire the local secret + trust store across ALL consumers:
    // - UniFi controller
    let (st, ctrl1) = send(
        &c,
        Method::PUT,
        &format!("/unifi/controllers/{}", edge.id),
        json!({
            "url": "https://192.0.2.1",
            "api_key_secret": "shared_cred",
            "trust_store": "lan-ts"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ctrl1}");
    assert_eq!(ctrl1["api_key_set"], json!(true));
    let gen1 = ctrl1["generation"].as_str().unwrap().to_string();

    // - Proxy (reachable from Core & edges, HTTPS using trust store + secret)
    let (st, proxy_out) = send(
        &c,
        Method::POST,
        "/proxies",
        json!({
            "id": "egress",
            "name": "Egress Proxy",
            "protocol": "https",
            "address": "192.0.2.10:3128",
            "trust_store": "lan-ts",
            "reachable_from": {"core": true, "edges": "all"},
            "authentication": {
                "username": "picket",
                "password_secret": "${secret:shared_cred}"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{proxy_out}");

    // - SQS queue (using secret in BOTH access_key_id and secret_access_key, routed via egress)
    let (st, sqs_out) = send(
        &c,
        Method::POST,
        "/sqs-queues",
        json!({
            "id": "feed-q",
            "name": "Feed Queue",
            "queue_url": "https://sqs.eu-west-1.amazonaws.com/123456789012/lists",
            "access_key_id": "${secret:shared_cred}",
            "secret_access_key": "${secret:shared_cred}",
            "proxy": "egress"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sqs_out}");

    // - Feed provider (routed via egress, using secret in header)
    let (st, fp_out) = send(
        &c,
        Method::POST,
        "/feed-providers",
        json!({
            "id": "priv-feed",
            "name": "Private Feed",
            "module": "http",
            "enabled": false,
            "proxy": "egress",
            "config": {
                "url": "https://lists.example/list.txt",
                "headers": {"Authorization": "Bearer ${secret:shared_cred}"}
            },
            "files": [{"match": "response", "feed": {"format": "plain", "category": "security"}}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{fp_out}");

    // - Lookup provider (using secret in header + missing secret ref)
    let (st, lp_out) = send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({
            "id": "priv-lookup",
            "name": "Private Lookup",
            "module": "http_json",
            "proxy": "egress",
            "config": {
                "url": "https://api.example/check/{domain}",
                "headers": {
                    "Authorization": "Bearer ${secret:shared_cred}",
                    "X-Missing": "${secret:missing_tok}"
                },
                "verdict": {
                    "path": "$.risk",
                    "block_if": ">= 7"
                }
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{lp_out}");

    let (_, list_before) = get(&c, "/secrets").await;
    let before_entry = list_before["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "shared_cred")
        .unwrap()
        .clone();
    let rev1 = before_entry["revision"].as_str().unwrap().to_string();
    let updated1 = before_entry["updated_at"].as_str().unwrap().to_string();

    // 2. Rename the local secret WITHOUT providing a value -> preserves value, revision,
    // updated_at, and UniFi controller generation!
    let (st, renamed) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred",
        json!({"display_name": "Renamed Shared Token"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["display_name"], json!("Renamed Shared Token"));

    let (_, list_after) = get(&c, "/secrets").await;
    let after_entry = list_after["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "shared_cred")
        .unwrap()
        .clone();
    assert_eq!(after_entry["display_name"], json!("Renamed Shared Token"));
    assert_eq!(
        after_entry["revision"],
        json!(rev1),
        "rename must not rotate revision"
    );
    assert_eq!(
        after_entry["updated_at"],
        json!(updated1),
        "rename must not change updated_at"
    );
    let val = c
        .state
        .config
        .secret_values(vec!["shared_cred".into()])
        .await
        .unwrap();
    assert_eq!(
        val.get("shared_cred").map(String::as_str),
        Some("super-secret-v1")
    );
    let (_, ctrl_after_rename) = get(&c, &format!("/unifi/controllers/{}", edge.id)).await;
    assert_eq!(
        ctrl_after_rename["generation"],
        json!(gen1),
        "renaming local secret must not renew UniFi controller generation"
    );

    // 3. Rotating the value without passing display_name keeps the display name and DOES rotate
    // revision + UniFi controller generation.
    let (st, rotated) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred",
        json!({"value": "super-secret-v2"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["display_name"], json!("Renamed Shared Token"));
    let (_, ctrl_after_rotate) = get(&c, &format!("/unifi/controllers/{}", edge.id)).await;
    let gen2 = ctrl_after_rotate["generation"].as_str().unwrap().to_string();
    assert_ne!(
        gen2, gen1,
        "rotating secret value renews UniFi controller generation"
    );

    // Validation errors on PUT /secrets/{name}.
    let (st, _) = send(&c, Method::PUT, "/secrets/shared_cred", json!({})).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred",
        json!({"display_name": "bad\nname"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, _) = send(
        &c,
        Method::PUT,
        "/secrets/brand_new",
        json!({"display_name": "No Value"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Complete references across ALL consumers (including UniFi controller + SQS field names).
    let (st, refs) = get(&c, "/references?kind=secret&id=shared_cred").await;
    assert_eq!(st, StatusCode::OK, "{refs}");
    let used_by = refs["used_by"].as_array().unwrap();
    let has_ref = |kind: &str, id: &str, field: &str| {
        used_by
            .iter()
            .any(|u| u["kind"] == kind && u["id"] == id && u["field"] == field)
    };
    assert!(has_ref("edge", &edge.id, "unifi.api_key_secret"), "{refs}");
    assert!(
        has_ref("proxy", "egress", "authentication.password_secret"),
        "{refs}"
    );
    assert!(has_ref("sqs_queue", "feed-q", "access_key_id"), "{refs}");
    assert!(has_ref("sqs_queue", "feed-q", "secret_access_key"), "{refs}");
    assert!(has_ref("feed_provider", "priv-feed", "config"), "{refs}");
    assert!(has_ref("lookup_provider", "priv-lookup", "config"), "{refs}");

    // Edge's `uses` shows both the UniFi secret (with its display name) and trust store.
    let (st, edge_refs) = get(&c, &format!("/references?kind=edge&id={}", edge.id)).await;
    assert_eq!(st, StatusCode::OK, "{edge_refs}");
    let edge_uses = edge_refs["uses"].as_array().unwrap();
    assert!(
        edge_uses.iter().any(|u| u["kind"] == "secret"
            && u["id"] == "shared_cred"
            && u["name"] == "Renamed Shared Token"
            && u["exists"] == true),
        "{edge_refs}"
    );
    assert!(
        edge_uses.iter().any(|u| u["kind"] == "trust_store"
            && u["id"] == "lan-ts"
            && u["field"] == "unifi.trust_store"
            && u["exists"] == true),
        "{edge_refs}"
    );

    // Trust store references include UniFi controller and proxy; renaming trust store keeps
    // controller generation, while changing PEM renews it.
    let (st, ts_refs) = get(&c, "/references?kind=trust_store&id=lan-ts").await;
    assert_eq!(st, StatusCode::OK, "{ts_refs}");
    assert!(
        ts_refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "edge" && u["id"] == edge.id && u["field"] == "unifi.trust_store"),
        "{ts_refs}"
    );
    let (st, _) = send(
        &c,
        Method::PUT,
        "/trust-stores/lan-ts",
        json!({"name": "LAN Trust Renamed", "pem": ca1, "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, ctrl_after_ts_rename) = get(&c, &format!("/unifi/controllers/{}", edge.id)).await;
    assert_eq!(ctrl_after_ts_rename["generation"], json!(gen2));
    let (st, _) = send(
        &c,
        Method::PUT,
        "/trust-stores/lan-ts",
        json!({"name": "LAN Trust Renamed", "pem": ca2, "mozilla_roots": false}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, ctrl_after_ts_pem) = get(&c, &format!("/unifi/controllers/{}", edge.id)).await;
    assert_ne!(ctrl_after_ts_pem["generation"], json!(gen2));

    // Delete protection on secret, trust store, proxy, SQS queue while referenced.
    let r = ui(&c, Method::DELETE, "/secrets/shared_cred")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = ui(&c, Method::DELETE, "/trust-stores/lan-ts")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = ui(&c, Method::DELETE, "/proxies/egress").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // Removing reachable_from.core on a proxy used by Core consumers is rejected.
    let (st, bad_proxy) = send(
        &c,
        Method::PUT,
        "/proxies/egress",
        json!({
            "name": "Egress Proxy",
            "protocol": "https",
            "address": "192.0.2.10:3128",
            "trust_store": "lan-ts",
            "reachable_from": {"core": false, "edges": "all"},
            "authentication": {
                "username": "picket",
                "password_secret": "${secret:shared_cred}"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{bad_proxy}");
    assert!(
        bad_proxy.to_string().contains("proxy_unreachable_from"),
        "{bad_proxy}"
    );

    // 5. Missing/unlisted secret referenced by lookup provider shows up in /references with
    // exists: false on consumer, while totally unknown secret returns 404.
    let (st, missing_refs) = get(&c, "/references?kind=secret&id=missing_tok").await;
    assert_eq!(st, StatusCode::OK, "{missing_refs}");
    assert!(
        missing_refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "lookup_provider" && u["id"] == "priv-lookup"),
        "{missing_refs}"
    );
    let (st, lp_refs) = get(&c, "/references?kind=lookup_provider&id=priv-lookup").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        lp_refs["uses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "secret" && u["id"] == "missing_tok" && u["exists"] == false),
        "{lp_refs}"
    );
    let (st, _) = get(&c, "/references?kind=secret&id=totally_unused_nope").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Core-only missing secret referenced by priv-lookup is surfaced in GET /secrets with
    // confirmed absence (source: "", source_unavailable: false) even with no published gateway.
    let (st, list_with_missing) = get(&c, "/secrets").await;
    assert_eq!(st, StatusCode::OK, "{list_with_missing}");
    let missing_item = list_with_missing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "missing_tok")
        .expect("Core-only missing secret should be surfaced in GET /secrets");
    assert_eq!(missing_item["source"], json!(""));
    assert_eq!(missing_item["has_value"], json!(false));
    assert_eq!(missing_item["writable"], json!(false));
    assert_eq!(missing_item["source_unavailable"], json!(false));
    assert_eq!(missing_item["edges"], json!([]));

    // 6. External secret keeps its source-defined display name, cannot be renamed/overwritten/
    // deleted via Core, and works with UniFi controllers + /references.
    let ext_item = list_after["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "ext_unifi")
        .expect("external secret listed");
    assert_eq!(ext_item["display_name"], json!("Vault UniFi Key"));
    assert_eq!(ext_item["writable"], json!(false));
    assert_eq!(ext_item["source"], json!("vault"));

    for body in [
        json!({"display_name": "Try Local Rename"}),
        json!({"value": "hijack"}),
    ] {
        let (st, err) = send(&c, Method::PUT, "/secrets/ext_unifi", body).await;
        assert_eq!(st, StatusCode::CONFLICT, "{err}");
        assert_eq!(err["error"]["code"], "read_only_source", "{err}");
    }
    let r = ui(&c, Method::DELETE, "/secrets/ext_unifi").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    let (st, ext_ctrl) = send(
        &c,
        Method::PUT,
        &format!("/unifi/controllers/{}", edge.id),
        json!({"url": "https://192.0.2.1", "api_key_secret": "ext_unifi"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ext_ctrl}");
    assert_eq!(ext_ctrl["api_key_set"], json!(true));
    let (st, ext_refs) = get(&c, "/references?kind=secret&id=ext_unifi").await;
    assert_eq!(st, StatusCode::OK, "{ext_refs}");
    assert!(
        ext_refs["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "edge" && u["id"] == edge.id),
        "{ext_refs}"
    );
    let (_, edge_refs2) = get(&c, &format!("/references?kind=edge&id={}", edge.id)).await;
    assert!(
        edge_refs2["uses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "secret"
                && u["id"] == "ext_unifi"
                && u["name"] == "Vault UniFi Key"
                && u["exists"] == true),
        "{edge_refs2}"
    );

    // Clearing local display name back to null preserves revision.
    let (_, list_pre_clear) = get(&c, "/secrets").await;
    let rev2 = list_pre_clear["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "shared_cred")
        .unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, cleared) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred",
        json!({"display_name": null}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["display_name"], Value::Null);
    let (_, list_post_clear) = get(&c, "/secrets").await;
    let post_item = list_post_clear["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "shared_cred")
        .unwrap();
    assert_eq!(post_item["display_name"], Value::Null);
    assert_eq!(post_item["revision"], json!(rev2));

    // Optimistic concurrency via `?revision=` rejects stale revisions and deleted secrets with
    // `409 secret_changed`, while accepting the current revision.
    let (st, stale_err) = send(
        &c,
        Method::PUT,
        "/secrets/shared_cred?revision=stale-rev",
        json!({"value": "should-not-apply"}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale_err}");
    assert_eq!(stale_err["error"]["code"], "secret_changed", "{stale_err}");

    let (st, ok_rot) = send(
        &c,
        Method::PUT,
        &format!("/secrets/shared_cred?revision={rev2}"),
        json!({"value": "rotated-value-v3"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_rot}");
    let (_, list_post_rot) = get(&c, "/secrets").await;
    let rev3 = list_post_rot["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "shared_cred")
        .unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rev3, rev2);

    // Deleting a non-referenced secret and sending its prior revision refuses to recreate it.
    let (st, temp) = send(
        &c,
        Method::PUT,
        "/secrets/temp_guarded?create_only=true",
        json!({"value": "v1"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{temp}");
    let (_, list_temp) = get(&c, "/secrets").await;
    let temp_rev = list_temp["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "temp_guarded")
        .unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();
    let del = ui(&c, Method::DELETE, "/secrets/temp_guarded")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    let (st, gone_err) = send(
        &c,
        Method::PUT,
        &format!("/secrets/temp_guarded?revision={temp_rev}"),
        json!({"value": "resurrected"}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{gone_err}");
    assert_eq!(gone_err["error"]["code"], "secret_changed", "{gone_err}");
}

/// Core-only missing secrets surface in `GET /secrets` as confirmed-absent when all sources answer,
/// flip to `source_unavailable: true` when an external source fails to list, and refuse local
/// shadow creation (`503`) while external sources are unavailable without blocking rotation of
/// already-local secrets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_external_secret_source_marks_unlisted_secrets_and_blocks_shadow_creation() {
    use std::sync::atomic::Ordering;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let edge = FakeEdge::registered(&c, "gateway-ext").await;

    let ext = Arc::new(ReadOnly {
        id: "vault".into(),
        ..Default::default()
    });
    ext.values
        .lock()
        .unwrap()
        .insert("ext_key".into(), ("vault-v1".into(), "vault-rev-1".into()));
    c.state.config.secret_sources().add(ext.clone());

    // Create one local secret, one UniFi controller referencing ext_key, and one Core-only lookup
    // provider referencing missing_core_tok.
    let (st, _) = send(
        &c,
        Method::PUT,
        "/secrets/local_tok?create_only=true",
        json!({"value": "local-v1"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(
        &c,
        Method::PUT,
        &format!("/unifi/controllers/{}", edge.id),
        json!({"url": "https://192.0.2.1", "api_key_secret": "ext_key"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, lp_out) = send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({
            "id": "core-only-lp",
            "name": "Core Only LP",
            "module": "http_json",
            "config": {
                "url": "https://api.example/check/{domain}",
                "headers": {"Authorization": "Bearer ${secret:missing_core_tok}"},
                "verdict": {"path": "$.risk", "block_if": ">= 7"}
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{lp_out}");

    // While the external source is healthy: missing_core_tok is confirmed absent; ext_key is vault.
    let (st, healthy_list) = get(&c, "/secrets").await;
    assert_eq!(st, StatusCode::OK, "{healthy_list}");
    let items = healthy_list["items"].as_array().unwrap();
    let missing = items.iter().find(|s| s["name"] == "missing_core_tok").unwrap();
    assert_eq!(missing["source"], json!(""));
    assert_eq!(missing["source_unavailable"], json!(false));
    let ext_row = items.iter().find(|s| s["name"] == "ext_key").unwrap();
    assert_eq!(ext_row["source"], json!("vault"));
    assert_eq!(ext_row["source_unavailable"], json!(false));

    // Take the external source down: unlisted secrets become source_unavailable: true, creating
    // them locally returns 503, and rotating an existing local secret still succeeds.
    ext.fail.store(true, Ordering::SeqCst);
    let (st, degraded_list) = get(&c, "/secrets").await;
    assert_eq!(st, StatusCode::OK, "{degraded_list}");
    let degraded = degraded_list["items"].as_array().unwrap();
    for name in ["ext_key", "missing_core_tok"] {
        let row = degraded.iter().find(|s| s["name"] == name).unwrap();
        assert_eq!(row["source"], json!(""), "{name}: {row}");
        assert_eq!(row["source_unavailable"], json!(true), "{name}: {row}");
        let (put_st, put_err) = send(
            &c,
            Method::PUT,
            &format!("/secrets/{name}?create_only=true"),
            json!({"value": "shadow-attempt"}),
        )
        .await;
        assert_eq!(put_st, StatusCode::SERVICE_UNAVAILABLE, "{name}: {put_err}");
        let (del_st, del_err) = send(&c, Method::DELETE, &format!("/secrets/{name}"), Value::Null).await;
        assert_eq!(
            del_st,
            StatusCode::SERVICE_UNAVAILABLE,
            "DELETE {name}: {del_err}"
        );
    }
    let (rot_st, rot_body) = send(
        &c,
        Method::PUT,
        "/secrets/local_tok",
        json!({"value": "local-v2"}),
    )
    .await;
    assert_eq!(rot_st, StatusCode::OK, "{rot_body}");

    // Bring the external source back: ext_key resumes vault, missing_core_tok is confirmed absent
    // and can be created locally with create_only=true.
    ext.fail.store(false, Ordering::SeqCst);
    let (st, recovered_list) = get(&c, "/secrets").await;
    assert_eq!(st, StatusCode::OK, "{recovered_list}");
    let rec = recovered_list["items"].as_array().unwrap();
    assert_eq!(
        rec.iter().find(|s| s["name"] == "ext_key").unwrap()["source"],
        json!("vault")
    );
    assert_eq!(
        rec.iter().find(|s| s["name"] == "missing_core_tok").unwrap()["source_unavailable"],
        json!(false)
    );
    let (create_st, created) = send(
        &c,
        Method::PUT,
        "/secrets/missing_core_tok?create_only=true",
        json!({"value": "newly-created"}),
    )
    .await;
    assert_eq!(create_st, StatusCode::OK, "{created}");
    assert_eq!(created["has_value"], json!(true));
}

/// `GET /identity` reports the running enrolment (`edge_api`) and downloads URLs derived from
/// Core; `metrics.port` is validated only when `metrics.enabled` is true.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_reports_enrolment_address_and_metrics_port_only_validated_when_enabled() {
    let c = common::start_core(Some(json!({
        "web": {"tls": "off"},
        "edge_api": {"bind": "127.0.0.1"}
    })))
    .await;
    let (st, id) = get(&c, "/identity").await;
    assert_eq!(st, StatusCode::OK, "{id}");
    assert_eq!(id["fingerprint"], json!(c.info.fingerprint));
    assert_eq!(
        id["services"]["edge_api"],
        json!(format!("https://127.0.0.1:{}", c.info.edge.port())),
        "{id}"
    );
    // Wildcard edge_api bind never advertises a hostname, loopback, or IPv6 address on an
    // IPv4-only listener; it uses a routable IP Host or `web.addresses`, else null.
    let c_wild = common::start_core(Some(json!({
        "web": {"tls": "off", "names": ["picket.home.arpa"]},
        "edge_api": {"bind": null}
    })))
    .await;
    let (st, lo_id) = get(&c_wild, "/identity").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        lo_id["services"]["edge_api"],
        Value::Null,
        "wildcard edge_api accessed via loopback with no web.addresses must not emit 127.0.0.1: {lo_id}"
    );
    let host_r = ui(&c_wild, Method::GET, "/identity")
        .header(
            reqwest::header::HOST,
            format!("picket.home.arpa:{}", c_wild.info.web.admin.port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(host_r.status(), StatusCode::OK);
    let host_id: Value = host_r.json().await.unwrap();
    assert_eq!(
        host_id["services"]["edge_api"],
        Value::Null,
        "wildcard edge_api accessed by hostname with no web.addresses must not emit a hostname: {host_id}"
    );
    let (st, _) = send(
        &c_wild,
        Method::PUT,
        "/settings",
        json!({"web": {"addresses": ["2001:db8::1"]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v6_r = ui(&c_wild, Method::GET, "/identity")
        .header(
            reqwest::header::HOST,
            format!("[2001:db8::1]:{}", c_wild.info.web.admin.port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(v6_r.status(), StatusCode::OK);
    let v6_id: Value = v6_r.json().await.unwrap();
    let expected_v6 = c_wild
        .info
        .edge
        .is_ipv6()
        .then(|| format!("https://[2001:db8::1]:{}", c_wild.info.edge.port()));
    assert_eq!(
        v6_id["services"]["edge_api"],
        json!(expected_v6),
        "IPv6 Host matches dual-stack wildcard bind and is omitted on IPv4-only bind: {v6_id}"
    );
    let (st, _) = send(
        &c_wild,
        Method::PUT,
        "/settings",
        json!({"web": {"addresses": ["192.0.2.44"]}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let host_r2 = ui(&c_wild, Method::GET, "/identity")
        .header(
            reqwest::header::HOST,
            format!("picket.home.arpa:{}", c_wild.info.web.admin.port()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(host_r2.status(), StatusCode::OK);
    let host_id2: Value = host_r2.json().await.unwrap();
    assert_eq!(
        host_id2["services"]["edge_api"],
        json!(format!("https://192.0.2.44:{}", c_wild.info.edge.port())),
        "{host_id2}"
    );

    assert_eq!(
        id["services"]["downloads"],
        json!(format!("http://127.0.0.1:{}", c.info.web.downloads.port())),
        "{id}"
    );
    assert_eq!(id["services"]["root"], id["services"]["downloads"]);
    assert_eq!(id["services"]["metrics"], Value::Null);

    let (st, initial_settings) = get(&c, "/settings").await;
    assert_eq!(st, StatusCode::OK, "{initial_settings}");
    let web_port = initial_settings["settings"]["web"]["port"].as_u64().unwrap();

    // Metrics disabled: colliding with web.port or setting port 0 is allowed.
    let (st, body) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"port": web_port}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = send(&c, Method::PUT, "/settings", json!({"metrics": {"port": 0}})).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Enabling metrics with port 0 or web.port is rejected; distinct port succeeds.
    let (st, body) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"enabled": true}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (st, body) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"enabled": true, "port": web_port}}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let (st, body) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"metrics": {"enabled": true, "port": 19464}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["metrics"]["enabled"], json!(true));
    assert_eq!(body["settings"]["metrics"]["port"], json!(19464));
}

/// Binding a configured Core port that is already in use stops startup cleanly before serving
/// requests, and `picket-core reset-listeners` recovers the instance so it starts and answers
/// requests again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_bind_failure_stops_startup_and_reset_listeners_recovers() {
    let (dir, init, _, _) = common::init_dir();

    // Reserve an occupied port on 127.0.0.1 and configure web.port + distinct other ports on
    // loopback so non-occupied ports don't collide with anything on the host.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = occupied.local_addr().unwrap().port();
    let mut dl_port = common::free_port();
    while dl_port == busy_port {
        dl_port = common::free_port();
    }
    let mut edge_port = common::free_port();
    while edge_port == busy_port || edge_port == dl_port {
        edge_port = common::free_port();
    }

    common::set_settings(
        dir.path(),
        json!({
            "web": {"tls": "off", "bind": "127.0.0.1", "port": busy_port},
            "downloads": {"bind": "127.0.0.1", "port": dl_port},
            "edge_api": {"bind": "127.0.0.1", "port": edge_port}
        }),
    );

    // Startup with any_port = false must fail cleanly because busy_port is held.
    let failed = picket_core::run::start_with(
        dir.path(),
        tokio_util::sync::CancellationToken::new(),
        picket_core::run::StartOptions {
            any_port: false,
            disk_watch: false,
            ..Default::default()
        },
    )
    .await;
    assert!(failed.is_err(), "binding an occupied web.port must fail startup");
    let err = failed.err().unwrap().to_string();
    assert!(
        err.contains("web ports") || err.contains("administration port"),
        "bind failure explains the failing port: {err}"
    );
    drop(occupied);

    // An occupied edge_api.port also stops startup cleanly before serving HTTP.
    let occupied_edge = std::net::TcpListener::bind(("127.0.0.1", edge_port)).unwrap();
    let failed_edge = picket_core::run::start_with(
        dir.path(),
        tokio_util::sync::CancellationToken::new(),
        picket_core::run::StartOptions {
            any_port: false,
            disk_watch: false,
            ..Default::default()
        },
    )
    .await;
    assert!(
        failed_edge.is_err(),
        "binding an occupied edge_api.port must fail startup"
    );
    let edge_err = failed_edge.err().unwrap().to_string();
    assert!(
        edge_err.contains("edge port"),
        "bind failure explains the edge port: {edge_err}"
    );
    drop(occupied_edge);

    // Recover with `picket-core reset-listeners` (clears web.port/web.bind back to defaults),
    // then start with any_port = true and confirm the API answers and serves enrolment URL.
    let out = common::run_bin(&["reset-listeners", "--data-dir", dir.path().to_str().unwrap()]);
    assert!(
        out.status.success(),
        "reset-listeners failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let recovered = common::start_core_in(dir, init, Default::default()).await;
    let r = common::client()
        .get(format!("{}/api/ui/v1/identity", recovered.base("https")))
        .header("cookie", recovered.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let id: Value = r.json().await.unwrap();
    assert!(
        id["fingerprint"]
            .as_str()
            .is_some_and(|f| f.starts_with("SHA256:")),
        "{id}"
    );
    assert!(
        id["services"]["downloads"]
            .as_str()
            .is_some_and(|u| u.starts_with("https://")),
        "{id}"
    );
}
