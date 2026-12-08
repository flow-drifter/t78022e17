//! The built-in lookup modules through the [`LookupClient`]: secrets resolved before a call and
//! redacted from what comes back, and which `http_json` statuses count against health.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test code: a failed unwrap or expect is the test's report"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use picket_api::edge_config::LookupSettings;
use picket_lookup::client::{
    AsyncOptions, AsyncResult, ClientOptions, ErrorKind, LookupClient, ProviderSpec, Role, SyncRequest,
    SyncResult,
};
use picket_lookup::{ConnectionFactory, Connections, HttpError, HttpResponse, Registry, StoredVerdict};
use picket_provider_sdk::lookup::DnsClientError;
use picket_provider_sdk::testkit::{MockDns, MockHttp, connections};
use serde_json::{Value, json};
use tokio::time::Instant;

/// The built-in modules, as core and the edge register them.
fn builtin() -> Arc<Registry> {
    let mut r = Registry::empty();
    r.register_typed::<picket_lookup_dns::Module, picket_lookup_dns::Config>(picket_lookup_dns::ID)
        .unwrap();
    r.register_typed::<picket_lookup_http_json::Module, picket_lookup_http_json::Config>(
        picket_lookup_http_json::ID,
    )
    .unwrap();
    Arc::new(r)
}

/// A high-risk answer (`risk_score` 8.5).
const HIGH: &str = r#"{"domain": "bad.example.org", "risk_score": 8.5}"#;

fn ok(status: u16, body: &str) -> Result<HttpResponse, HttpError> {
    Ok(MockHttp::response(status, &[], body.as_bytes()))
}

fn spec_cfg() -> Value {
    json!({"method": "GET", "url": "https://api.example.net/v1/domain/{domain}",
           "headers": {"Authorization": "Bearer ${secret:key}"},
           "verdict": {"path": "$.risk_score", "block_if": ">= 7.0", "clean_if": "< 4.0"}})
}

/// Each built-in registers under its own id with an object schema, and its configs are checked
/// with placeholders for their secrets.
#[test]
fn builtins_register_and_validate() {
    let r = builtin();
    assert_eq!(r.ids().collect::<Vec<_>>(), ["dns", "http_json"]);
    for id in r.ids() {
        let m = r.get(id).unwrap();
        assert_eq!(m.id(), id);
        assert!(m.config_schema().as_object().is_some(), "{id}");
    }
    let cfg = json!({
        "url": "https://api.example.net/v1/domain/{domain}?key=${secret:k}",
        "headers": {"Authorization": "Bearer ${secret:am_rt}"},
        "verdict": {"path": "$.risk_score", "block_if": ">= 7.0", "clean_if": "< 4.0"}
    });
    r.validate_config("http_json", &cfg).unwrap();
    let bad = json!({"url": "https://x/{domain}", "verdict": {"path": "x"}});
    assert!(matches!(
        r.validate_config("http_json", &bad),
        Err(picket_lookup::ConfigError::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// dns

/// README §2 Secrets: a config error never shows part of a secret: a value isn't cut before
/// redaction, and quoted values are redacted in their escaped form.
#[tokio::test]
async fn config_errors_never_show_part_of_a_secret() {
    let long = "L".repeat(40) + &"z".repeat(60);
    for (value, prefix) in [
        (long.as_str(), "LLLLLLLLLLLLLLLLLLLL"),
        ("ab\"cd\\ef..x", "ab\\\"cd"),
    ] {
        for field in ["answers_in", "cname_suffix"] {
            let secrets = std::collections::BTreeMap::from([("s".to_owned(), value.to_owned())]);
            let client = LookupClient::new(
                ProviderSpec {
                    id: "q9".into(),
                    module: "dns".into(),
                    config: json!({"transport": "tcp", "servers": [{"ip": "192.0.2.1"}],
                                   "rules": [{"id": "r", "when": {field: ["${secret:s}"]}, "verdict": "block"}]}),
                    generation: "3f9a0c17d2e84b65".into(),
                    settings: Default::default(),
                    trust_store: None,
                    mozilla_roots: false,
                    proxy: None,
                    dns_group: None,
                },
                &secrets,
                ClientOptions::new(
                    Role::Core,
                    builtin(),
                    Arc::new(|_: &ProviderSpec| Connections::none()),
                ),
            );
            match client
                .lookup_async("x.example", AsyncOptions::default())
                .await
                .result
            {
                AsyncResult::Error { message, .. } => {
                    assert!(message.contains(field), "{message}");
                    assert!(!message.contains(prefix), "{field}: {message}");
                    assert!(
                        !message.contains("LLLL") && !message.contains("cd"),
                        "{field}: {message}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// Review round 2, CR7: errors quote a value as resolved, never transformed. A secret with its own
/// surrounding spaces is quoted whole (and redacted), not trimmed into a form the redactor doesn't
/// know; a cron expression's error doesn't quote croner's upper-cased field of it.
#[tokio::test]
async fn config_errors_quote_values_untransformed() {
    let cases = [
        (
            "  verySecretValue123  ",
            json!({"transport": "tcp", "servers": [{"ip": "192.0.2.1"}],
                   "rules": [{"id": "r", "when": {"answers_in": ["${secret:s}"]}, "verdict": "block"}]}),
            "answers_in",
            "verysecretvalue",
        ),
        (
            "* * * * qwertyuiop",
            json!({"transport": "tcp", "servers": [{"ip": "192.0.2.1"}],
                   "self_test": {"name": "test.example", "expect": "block", "cron": "${secret:s}"}}),
            "self_test.cron",
            "qwerty",
        ),
    ];
    for (value, config, field, part) in cases {
        let secrets = std::collections::BTreeMap::from([("s".to_owned(), value.to_owned())]);
        let client = LookupClient::new(
            ProviderSpec {
                id: "q9".into(),
                module: "dns".into(),
                config,
                generation: "3f9a0c17d2e84b65".into(),
                settings: Default::default(),
                trust_store: None,
                mozilla_roots: false,
                proxy: None,
                dns_group: None,
            },
            &secrets,
            ClientOptions::new(
                Role::Core,
                builtin(),
                Arc::new(|_: &ProviderSpec| Connections::none()),
            ),
        );
        match client
            .lookup_async("x.example", AsyncOptions::default())
            .await
            .result
        {
            AsyncResult::Error { message, .. } => {
                assert!(message.contains(field), "{message}");
                assert!(!message.to_ascii_lowercase().contains(part), "{field}: {message}");
            }
            other => panic!("{other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// http_json

fn client(http: Arc<MockHttp>, settings: LookupSettings) -> LookupClient {
    let conns = connections(http, MockDns::new(|_, _| Err(DnsClientError::Timeout)));
    let factory: ConnectionFactory = Arc::new(move |_: &ProviderSpec| -> Connections { conns.clone() });
    let secrets = BTreeMap::from([("key".to_owned(), "s3cr3t-token".to_owned())]);
    LookupClient::new(
        ProviderSpec {
            id: "am-rt".into(),
            module: "http_json".into(),
            config: spec_cfg(),
            generation: "3f9a0c17d2e84b65".into(),
            settings,
            trust_store: None,
            mozilla_roots: false,
            proxy: None,
            dns_group: None,
        },
        &secrets,
        ClientOptions::new(Role::Edge, builtin(), factory),
    )
}

async fn sync(c: &LookupClient, name: &str) -> SyncResult {
    c.lookup_sync(SyncRequest {
        name,
        deadline: Instant::now() + Duration::from_secs(5),
        call: true,
        tag: None,
    })
    .await
    .result
}

fn no_cache() -> LookupSettings {
    let mut s = LookupSettings::default();
    s.cache.block_ttl_s = 0;
    s.cache.clean_ttl_s = 0;
    s.cache.unknown_ttl_s = 0;
    s.cache.error_ttl_s = 0;
    s
}

/// The header's `${secret:key}` is resolved before the call.
#[tokio::test]
async fn secrets_resolved_before_the_call() {
    let http = MockHttp::new(|_| ok(200, HIGH));
    let c = client(http.clone(), no_cache());
    assert!(matches!(
        sync(&c, "bad.example.org").await,
        SyncResult::Verdict { .. }
    ));
    let sent = http.sent();
    assert_eq!(sent[0].headers["authorization"], "Bearer s3cr3t-token");
}

/// A transport error quoting the request (as some clients do) reaches no one with the secret.
#[tokio::test]
async fn secret_values_redacted_from_errors() {
    let http = MockHttp::new(|req| {
        Err(HttpError::Transport(format!(
            "error sending {} with {:?}",
            req.url,
            req.headers.get("authorization")
        )))
    });
    let c = client(http, no_cache());
    match sync(&c, "bad.example.org").await {
        SyncResult::Error { message, .. } => {
            assert!(!message.contains("s3cr3t-token"), "{message}");
            assert!(message.contains("${secret:key}"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

/// build-and-test.md §5 "Lookup sharing": 5xx counts against health (the breaker opens after
/// `failures`), other statuses don't, and 429 pauses the provider.
#[tokio::test(start_paused = true)]
async fn which_statuses_count_against_health() {
    // 403 five times: Other, the breaker stays closed.
    let c = client(MockHttp::new(|_| ok(403, "")), no_cache());
    for i in 0..6 {
        let r = sync(&c, &format!("n{i}.example")).await;
        assert!(
            matches!(
                r,
                SyncResult::Error {
                    kind: ErrorKind::Other,
                    ..
                }
            ),
            "{r:?}"
        );
    }
    assert_eq!(c.metrics().breaker_open, 0);
    assert_eq!(c.metrics().errors, 6);

    // 503 five times: Failed, the breaker opens and the next lookup makes no call.
    let http = MockHttp::new(|_| ok(503, ""));
    let c = client(http.clone(), no_cache());
    for i in 0..5 {
        let r = sync(&c, &format!("n{i}.example")).await;
        assert!(
            matches!(
                r,
                SyncResult::Error {
                    kind: ErrorKind::Failed,
                    ..
                }
            ),
            "{r:?}"
        );
    }
    assert_eq!(c.metrics().breaker_open, 1);
    assert_eq!(sync(&c, "n9.example").await, SyncResult::BreakerOpen);
    assert_eq!(http.sent().len(), 5);

    // 429: a rejection, then the provider is paused: no call while paused.
    let http = MockHttp::new(|_| Ok(MockHttp::response(429, &[("retry-after", "30")], b"")));
    let c = client(http.clone(), no_cache());
    assert_eq!(
        sync(&c, "a.example").await,
        SyncResult::Rejected { paused: false }
    );
    assert_eq!(sync(&c, "b.example").await, SyncResult::Rejected { paused: true });
    assert_eq!(http.sent().len(), 1);
    let m = c.metrics();
    assert_eq!((m.rejected, m.paused, m.breaker_open), (1, 1, 0));
}

#[tokio::test]
async fn not_found_is_unknown_and_cached_briefly() {
    let http = MockHttp::new(|_| ok(404, ""));
    let c = client(http.clone(), LookupSettings::default());
    for _ in 0..3 {
        assert!(matches!(
            sync(&c, "new.example").await,
            SyncResult::Verdict {
                verdict: StoredVerdict::Unknown,
                ..
            }
        ));
    }
    assert_eq!(http.sent().len(), 1, "unknown_ttl_s 60 keeps it");
}
