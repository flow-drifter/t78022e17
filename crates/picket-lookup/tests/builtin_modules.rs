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
                                   "rules": [{"id": "00000000000000000000000000000001", "when": {field: ["${secret:s}"]}, "verdict": "block"}]}),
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
                   "rules": [{"id": "00000000000000000000000000000001", "when": {"answers_in": ["${secret:s}"]}, "verdict": "block"}]}),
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
        call: picket_lookup::Call::OnMiss,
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

/// 5xx opens the circuit breaker after `failures`, 429 pauses immediately, repeated 403 refusals
/// enter automatic backoff and recover on probe, and 401 is tracked separately as invalid
/// credentials while keeping cached verdicts usable.
#[tokio::test(start_paused = true)]
async fn which_statuses_count_against_health() {
    use picket_api::session::LookupClientState;
    use std::sync::atomic::{AtomicU16, Ordering};

    // 403: Refused; reaching `breaker.failures` (5) pauses with single-probe recovery.
    let status = Arc::new(AtomicU16::new(403));
    let st = status.clone();
    let http = MockHttp::new(move |_| {
        let code = st.load(Ordering::SeqCst);
        if code == 200 { ok(200, HIGH) } else { ok(code, "") }
    });
    let c = client(http.clone(), no_cache());
    for i in 0..5 {
        let r = sync(&c, &format!("n{i}.example")).await;
        assert!(
            matches!(
                r,
                SyncResult::Error {
                    kind: ErrorKind::Refused,
                    ..
                }
            ),
            "{r:?}"
        );
    }
    assert_eq!(c.state().0, LookupClientState::Refused);
    assert_eq!(c.metrics().breaker_open, 0);
    assert_eq!(c.metrics().refused, 5);
    assert_eq!(
        sync(&c, "paused.example").await,
        SyncResult::Rejected { paused: true }
    );
    assert_eq!(http.sent().len(), 5, "paused refuses without calling upstream");
    // Advance past pause: single probe succeeds and restores Active.
    status.store(200, Ordering::SeqCst);
    tokio::time::advance(picket_lookup::client::FIRST_PAUSE * 2).await;
    assert!(matches!(
        sync(&c, "probe.example").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            ..
        }
    ));
    assert_eq!(c.state().0, LookupClientState::Active);

    // 401: InvalidCredentials, distinct from rate limiting / breaker; cached verdicts stay usable
    // and updating the secret clears the gate immediately.
    let status = Arc::new(AtomicU16::new(200));
    let st = status.clone();
    let http = MockHttp::new(move |_| {
        let code = st.load(Ordering::SeqCst);
        if code == 200 { ok(200, HIGH) } else { ok(code, "") }
    });
    let c = client(http.clone(), LookupSettings::default());
    assert!(matches!(
        sync(&c, "cached.example").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            ..
        }
    ));
    status.store(401, Ordering::SeqCst);
    assert!(matches!(
        sync(&c, "uncached.example").await,
        SyncResult::Error {
            kind: ErrorKind::InvalidCredentials,
            ..
        }
    ));
    assert_eq!(c.state().0, LookupClientState::InvalidCredentials);
    assert_eq!(c.metrics().auth_errors, 1);
    assert_eq!(c.metrics().rejected, 0);
    assert_eq!(c.metrics().breaker_open, 0);
    // Cached verdict remains available while credentials are invalid.
    assert!(matches!(
        sync(&c, "cached.example").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            ..
        }
    ));
    // Updating the secret clears invalid_credentials immediately.
    status.store(200, Ordering::SeqCst);
    let rotated = BTreeMap::from([("key".to_owned(), "rotated-token".to_owned())]);
    c.update(
        ProviderSpec {
            id: "am-rt".into(),
            module: "http_json".into(),
            config: spec_cfg(),
            generation: "3f9a0c17d2e84b65".into(),
            settings: LookupSettings::default(),
            trust_store: None,
            mozilla_roots: false,
            proxy: None,
            dns_group: None,
        },
        &rotated,
    );
    assert_eq!(c.state().0, LookupClientState::Active);
    assert!(matches!(
        sync(&c, "after-rotate.example").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Block { .. },
            ..
        }
    ));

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
    assert_eq!(c.state().0, LookupClientState::BreakerOpen);
    assert_eq!(sync(&c, "n9.example").await, SyncResult::BreakerOpen);
    assert_eq!(http.sent().len(), 5);

    // 429: a rejection, then the provider is paused: no call while paused.
    let http = MockHttp::new(|_| Ok(MockHttp::response(429, &[("retry-after", "30")], b"")));
    let c = client(http.clone(), no_cache());
    assert_eq!(
        sync(&c, "a.example").await,
        SyncResult::Rejected { paused: false }
    );
    assert_eq!(c.state().0, LookupClientState::RateLimited);
    assert_eq!(sync(&c, "b.example").await, SyncResult::Rejected { paused: true });
    assert_eq!(http.sent().len(), 1);
    let m = c.metrics();
    assert_eq!((m.rejected, m.paused, m.breaker_open), (1, 1, 0));
}

/// Repeated unmatched DNS REFUSED enters Refused backoff and probes to recover, whereas an
/// intentional rule matching REFUSED produces normal verdicts without pausing.
#[tokio::test(start_paused = true)]
async fn dns_unmatched_refused_backs_off_but_matching_rule_never_pauses() {
    use picket_api::session::LookupClientState;
    use std::sync::atomic::{AtomicU8, Ordering};

    // Minimal DNS response builder (echoes ID and question, sets rcode in byte 3).
    fn dns_reply(query: &[u8], rcode: u8) -> Vec<u8> {
        let mut i = 12;
        while i < query.len() && query[i] != 0 {
            i += 1 + usize::from(query[i]);
        }
        let qend = (i + 5).min(query.len());
        let mut resp = Vec::with_capacity(qend);
        resp.extend_from_slice(&query[..2]);
        resp.extend_from_slice(&[0x81, 0x80 | (rcode & 0x0f)]);
        resp.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        resp.extend_from_slice(&query[12..qend]);
        resp
    }

    let rcode = Arc::new(AtomicU8::new(5)); // REFUSED
    let rc = rcode.clone();
    let dns = MockDns::new(move |_, q| Ok(dns_reply(q, rc.load(Ordering::SeqCst))));
    let conns = connections(MockHttp::new(|_| ok(500, "")), dns.clone());
    let factory: ConnectionFactory = Arc::new(move |_: &ProviderSpec| conns.clone());
    let mut settings = no_cache();
    settings.breaker.failures = 3;

    // Without a matching REFUSED rule: 3 refusals pause the client, then probe recovers on NOERROR.
    let c = LookupClient::new(
        ProviderSpec {
            id: "dns-ref".into(),
            module: "dns".into(),
            config: json!({"transport": "tcp", "servers": [{"ip": "192.0.2.53"}], "rules": []}),
            generation: "3f9a0c17d2e84b65".into(),
            settings: settings.clone(),
            trust_store: None,
            mozilla_roots: false,
            proxy: None,
            dns_group: None,
        },
        &BTreeMap::new(),
        ClientOptions::new(Role::Edge, builtin(), factory.clone()),
    );
    for i in 0..3 {
        assert!(matches!(
            sync(&c, &format!("ref{i}.example")).await,
            SyncResult::Error {
                kind: ErrorKind::Refused,
                ..
            }
        ));
    }
    assert_eq!(c.state().0, LookupClientState::Refused);
    assert_eq!(
        sync(&c, "blocked-by-pause.example").await,
        SyncResult::Rejected { paused: true }
    );
    assert_eq!(dns.sent().len(), 3);
    rcode.store(0, Ordering::SeqCst);
    tokio::time::advance(picket_lookup::client::FIRST_PAUSE * 2).await;
    assert!(matches!(
        sync(&c, "recover.example").await,
        SyncResult::Verdict {
            verdict: StoredVerdict::Clean,
            ..
        }
    ));
    assert_eq!(c.state().0, LookupClientState::Active);

    // With an explicit rule matching REFUSED -> Block: never pauses even after 6 blocks.
    rcode.store(5, Ordering::SeqCst);
    let c_rule = LookupClient::new(
        ProviderSpec {
            id: "dns-rule".into(),
            module: "dns".into(),
            config: json!({
                "transport": "tcp",
                "servers": [{"ip": "192.0.2.53"}],
                "rules": [{
                    "id": "00000000000000000000000000000099",
                    "reason": "Provider policy block",
                    "when": {"rcode": ["REFUSED"]},
                    "verdict": "block"
                }]
            }),
            generation: "3f9a0c17d2e84b65".into(),
            settings,
            trust_store: None,
            mozilla_roots: false,
            proxy: None,
            dns_group: None,
        },
        &BTreeMap::new(),
        ClientOptions::new(Role::Edge, builtin(), factory),
    );
    for i in 0..6 {
        assert!(matches!(
            sync(&c_rule, &format!("blk{i}.example")).await,
            SyncResult::Verdict {
                verdict: StoredVerdict::Block { score: None, .. },
                ..
            }
        ));
    }
    assert_eq!(c_rule.state().0, LookupClientState::Active);
    assert_eq!(c_rule.metrics().refused, 0);
    assert_eq!(c_rule.metrics().rejected, 0);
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

#[tokio::test]
async fn http_json_self_test_works_with_secret_in_url_host_and_rejects_secret_in_self_test() {
    let http = MockHttp::new(|_| ok(200, r#"{"score": 9}"#));
    let secrets = BTreeMap::from([("tenant".to_owned(), "acme".to_owned())]);
    let make = |self_test_name: &str| {
        LookupClient::new(
            ProviderSpec {
                id: "http-st".into(),
                module: "http_json".into(),
                config: json!({
                    "url": "https://${secret:tenant}.api.example/{domain}",
                    "verdict": {"path": "$.score", "block_if": ">= 7"},
                    "self_test": {"name": self_test_name, "expect": "block", "cron": "0 * * * *"},
                }),
                generation: "3f9a0c17d2e84b65".into(),
                settings: LookupSettings::default(),
                trust_store: None,
                mozilla_roots: false,
                proxy: None,
                dns_group: None,
            },
            &secrets,
            ClientOptions::new(
                Role::Core,
                builtin(),
                Arc::new({
                    let h = http.clone();
                    move |_| {
                        connections(
                            h.clone(),
                            MockDns::new(|_, _| Err(DnsClientError::Transport("unused".into()))),
                        )
                    }
                }),
            ),
        )
    };
    let ok_client = make("probe.example");
    let run = ok_client
        .run_self_test()
        .await
        .expect("secret in URL host must still run self_test");
    assert_eq!(run.test.name, "probe.example");
    assert!(
        matches!(run.result, picket_lookup::SelfTestResult::Pass { .. }),
        "{:?}",
        run.result
    );
    assert!(
        http.sent()
            .iter()
            .any(|r| r.url.host_str() == Some("acme.api.example")),
        "resolved secret host used for HTTP request"
    );

    let bad_client = make("${secret:tenant}.example");
    assert!(
        bad_client.run_self_test().await.is_none(),
        "secret reference inside self_test metadata must never run or leak"
    );
}
