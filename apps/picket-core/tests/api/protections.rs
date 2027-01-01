//! The "UI API protections" suite (build-and-test.md §5): a session on every path that needs one
//! and on none that doesn't; the first password, its file and its change; the failed-sign-in
//! limit; each mandatory protection of the UI and its WebSocket (core.md §12, api.md §7). The
//! session lifecycle itself is in `sessions`.

use crate::common;

use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

/// A GET over the core's scheme, with `cookie` as its `Cookie` header ([`Core::cookie`]).
async fn get(c: &Core, path: &str, cookie: Option<&str>) -> reqwest::Response {
    let mut r = client().get(format!("{}{path}", c.base(scheme(c))));
    if let Some(cookie) = cookie {
        r = r.header("cookie", cookie);
    }
    r.send().await.unwrap()
}

/// A GET on the downloads port over the core's scheme.
async fn download(c: &Core, path: &str) -> reqwest::Response {
    client()
        .get(format!("{}{path}", c.downloads(scheme(c))))
        .send()
        .await
        .unwrap()
}

/// The `error.code` of a JSON error response.
async fn code(r: reqwest::Response) -> String {
    let v: Value = r.json().await.unwrap();
    v["error"]["code"].as_str().unwrap_or_default().to_string()
}

fn scheme(c: &Core) -> &'static str {
    if c.state.settings().web.tls == picket_core::settings::WebTls::Off {
        "http"
    } else {
        "https"
    }
}

/// A mutating request with the UI header and a JSON body.
fn ui(c: &Core, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
    client()
        .request(method, format!("{}{path}", c.base(scheme(c))))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_where_needed_and_nowhere_else() {
    // #142: the UI API (its WebSocket included) needs a session; the UI's assets don't (they
    // hold no data, and the page shows its sign-in form on a 401), nor do the open paths. No
    // response asks the browser for Basic credentials.
    let c = start_core(None).await; // managed TLS
    let pw = c.cookie();
    for path in [
        "/api/ui/v1/identity",
        "/api/ui/v1/profiles",
        "/api/ui/v1/openapi.json",
        "/api/ui/v1/events",
        "/api/ui/v1/session",
        "/api/ui/v1/no-such-endpoint",
        "/api/ui/v1",
    ] {
        let r = get(&c, path, None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert!(r.headers().get("set-cookie").is_none(), "{path}");
        assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP, "{path}");
        assert_eq!(code(r).await, "unauthenticated", "{path}");
    }
    for path in ["/", "/index.html", "/some/ui/route"] {
        let r = get(&c, path, None).await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP, "{path}");
    }
    let r = get(&c, "/api/ui/v1/identity", Some(&pw)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let id: Value = r.json().await.unwrap();
    assert_eq!(id["fingerprint"], c.init.fingerprint);
    // Basic credentials are no way in.
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base("https")))
        .basic_auth("admin", Some(&c.init.password))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Open paths: no session asked.
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let ca = download(&c, "/lanca/ca.crt").await;
    assert_eq!(ca.status(), StatusCode::OK);
    assert_eq!(ca.headers().get("content-security-policy").unwrap(), CSP);
    assert_eq!(
        ca.bytes().await.unwrap().as_ref(),
        c.state.lanca.load().cert_der.as_slice()
    );
    assert_eq!(download(&c, "/lanca/ca.pem").await.status(), StatusCode::OK);
    // A bundle no config has: core builds its own lists in the background from start, so
    // block-common may already be served (200) or not yet (404). Either way, no session is asked.
    assert_eq!(
        download(&c, "/lists/no-such-bundle.txt").await.status(),
        StatusCode::NOT_FOUND
    );
    let lists = download(&c, "/lists/block-common.txt").await;
    assert!(
        matches!(lists.status(), StatusCode::OK | StatusCode::NOT_FOUND),
        "{}",
        lists.status()
    );
    assert!(lists.headers().get("www-authenticate").is_none());
    assert_eq!(
        download(&c, "/browser-extension/picket-brave.zip").await.status(),
        StatusCode::NOT_FOUND
    );
    // The metrics export is off: no port listens for it, and no other port answers it.
    assert_eq!(c.info.web.metrics, None);
    let m = get(&c, "/metrics", None).await;
    assert_eq!(m.status(), StatusCode::NOT_FOUND);
    assert_eq!(m.headers().get("content-security-policy").unwrap(), CSP);
    // The OpenAPI document is 3.1.
    let doc: Value = get(&c, "/api/ui/v1/openapi.json", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    // The managed certificate comes from the LAN CA.
    assert_eq!(picket_core::web::web_cert_names(&c.state), ["picket.home.arpa"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn open_paths_serve_only_their_own_resources() {
    // /lists/*, the LAN CA root and the extension downloads need no session, so nothing else
    // may answer under them on the downloads port: never the UI document.
    let c = start_core(plain()).await;
    for path in [
        "/lists",
        "/lanca/anything",
        "/lanca/settings",
        "/lanca/",
        "/browser-extension/x/y",
    ] {
        let r = download(&c, path).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        let body = r.text().await.unwrap();
        assert!(!body.contains("<html"), "{path}: {body}");
    }
    assert_eq!(download(&c, "/lanca/ca.crt").await.status(), StatusCode::OK);
}

/// Every service path on every port: each port answers its own audience's paths and `404`s the
/// others', with or without a session, so no download is served where the UI is and no session
/// is taken where the downloads are. The metrics port listens only while it is enabled.
#[tokio::test(flavor = "multi_thread")]
async fn every_port_serves_its_own_paths_only() {
    let c = start_core(Some(json!({
        "web": {"tls": "off"},
        "downloads": {"http_port": 1},
        "metrics": {"enabled": true}
    })))
    .await;
    let (_, mut feed) = common::bundles::get(&c, "/feeds/manual-block").await;
    feed["modes"]["browser"] = json!({"mode": "replace"});
    common::bundles::put_entity(&c, "feeds", "manual-block", feed).await;
    common::bundles::save(&c, "manual-block", "||example.invalid/ad.js\n").await;
    common::bundles::build(&c, "block-common").await;
    picket_core::lists::build_profile_lists(&c.state, "default")
        .await
        .unwrap();
    let pw = c.cookie();
    let w = c.info.web;
    let ports = [
        ("admin", w.admin.port()),
        ("downloads", w.downloads.port()),
        ("downloads_http", w.downloads_http.unwrap().port()),
        ("metrics", w.metrics.unwrap().port()),
    ];
    assert_eq!(
        ports
            .iter()
            .map(|(_, p)| *p)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4,
        "a port each: {ports:?}"
    );
    // (path, the ports that serve it)
    let paths: [(&str, &[&str]); 9] = [
        ("/", &["admin"]),
        ("/settings", &["admin"]),
        ("/api/ui/v1/identity", &["admin"]),
        ("/healthz", &["admin"]),
        ("/lanca/ca.crt", &["downloads", "downloads_http"]),
        ("/lanca/ca.pem", &["downloads", "downloads_http"]),
        (
            "/lists/profiles/default-all.txt",
            &["downloads", "downloads_http"],
        ),
        ("/browser-extension/picket-browser-extension-1.0.0-brave.zip", &[]),
        ("/metrics", &["metrics"]),
    ];
    for (name, port) in ports {
        for (path, served) in paths {
            let r = client()
                .get(format!("http://127.0.0.1:{port}{path}"))
                .header("cookie", &pw)
                .send()
                .await
                .unwrap();
            assert!(r.headers().get("set-cookie").is_none(), "{name} {path}");
            assert_eq!(
                r.headers().get("content-security-policy").unwrap(),
                CSP,
                "{name} {path}"
            );
            if served.contains(&name) {
                assert_eq!(r.status(), StatusCode::OK, "{name} {path}");
            } else {
                assert_eq!(r.status(), StatusCode::NOT_FOUND, "{name} {path}");
                let body = r.text().await.unwrap();
                assert!(!body.contains("<html"), "{name} {path}: {body}");
            }
        }
    }
    // Signing in works only where the UI is.
    for (name, port) in ports {
        let r = sign_in(&format!("http://127.0.0.1:{port}"), &c.init.password).await;
        if name == "admin" {
            assert_eq!(r.status(), StatusCode::OK);
        } else {
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{name}");
            assert!(set_session(&r).is_none(), "{name}");
        }
    }
    // The Host check holds on every port.
    for (name, port) in ports {
        let path = match name {
            "admin" => "/healthz",
            "metrics" => "/metrics",
            _ => "/lanca/ca.crt",
        };
        let r = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("Host", "evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_names_the_service_ports_running_now() {
    let c = start_core(Some(
        json!({"web": {"tls": "off"}, "downloads": {"http_port": 1}}),
    ))
    .await;
    let id: Value = client()
        .get(format!("{}/api/ui/v1/identity", c.base("http")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let w = c.info.web;
    assert_eq!(
        id["services"]["downloads"],
        format!("http://127.0.0.1:{}", w.downloads.port())
    );
    assert_eq!(
        id["services"]["downloads_http"],
        format!("http://127.0.0.1:{}", w.downloads_http.unwrap().port())
    );
    assert_eq!(id["services"]["metrics"], Value::Null);
    assert_eq!(id["lanca_download"], "/lanca/ca.crt");
    // The host the browser used names the ports that listen on every address.
    c.state.core_ips.store(std::sync::Arc::new(vec![
        "127.0.0.1".parse().unwrap(),
        "fd00::5".parse().unwrap(),
    ]));
    let id: Value = client()
        .get(format!("{}/api/ui/v1/identity", c.base("http")))
        .header("cookie", c.cookie())
        .header("Host", format!("[fd00::5]:{}", w.admin.port()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        id["services"]["downloads"],
        format!("http://[fd00::5]:{}", w.downloads.port())
    );
    // A saved port applies at the next start: the URLs keep naming the running ports.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"downloads": {"port": 18444}, "metrics": {"enabled": true}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let id: Value = client()
        .get(format!("{}/api/ui/v1/identity", c.base("http")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        id["services"]["downloads"],
        format!("http://127.0.0.1:{}", w.downloads.port())
    );
    assert_eq!(id["services"]["metrics"], Value::Null);
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"downloads":{"public_url":"https://files.example/"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let id: Value = ui(&c, reqwest::Method::GET, "/api/ui/v1/identity")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(id["services"]["downloads"], "https://files.example");
    assert_eq!(id["services"]["metrics"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_plain_http_port_never_asks_for_the_password() {
    // downloads.http_port serves only /lists/* and the LAN CA root; every other path is 404
    // before any session check, with or without a session cookie, and signing in there is 404
    // too, so neither a password nor a session crosses that port.
    // Managed TLS on the other ports. The plain-HTTP port binds 0 like every test port (the
    // setting only switches it on), and the bound address is read back.
    let c = start_core(Some(json!({"downloads": {"http_port": 1}}))).await;
    let http = c.info.web.downloads_http.unwrap().port();
    let pw = c.cookie();
    for (path, cookie) in [
        ("/api/ui/v1/identity", None),
        ("/api/ui/v1/identity", Some(pw.as_str())),
        ("/", None),
        ("/", Some(pw.as_str())),
        ("/healthz", None),
        ("/api/ui/v1/events", Some(pw.as_str())),
    ] {
        let mut r = client().get(format!("http://127.0.0.1:{http}{path}"));
        if let Some(cookie) = cookie {
            r = r.header("cookie", cookie);
        }
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} {cookie:?}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert!(r.headers().get("set-cookie").is_none(), "{path}");
    }
    let r = sign_in(&format!("http://127.0.0.1:{http}"), &c.init.password).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(set_session(&r).is_none());
    let ca = client()
        .get(format!("http://127.0.0.1:{http}/lanca/ca.crt"))
        .send()
        .await
        .unwrap();
    assert_eq!(ca.status(), StatusCode::OK);
}

/// A TLS connection to `port` with only `version` offered, or none when the handshake fails.
async fn handshake(
    port: u16,
    version: &'static rustls::SupportedProtocolVersion,
) -> Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    #[derive(Debug)]
    struct AnyServer(std::sync::Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &[rustls_pki_types::CertificateDer<'_>],
            _: &rustls_pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect(
            rustls_pki_types::ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into()),
            tcp,
        )
        .await
        .ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_web_ports_speak_only_tls_1_3() {
    // Every interface uses TLS 1.3.
    let c = start_core(Some(json!({"metrics": {"enabled": true}}))).await; // managed TLS
    let w = c.info.web;
    for port in [w.admin.port(), w.downloads.port(), w.metrics.unwrap().port()] {
        assert!(handshake(port, &rustls::version::TLS13).await.is_some(), "{port}");
        assert!(handshake(port, &rustls::version::TLS12).await.is_none(), "{port}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn metrics_are_served_on_their_own_port_when_enabled() {
    let c = start_core(Some(json!({"web": {"tls": "off"}, "metrics": {"enabled": true}}))).await;
    let r = client().get(c.metrics_url("http").unwrap()).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let scrape = common::prom::parse(&r.text().await.unwrap());
    assert_eq!(scrape.value("picket_up", &[]), Some(1.0));
    assert_eq!(get(&c, "/metrics", None).await.status(), StatusCode::NOT_FOUND);
}

/// Each port, the edge port included, listens on its bind address, or on every address without
/// one.
#[tokio::test(flavor = "multi_thread")]
async fn every_port_listens_on_its_bind_address() {
    let lo = "127.0.0.1";
    let c = start_core(Some(json!({
        "web": {"tls": "off", "bind": lo},
        "downloads": {"bind": lo, "http_port": 1},
        "metrics": {"enabled": true, "bind": lo},
        "edge_api": {"bind": lo},
    })))
    .await;
    let w = c.info.web;
    for a in [
        w.admin,
        w.downloads,
        w.downloads_http.unwrap(),
        w.metrics.unwrap(),
        c.info.edge,
    ] {
        assert_eq!(a.ip().to_string(), lo, "{a}");
    }
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let c = start_core(plain()).await;
    for a in [c.info.web.admin, c.info.web.downloads, c.info.edge] {
        assert!(a.ip().is_unspecified(), "{a}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn first_password_file_and_change() {
    // core.md §12: the first password works until it is changed; the change deletes its file, and
    // the old password stops signing in. #142: every session ends with the change, and the
    // browser that made it gets a new one.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let file = c.dir.path().join(picket_core::instance::INITIAL_PASSWORD);
    let first = std::fs::read_to_string(&file).unwrap().trim().to_string();
    assert_eq!(first, c.init.password);
    let r = sign_in(&base, &first).await;
    assert_eq!(r.status(), StatusCode::OK);
    let mine = cookie_for(&set_session(&r).unwrap());
    let change = |current: &str, new: &str| {
        client()
            .post(format!("{base}/api/ui/v1/account/password"))
            .header("cookie", &mine)
            .header("X-Picket-UI", "1")
            .json(&json!({"current": current, "new": new}))
            .send()
    };
    // Wrong current password: 403 (a 401 would read as signed out).
    let r = change("wrong wrong wrong", "a new long password").await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(file.exists());
    // Empty, control characters, and over 1,024 bytes are refused without changing anything.
    let over_limit = "x".repeat(picket_core::web::auth::MAX_PASSWORD + 1);
    for invalid in ["", "bad\npass", "bad\tpass", over_limit.as_str()] {
        let r = change(&first, invalid).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{invalid:?}");
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"]["code"], "invalid");
        assert!(body["error"]["message"].as_str().is_some());
    }
    assert!(file.exists());
    assert_eq!(
        get(&c, "/api/ui/v1/identity", Some(&c.cookie())).await.status(),
        StatusCode::OK
    );
    // Short non-empty passwords are accepted (no 12-character minimum).
    // Changed: the file goes, every session ends, this browser gets a new one.
    let r = change(&first, "short").await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let renewed = cookie_for(&set_session(&r).expect("a new session"));
    assert!(!file.exists());
    for old in [&mine, &c.cookie()] {
        let r = get(&c, "/api/ui/v1/identity", Some(old)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(code(r).await, "session_expired");
    }
    assert_eq!(
        get(&c, "/api/ui/v1/identity", Some(&renewed)).await.status(),
        StatusCode::OK
    );
    // The old password no longer signs in; the new short one does.
    let r = sign_in(&base, &first).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "invalid_credentials");
    assert_eq!(sign_in(&base, "short").await.status(), StatusCode::OK);
    // The journal records the change without the password.
    let changes: Value = get(&c, "/api/ui/v1/config-changes", Some(&renewed))
        .await
        .json()
        .await
        .unwrap();
    let text = changes.to_string();
    assert!(text.contains("account"));
    assert!(!text.contains("\"short\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_login_limit_and_alert() {
    // core.md §12: 5 failed sign-ins in a minute from one address block it for a minute (the
    // right password included); 10 in 10 minutes raise ui_auth_failures.
    let c = start_core(plain()).await;
    let base = c.base("http");
    for _ in 0..4 {
        let r = sign_in(&base, "nope").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(code(r).await, "invalid_credentials");
    }
    // The fifth failure blocks: 429, even with the right password, for a minute.
    assert_eq!(
        sign_in(&base, "nope").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let r = sign_in(&base, &c.init.password).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers().get("retry-after").is_some());
    assert!(set_session(&r).is_none());
    // A current password checked by a password change counts the same way.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/account/password")
        .json(&json!({"current": c.init.password, "new": "a new long password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    // A session already held keeps working: the block is on password checks.
    assert_eq!(
        get(&c, "/api/ui/v1/identity", Some(&c.cookie())).await.status(),
        StatusCode::OK
    );
    // Open paths stay open.
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);

    // 10 failures within 10 min (spread out, so no block) raise ui_auth_failures.
    let c = start_core(plain()).await;
    let now = tokio::time::Instant::now();
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    for i in 0..9u64 {
        let o = c
            .state
            .auth
            .record_failure_at(ip, now - Duration::from_secs(540 - i * 55));
        assert!(!o.blocked);
    }
    assert_eq!(
        sign_in(&c.base("http"), "nope").await.status(),
        StatusCode::UNAUTHORIZED
    );
    // The alert is raised in a task of its own.
    let get = || async {
        c.state
            .alerts
            .get_by_key("ui_auth_failures:127.0.0.1")
            .await
            .unwrap()
    };
    common::wait::poll("ui_auth_failures raised", || async { get().await.is_some() }).await;
    let a = get().await.unwrap();
    assert_eq!(a.kind, "ui_auth_failures");
    assert_eq!(serde_json::to_value(a.alert_type).unwrap(), "security");
    assert_eq!(serde_json::to_value(a.severity).unwrap(), "warning");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_guesses_cannot_outrun_the_failed_login_limit() {
    // core.md §12: after 5 failures in 1 min from one IP, core answers 429. Guesses queued
    // behind the argon2 slots before the block started are stopped by it, not verified: a
    // burst of 21 guesses one failure short of the block gets at most the slots' worth checked,
    // so the 10 failures that raise ui_auth_failures are never reached.
    let c = start_core(plain()).await;
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let now = tokio::time::Instant::now();
    for _ in 0..4 {
        assert!(!c.state.auth.record_failure_at(ip, now).blocked);
    }
    let mut tasks = Vec::new();
    for i in 0..21 {
        let base = c.base("http");
        let guess = format!("wrong guess {i}");
        tasks.push(tokio::spawn(async move { sign_in(&base, &guess).await.status() }));
    }
    for t in tasks {
        let s = t.await.unwrap();
        assert!(
            s == StatusCode::UNAUTHORIZED || s == StatusCode::TOO_MANY_REQUESTS,
            "{s}"
        );
    }
    // The IP is blocked now, the right password included.
    assert_eq!(
        sign_in(&c.base("http"), &c.init.password).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // Every guess has its answer, so each failure it counted is counted. Had they reached the 10
    // failures, the alert would have been due then, and once due it isn't due again within its
    // window. So it comes due only now, after a few more failures.
    assert!(
        (0..10).any(|_| c.state.auth.record_failure_at(ip, now).alert),
        "the queued guesses were verified after the block: the alert was due during the burst"
    );
    assert!(
        c.state
            .alerts
            .get_by_key("ui_auth_failures:127.0.0.1")
            .await
            .unwrap()
            .is_none(),
        "the queued guesses raised ui_auth_failures"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_operation_documented_with_the_ui_header_is_refused_without_it() {
    // #145: the served document marks each operation that needs `X-Picket-UI: 1` with its `ui`
    // security scheme. Each such operation, sent without the header (with a session cookie and
    // a JSON body), is refused with 403 before core looks at anything else; those without it
    // are reads.
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let doc: Value = get(&c, "/api/ui/v1/openapi.json", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    let mut refused = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let security = op.get("security").unwrap_or(&doc["security"]);
            let needs_header = security.as_array().unwrap().iter().any(|a| a.get("ui").is_some());
            assert_eq!(needs_header, method != "get", "{method} {path}");
            if !needs_header {
                continue;
            }
            let url = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            let m = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            let r = client()
                .request(m, format!("{}{url}", c.base("http")))
                .header("cookie", &pw)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "forbidden", "{method} {path}");
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("X-Picket-UI"),
                "{method} {path}: {body}"
            );
            refused += 1;
        }
    }
    assert!(refused > 0);
    // Signing in needs the header and no session.
    assert_eq!(
        doc["paths"]["/api/ui/v1/session"]["post"]["security"],
        json!([{"ui": []}])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mandatory_protections() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let url = format!("{}/api/ui/v1/upstream-groups", c.base("http"));
    let body = json!({"id": "g1", "name": "G", "preset": {"id": "quad9"}});
    // Mutations without X-Picket-UI: 403.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP);
    // With the header but a body that isn't JSON: the endpoint refuses it, 415.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("X-Picket-UI", "1")
        .header("content-type", "text/plain")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(code(r).await, "unsupported_media_type");
    // JSON in a charset core doesn't read: 415 too.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("X-Picket-UI", "1")
        .header("content-type", "application/json; charset=utf-16")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A form post (what a cross-site page can send without a preflight): 403.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("id=g1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // With both, from another page (an Origin that isn't this one, `null` included): 403. Signing
    // in counts as a mutation.
    for origin in [
        "https://evil.example",
        "null",
        &format!("http://localhost:{}", c.web().port()),
    ] {
        let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/upstream-groups")
            .header("Origin", origin)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin}");
        let r = client()
            .post(format!("{}/api/ui/v1/session", c.base("http")))
            .header("X-Picket-UI", "1")
            .header("Origin", origin)
            .json(&json!({"user": "admin", "password": c.init.password}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin}");
        assert!(set_session(&r).is_none());
    }
    // Both, from this page or from a client that sends no Origin: created.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/upstream-groups")
        .header("Origin", format!("http://127.0.0.1:{}", c.web().port()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/upstream-groups/g1")
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    // Preflights are refused and no CORS header is ever sent.
    let r = client()
        .request(reqwest::Method::OPTIONS, &url)
        .header("Origin", "https://evil.example")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(r.headers().get("access-control-allow-origin").is_none());
    // The Host allowlist (DNS rebinding).
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base("http")))
        .header("cookie", &pw)
        .header("Host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = client()
        .get(format!("{}/healthz", c.base("http")))
        .header("Host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "healthz is behind the Host check too"
    );
    // web.names are allowed hosts.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"names": ["core.home.arpa"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = client()
        .get(format!("{}/healthz", c.base("http")))
        .header("Host", format!("core.home.arpa:{}", c.web().port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // No setting filters peers by address any more: the retired allow lists are refused.
    for retired in [
        json!({"web": {"allow_networks": [{"network": "private"}]}}),
        json!({"lists": {"allow_networks": [{"network": "private"}]}}),
        json!({"metrics": {"allow_networks": [{"network": "private"}]}}),
    ] {
        let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
            .json(&retired)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{retired}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_websocket_upgrades_give_their_slot_back() {
    // core.md §12, README §2 Bounded: the UI WebSocket count is capped; an upgrade that fails
    // (the client is gone when the 101 is written) must free its slot, or after 64 failures the
    // UI gets 503 for every event stream until a restart. The web router is driven over an
    // in-memory pipe whose client end is gone, so the 101's write fails every time.
    use tokio::io::AsyncWriteExt;
    use tower::ServiceExt;
    let c = start_core(plain()).await;
    let port = c.web().port();
    let cookie = c.cookie();
    let req = format!(
        "GET /api/ui/v1/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\
         Cookie: {cookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let peer: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
    for _ in 0..70 {
        // A 16-byte pipe: the server's 101 can't be written in one go, and the client goes
        // away once it has seen the status line.
        let (mut client_end, server_end) = tokio::io::duplex(16);
        let req = req.clone();
        let client = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            client_end.write_all(req.as_bytes()).await.unwrap();
            let mut status = [0u8; 12];
            client_end.read_exact(&mut status).await.unwrap();
            status
        });
        let router = picket_core::web::router(c.state.clone());
        let svc = hyper::service::service_fn(move |mut r: hyper::Request<hyper::body::Incoming>| {
            r.extensions_mut()
                .insert(picket_core::web::protect::PeerAddr(peer));
            r.extensions_mut().insert(picket_core::web::ConnTls(false));
            let router = router.clone();
            async move { router.oneshot(r.map(axum::body::Body::new)).await }
        });
        let conn = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_end), svc)
            .with_upgrades();
        let (r, status) = tokio::join!(conn, client);
        assert_eq!(
            String::from_utf8_lossy(&status.unwrap()),
            "HTTP/1.1 101",
            "a slot was free"
        );
        assert!(r.is_err(), "the upgrade failed");
    }
    // A failed upgrade frees its slot when axum drops the upgrade callback, in a task of its own.
    assert!(
        common::wait::poll_within(Duration::from_secs(60), || async {
            picket_core::web::events::open_streams() == 0
        })
        .await,
        "slots leaked: {} open",
        picket_core::web::events::open_streams()
    );
    let mut r = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
        .into_client_request()
        .unwrap();
    r.headers_mut()
        .insert("Origin", format!("http://127.0.0.1:{port}").parse().unwrap());
    r.headers_mut().insert("Cookie", cookie.parse().unwrap());
    match tokio_tungstenite::connect_async(r).await {
        Ok(_) => {}
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            panic!("event stream refused with {}: slots leaked", resp.status())
        }
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_origin_and_events() {
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    let c = start_core(plain()).await;
    let port = c.web().port();
    let cookie = c.cookie();
    let connect = |origin: Option<String>, with_session: bool| {
        let cookie = cookie.clone();
        async move {
            let mut req = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
                .into_client_request()
                .unwrap();
            if let Some(o) = origin {
                req.headers_mut()
                    .insert("Origin", HeaderValue::from_str(&o).unwrap());
            }
            if with_session {
                req.headers_mut()
                    .insert("Cookie", HeaderValue::from_str(&cookie).unwrap());
            }
            tokio_tungstenite::connect_async(req).await
        }
    };
    let status = |r: Result<_, tokio_tungstenite::tungstenite::Error>| match r {
        Ok(_) => 101,
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("{e}"),
    };
    let own = format!("http://127.0.0.1:{port}");
    assert_eq!(status(connect(Some(own.clone()), false).await.map(|_| ())), 401);
    assert_eq!(status(connect(None, true).await.map(|_| ())), 403);
    assert_eq!(
        status(
            connect(Some("https://evil.example".into()), true)
                .await
                .map(|_| ())
        ),
        403
    );
    assert_eq!(
        status(
            connect(Some(format!("http://localhost:{port}")), true)
                .await
                .map(|_| ())
        ),
        403,
        "another host"
    );
    assert_eq!(
        status(
            connect(Some(format!("https://127.0.0.1:{port}")), true)
                .await
                .map(|_| ())
        ),
        101,
        "https:// with tls off: a proxy may end TLS in front of core"
    );
    let (mut ws, resp) = connect(Some(own), true).await.unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    // An alert raised immediately after HTTP 101 reaches the socket as {type: "alert", data}:
    // coalesced, listing it (api.md §7).
    let expected_id = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "feed_held:x",
            "held",
            json!({}),
        ))
        .await
        .unwrap()
        .id;
    let alert = wait_for_alert(&mut ws, expected_id, Duration::from_secs(10)).await;
    assert_eq!(alert["kind"], "feed_held", "{alert}");
    assert_eq!(alert["state"], "open", "{alert}");
    assert_eq!(alert["deleted"], false, "{alert}");
    drop(ws);

    // A web.tls change takes effect at restart: until then the Origin must match the scheme
    // the connection actually uses, not the saved setting.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"tls": "managed"}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        status(
            connect(Some(format!("http://127.0.0.1:{port}")), true)
                .await
                .map(|_| ())
        ),
        101,
        "the server still speaks plain HTTP"
    );
}

/// Starts a UI WebSocket upgrade over a 16-byte pipe and stops after reading the 101 status line,
/// holding the rest of the 101 headers in flight so `pump` has not started yet.
async fn start_held_ws_upgrade(
    c: &Core,
    cookie: &str,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<hyper::Result<()>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;
    let port = c.web().port();
    let peer: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let (mut client_end, server_end) = tokio::io::duplex(16);
    let router = picket_core::web::router(c.state.clone());
    let svc = hyper::service::service_fn(move |mut r: hyper::Request<hyper::body::Incoming>| {
        r.extensions_mut()
            .insert(picket_core::web::protect::PeerAddr(peer));
        r.extensions_mut().insert(picket_core::web::ConnTls(false));
        let router = router.clone();
        async move { router.oneshot(r.map(axum::body::Body::new)).await }
    });
    let conn = tokio::spawn(
        hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_end), svc)
            .with_upgrades(),
    );
    let req = format!(
        "GET /api/ui/v1/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\
         Cookie: {cookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), client_end.write_all(req.as_bytes()))
        .await
        .expect("timed out writing WebSocket upgrade request")
        .unwrap();
    let mut status = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), client_end.read_exact(&mut status))
        .await
        .expect("timed out reading WebSocket 101 status line")
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 101", "the upgrade accepted the request");
    (client_end, conn)
}

/// Drains the remaining 101 headers one byte at a time so no WebSocket frame byte is consumed,
/// then waits for hyper's HTTP/1.1 connection task to hand the upgraded stream to `pump`.
async fn drain_101_headers(
    mut client_end: tokio::io::DuplexStream,
    conn: tokio::task::JoinHandle<hyper::Result<()>>,
) -> tokio::io::DuplexStream {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut tail = [0u8; 4];
        while &tail != b"\r\n\r\n" {
            tail.rotate_left(1);
            tail[3] = client_end.read_u8().await.unwrap();
        }
    })
    .await
    .expect("timed out draining WebSocket 101 response headers");
    tokio::time::timeout(Duration::from_secs(5), conn)
        .await
        .expect("timed out waiting for HTTP/1.1 upgrade handoff")
        .unwrap()
        .unwrap();
    client_end
}

async fn finish_ws_upgrade(
    client_end: tokio::io::DuplexStream,
    conn: tokio::task::JoinHandle<hyper::Result<()>>,
) -> tokio_tungstenite::WebSocketStream<tokio::io::BufReader<tokio::io::DuplexStream>> {
    let client_end = drain_101_headers(client_end, conn).await;
    tokio_tungstenite::WebSocketStream::from_raw_socket(
        tokio::io::BufReader::with_capacity(1, client_end),
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await
}

async fn raise_and_flush_alert(c: &Core, dedupe_key: &str) -> i64 {
    let a = c
        .state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            dedupe_key,
            "held",
            json!({}),
        ))
        .await
        .unwrap();
    c.state.events.flush_coalesced();
    a.id
}

async fn wait_for_alert<S>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    expected_id: i64,
    timeout: Duration,
) -> Value
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        loop {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "alert"
                        && let Some(item) = v["data"]["alerts"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|item| item["id"].as_i64() == Some(expected_id))
                    {
                        return item.clone();
                    }
                }
                Some(Ok(_)) => continue,
                other => panic!("{other:?}"),
            }
        }
    })
    .await
    .expect("the raised alert should reach the socket")
}

async fn revoke_session(c: &Core, cookie: &str) {
    let r = client()
        .delete(format!("{}/api/ui/v1/session", c.base("http")))
        .header("cookie", cookie)
        .header("X-Picket-UI", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
}

/// An alert emitted while a UI WebSocket upgrades reaches the socket once the upgrade finishes
/// (#159), unless the session ended in the same window, and lag during the upgrade still reports
/// `lagged` for a valid session. The router is driven over a 16-byte pipe so hyper cannot finish
/// writing its 101, and the upgraded connection's pump cannot start, until the client reads the
/// rest of the headers.
#[tokio::test(flavor = "multi_thread")]
async fn an_alert_emitted_during_the_upgrade_reaches_the_websocket() {
    let c = start_core(plain()).await;

    // Valid session: an alert broadcast before `pump` starts is still delivered.
    let (client_end, conn) = start_held_ws_upgrade(&c, &c.cookie()).await;
    raise_and_flush_alert(&c, "feed_held:unrelated").await;
    let expected_id = raise_and_flush_alert(&c, "feed_held:x").await;
    let mut ws = finish_ws_upgrade(client_end, conn).await;
    let alert = wait_for_alert(&mut ws, expected_id, Duration::from_secs(5)).await;
    assert_eq!(alert["kind"], "feed_held", "{alert}");
    assert_eq!(alert["state"], "open", "{alert}");
    assert_eq!(alert["deleted"], false, "{alert}");
    drop(ws);

    // Revoked session: even with an alert already buffered in the pre-subscribed receiver, the
    // pump checks the session first and closes with 4401 without forwarding the buffered alert.
    let revoked = cookie_for(&new_session(&c.state));
    let (client_end, conn) = start_held_ws_upgrade(&c, &revoked).await;
    raise_and_flush_alert(&c, "feed_held:revoked").await;
    revoke_session(&c, &revoked).await;
    let mut ws = finish_ws_upgrade(client_end, conn).await;
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("revoked socket should close promptly")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        other => panic!("expected 4401 close without buffered event, got {other:?}"),
    }
    drop(ws);

    // Valid session lagging during the upgrade still receives a `lagged` frame and closes cleanly
    // (not 4401) so the UI refetches and reconnects.
    let (client_end, conn) = start_held_ws_upgrade(&c, &c.cookie()).await;
    for _ in 0..picket_core::state::UiEvents::CAPACITY + 5 {
        c.state
            .events
            .send("edge_status", json!({"edge": "e", "event": "heartbeat"}));
    }
    let mut ws = finish_ws_upgrade(client_end, conn).await;
    let lagged = match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("lagged socket should report lag promptly")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
            serde_json::from_str::<Value>(&t).unwrap()
        }
        other => panic!("expected lagged text frame, got {other:?}"),
    };
    assert_eq!(lagged["type"], "lagged", "{lagged}");
    assert!(lagged["data"]["missed"].as_u64().unwrap_or(0) >= 5, "{lagged}");
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("lagged socket should close after reporting lag")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_ne!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(None))) | None => {}
        other => panic!("expected normal close after lagged frame, got {other:?}"),
    }
}

/// After `pump` has passed its startup check, revoking or idling out a session prevents buffered
/// UI events (and lag frames) from being enqueued (#159):
/// - queued events competing with revocation in `select!`,
/// - an event waiting on socket readiness backpressure while the session is revoked,
/// - idle expiry reached before the next `PING` when a new event arrives, and
/// - a lagged receiver whose session was revoked.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_or_expired_websocket_stops_before_buffered_events() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let time = picket_core::clock::ManualTime::new();
    let c = start_core_at(Some(json!({"web": {"tls": "off", "session_idle": "5m"}})), &time).await;
    settled(&c).await;
    c.state.events.flush_coalesced();

    // 1. Post-startup revocation competing with multiple buffered alerts: reading one byte of the
    //    first frame proves `pump` is past startup and parked flushing that frame on the 16-byte
    //    pipe. Buffered alerts emitted before revocation completes must never be enqueued.
    let s1 = cookie_for(&new_session(&c.state));
    let (client_end, conn) = start_held_ws_upgrade(&c, &s1).await;
    let mut client_end = drain_101_headers(client_end, conn).await;
    raise_and_flush_alert(&c, "feed_held:before-revoke").await;
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), client_end.read_exact(&mut first))
        .await
        .expect("timed out reading first byte of pre-revocation frame")
        .unwrap();
    let forbidden = [
        raise_and_flush_alert(&c, "feed_held:after-1").await,
        raise_and_flush_alert(&c, "feed_held:after-2").await,
        raise_and_flush_alert(&c, "feed_held:after-3").await,
    ];
    revoke_session(&c, &s1).await;
    let mut ws = tokio_tungstenite::WebSocketStream::from_partially_read(
        client_end,
        first.to_vec(),
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    let in_flight = match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("in-flight frame should finish draining")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
            serde_json::from_str::<Value>(&t).unwrap()
        }
        other => panic!("expected single pre-revocation frame, got {other:?}"),
    };
    if in_flight["type"] == "alert" {
        for item in in_flight["data"]["alerts"].as_array().into_iter().flatten() {
            let id = item["id"].as_i64().unwrap();
            assert!(
                !forbidden.contains(&id),
                "post-revocation alert leaked: {in_flight}"
            );
        }
    }
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("revoked socket should close with 4401 immediately after in-flight frame")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        other => panic!("expected 4401 close without buffered post-revocation events, got {other:?}"),
    }
    drop(ws);

    // 2. Backpressure before frame enqueue: a client Ping triggers a 66-byte automatic Pong that
    //    fills the 16-byte pipe. Stopping after its 2-byte header leaves 48 bytes unflushed in
    //    tungstenite's out buffer, so the next event has to wait for the socket. Revoking the
    //    session meanwhile, whether the event waits already or not, must prevent enqueueing it and
    //    close with 4401 right after the Pong finishes draining.
    let s2 = cookie_for(&new_session(&c.state));
    let (client_end, conn) = start_held_ws_upgrade(&c, &s2).await;
    let client_end = drain_101_headers(client_end, conn).await;
    let (mut reader, mut writer) = tokio::io::split(client_end);
    let mut ping_frame = Vec::with_capacity(70);
    ping_frame.extend_from_slice(&[0x89, 0x80 | 64, 0, 0, 0, 0]);
    ping_frame.extend_from_slice(&[b'p'; 64]);
    // Read existing server frames while sending the Ping: neither end can fit a complete frame
    // in the pipe if both try to write at once. Stop draining as soon as the Pong header arrives.
    let read_pong_header = async {
        loop {
            let mut hdr = [0u8; 2];
            reader.read_exact(&mut hdr).await?;
            if hdr[0] == 0x8a {
                return Ok::<_, std::io::Error>(hdr);
            }
            let len = match hdr[1] & 0x7f {
                126 => usize::from(reader.read_u16().await?),
                127 => usize::try_from(reader.read_u64().await?).unwrap(),
                n => usize::from(n),
            };
            let mut discard = vec![0u8; len];
            reader.read_exact(&mut discard).await?;
        }
    };
    let (_, pong_hdr) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(writer.write_all(&ping_frame), read_pong_header)
    })
    .await
    .expect("timed out waiting for automatic pong header")
    .unwrap();
    let client_end = reader.unsplit(writer);
    // Queue two event kinds before revocation. Whichever event reaches the blocked writer first
    // must be discarded, along with the still-queued events.
    c.state
        .events
        .send("edge_status", json!({"edge": "e", "event": "heartbeat"}));
    raise_and_flush_alert(&c, "feed_held:while-backpressured").await;
    revoke_session(&c, &s2).await;
    let mut ws = tokio_tungstenite::WebSocketStream::from_partially_read(
        client_end,
        pong_hdr.to_vec(),
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("backpressured pong should drain")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Pong(p))) => {
            assert_eq!(p.as_ref(), &[b'p'; 64]);
        }
        other => panic!("expected automatic pong, got {other:?}"),
    }
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("revoked socket should close with 4401 after pong")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        other => panic!("expected 4401 close without backpressured alert, got {other:?}"),
    }
    drop(ws);

    // 3. Idle expiry between PING ticks: first observe a warmup alert so `pump` is guaranteed to
    //    have initialized `next_ping = t0 + 20s` at `t0`. Advancing to +290s triggers that ping
    //    and moves `next_ping` to +310s; advancing to +305s then expires the 5m idle session
    //    without firing `next_ping` or `ended`. Emitting an alert then must close with 4401
    //    instead of forwarding the alert.
    let s3 = cookie_for(&new_session(&c.state));
    let (client_end, conn) = start_held_ws_upgrade(&c, &s3).await;
    let mut ws = finish_ws_upgrade(client_end, conn).await;
    let warmup = raise_and_flush_alert(&c, "feed_held:warmup-before-idle").await;
    wait_for_alert(&mut ws, warmup, Duration::from_secs(5)).await;
    time.advance(Duration::from_secs(290));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(_))) => return,
                Some(Ok(_)) => continue,
                other => panic!("expected ping before idle expiry, got {other:?}"),
            }
        }
    })
    .await
    .expect("ping at +290s should arrive");

    // The clock jump also wakes jobs. Queue a heartbeat in case no job frame
    // follows the ping, then peek one byte to prove a frame is in flight.
    // Both frames exceed 32 bytes. Even with read-ahead from the ping and
    // the one-byte peek, the 16-byte pipe keeps the writer on that frame.
    c.state
        .events
        .send("edge_status", json!({"edge": "e", "event": "heartbeat"}));
    let pending = tokio::time::timeout(Duration::from_secs(5), ws.get_mut().fill_buf())
        .await
        .expect("expected a frame in flight before idle expiry")
        .unwrap();
    assert!(!pending.is_empty());
    time.advance(Duration::from_secs(15));
    raise_and_flush_alert(&c, "feed_held:after-idle-expiry").await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("the pre-expiry frame should drain"),
        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_)))
    ));
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("idle-expired socket should close on alert enqueue")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        other => panic!("expected 4401 close on idle expiry, got {other:?}"),
    }
    drop(ws);

    // 4. Lagged receiver after revocation: must close with 4401 instead of sending `lagged`.
    let s4 = cookie_for(&new_session(&c.state));
    let (client_end, conn) = start_held_ws_upgrade(&c, &s4).await;
    let mut client_end = drain_101_headers(client_end, conn).await;
    raise_and_flush_alert(&c, "feed_held:before-lag-revoke").await;
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), client_end.read_exact(&mut first))
        .await
        .expect("timed out reading first byte of pre-lag frame")
        .unwrap();
    for _ in 0..picket_core::state::UiEvents::CAPACITY + 5 {
        c.state
            .events
            .send("edge_status", json!({"edge": "e", "event": "heartbeat"}));
    }
    revoke_session(&c, &s4).await;
    let mut ws = tokio_tungstenite::WebSocketStream::from_partially_read(
        client_end,
        first.to_vec(),
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("in-flight frame before lag should drain")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(_))) => {}
        other => panic!("expected in-flight frame before lag, got {other:?}"),
    }
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("revoked lagged socket should close with 4401")
    {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(frame)))) => {
            assert_eq!(u16::from(frame.code), picket_core::web::session::WS_SESSION_ENDED);
        }
        other => panic!("expected 4401 close instead of lagged frame, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn healthz_with_edges() {
    let c = start_core(plain()).await;
    assert_eq!(
        get(&c, "/healthz?edges=1", None).await.status(),
        StatusCode::OK,
        "no edges: healthy"
    );
    let fp = picket_api::ids::fingerprint_spki(b"edge");
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/edges")
        .json(&json!({"name": "ucg", "key": fp}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    // Never seen: offline.
    let r = get(&c, "/healthz?edges=1", None).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.text().await.unwrap(), "unavailable\n", "no details");
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let out: Value = get(&c, "/api/ui/v1/edges", Some(&c.cookie()))
        .await
        .json()
        .await
        .unwrap();
    let id = out["items"][0]["id"].as_str().unwrap().to_string();
    // Online with no condition: healthy; with a condition: not.
    let now = picket_core::clock::host_now_ts();
    let (db, id2, now2) = (c.state.db.clone(), id.clone(), now.clone());
    db.write(move |conn| {
        conn.execute(
            "INSERT INTO edge_status(edge_id, last_seen, conditions_json) VALUES (?1, ?2, '[]')",
            [&id2, &now2],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    c.state
        .edges
        .hub
        .update_live(&id, |l| l.last_seen_mono = Some(tokio::time::Instant::now()));
    assert_eq!(get(&c, "/healthz?edges=1", None).await.status(), StatusCode::OK);
    // Guard state NotInstalled makes /healthz?edges=1 unhealthy; Unknown and Enforcing stay healthy.
    let (db, id3) = (c.state.db.clone(), id.clone());
    db.write(move |conn| {
        conn.execute(
            "UPDATE edge_status SET guard_state = 'not_installed' WHERE edge_id = ?1",
            [&id3],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(
        get(&c, "/healthz?edges=1", None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (db, id4) = (c.state.db.clone(), id.clone());
    db.write(move |conn| {
        conn.execute(
            "UPDATE edge_status SET guard_state = 'unknown' WHERE edge_id = ?1",
            [&id4],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(get(&c, "/healthz?edges=1", None).await.status(), StatusCode::OK);
    let db = c.state.db.clone();
    db.write(move |conn| {
        conn.execute(
            "UPDATE edge_status SET conditions_json = '[{\"kind\":\"memory_low\",\"since\":\"2026-01-01T00:00:00Z\"}]' WHERE edge_id = ?1",
            [&id],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(
        get(&c, "/healthz?edges=1", None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crud_validation_pending_and_secrets() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    // A profile: create, read, list with paging, update, refuse an id change, delete.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/profiles")
        .json(&json!({"id": "kids", "name": "Kids", "block": ["block-common"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let p: Value = get(&c, "/api/ui/v1/profiles/kids", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(p["block"][0], "block-common");
    assert_eq!(p["traffic_alerts"]["feed_categories"][0], "security");
    let page: Value = get(&c, "/api/ui/v1/profiles?limit=1", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let cursor = page["next_cursor"].as_str().unwrap().to_string();
    let page2: Value = get(
        &c,
        &format!("/api/ui/v1/profiles?limit=10&cursor={cursor}"),
        Some(&pw),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(!page2["items"].as_array().unwrap().is_empty());
    assert_ne!(page["items"][0]["id"], page2["items"][0]["id"]);
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/profiles/kids")
        .json(&json!({"id": "children", "name": "Kids"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "ids never change");
    // A refused save names its problems.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/profiles/kids")
        .json(&json!({"name": "Kids", "block": ["allow-common"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "validation");
    assert_eq!(e["error"]["issues"][0]["code"], "wrong_action");
    // System objects can't be deleted.
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/bundles/block-common")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/profiles/kids")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        get(&c, "/api/ui/v1/profiles/kids", Some(&pw)).await.status(),
        StatusCode::NOT_FOUND
    );
    // A lanca.zones change is a LAN CA rotation (core.md §11); a public suffix is refused.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"lanca": {"zones": ["com"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Pending edges: listed, approved by the path form of the key.
    let fp = picket_api::ids::fingerprint_spki(b"pending edge");
    picket_core::edges::record_pending(
        &c.state.db,
        &c.state.clock,
        &fp,
        Some("192.168.1.1".into()),
        Some("ucg".into()),
    )
    .await
    .unwrap();
    let pend: Value = get(&c, "/api/ui/v1/edges/pending", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pend["items"][0]["key"], fp);
    assert_eq!(pend["items"][0]["claimed_name"], "ucg");
    let path = picket_api::ids::fingerprint_path(&picket_api::ids::parse_fingerprint(&fp).unwrap());
    assert_eq!(pend["items"][0]["key_path"], path);
    // The display SHA256:... fingerprint is rejected with 400; routes take key_path.
    let encoded_display = url::form_urlencoded::byte_serialize(fp.as_bytes()).collect::<String>();
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/edges/pending/{encoded_display}/approve"),
    )
    .json(&json!({"name": "ucg"}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = ui(
        &c,
        reqwest::Method::DELETE,
        &format!("/api/ui/v1/edges/pending/{encoded_display}"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/edges/pending/{path}/approve"),
    )
    .json(&json!({"name": "ucg"}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    // Approving an already-handled or expired key returns 404.
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/edges/pending/{path}/approve"),
    )
    .json(&json!({"name": "ucg"}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // Dismissing a pending key by key_path returns 204 and a second dismiss returns 404.
    let fp2 = picket_api::ids::fingerprint_spki(b"pending edge to dismiss");
    picket_core::edges::record_pending(
        &c.state.db,
        &c.state.clock,
        &fp2,
        Some("198.51.100.10".into()),
        Some("garage".into()),
    )
    .await
    .unwrap();
    let pend2: Value = get(&c, "/api/ui/v1/edges/pending", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    let path2 = pend2["items"][0]["key_path"].as_str().unwrap().to_string();
    assert_eq!(pend2["items"][0]["key"], fp2);
    let r = ui(
        &c,
        reqwest::Method::DELETE,
        &format!("/api/ui/v1/edges/pending/{path2}"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = ui(
        &c,
        reqwest::Method::DELETE,
        &format!("/api/ui/v1/edges/pending/{path2}"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let pend: Value = get(&c, "/api/ui/v1/edges/pending", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert!(pend["items"].as_array().unwrap().is_empty());
    let edges: Value = get(&c, "/api/ui/v1/edges", Some(&pw)).await.json().await.unwrap();
    let edge_id = edges["items"][0]["id"].as_str().unwrap().to_string();
    // The config GET reads what the background publisher has served, without rendering.
    common::settled(&c).await;
    let preview: Value = get(&c, &format!("/api/ui/v1/edges/{edge_id}/config"), Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(preview["config"]["edge"]["name"], "ucg");
    assert_eq!(preview["id"].as_str().unwrap().len(), 64);
    // Secrets are write-only and never journaled.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/secrets/am_rt")
        .json(&json!({"value": "s3cr3t-value"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let s = get(&c, "/api/ui/v1/secrets", Some(&pw))
        .await
        .text()
        .await
        .unwrap();
    assert!(s.contains("am_rt") && !s.contains("s3cr3t-value"));
    let j = get(&c, "/api/ui/v1/config-changes?limit=500", Some(&pw))
        .await
        .text()
        .await
        .unwrap();
    assert!(j.contains("am_rt") && !j.contains("s3cr3t-value"));
    // Unknown API paths answer in the error shape.
    let r = get(&c, "/api/ui/v1/nope", Some(&pw)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts_api() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    for i in 0..3 {
        c.state
            .alerts
            .raise(picket_core::alerts::RaiseSpec::new(
                "feed_held",
                picket_core::alerts::Severity::Warning,
                format!("k{i}"),
                "held",
                json!({"i": i}),
            ))
            .await
            .unwrap();
    }
    let page: Value = get(&c, "/api/ui/v1/alerts?type=operational&limit=2", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let cur = page["next_cursor"].as_str().unwrap();
    let page2: Value = get(
        &c,
        &format!("/api/ui/v1/alerts?type=operational&limit=2&cursor={cur}"),
        Some(&pw),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    let id = page["items"][0]["id"].as_i64().unwrap();
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/alerts/{id}/resolve"),
    )
    .json(&json!({}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let d: Value = get(&c, &format!("/api/ui/v1/alerts/{id}"), Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(d["alert"]["state"], "resolved");
    assert_eq!(d["history"].as_array().unwrap().len(), 2);
    let open: Value = get(&c, "/api/ui/v1/alerts?state=open", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(open["items"].as_array().unwrap().len(), 2);
    let ids: Vec<i64> = open["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_i64().unwrap())
        .collect();
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/alerts")
        .json(&json!({"ids": ids}))
        .send()
        .await
        .unwrap();
    let del: Value = r.json().await.unwrap();
    assert_eq!(del["deleted"], 2);
    let r = ui(&c, reqwest::Method::DELETE, &format!("/api/ui/v1/alerts/{id}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let all: Value = get(&c, "/api/ui/v1/alerts", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert!(all["items"].as_array().unwrap().is_empty());
}

/// The SAN DNS names of the certificate the web port serves now.
fn served_names(c: &Core) -> Vec<String> {
    let swap = c.state.web_cert.get().expect("managed web certificate");
    let key = swap.0.load_full();
    let (_, cert) = x509_parser::parse_x509_certificate(key.cert[0].as_ref()).unwrap();
    let mut names = vec![];
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for g in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(n) = g {
                names.push(n.to_string());
            }
        }
    }
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn managed_web_certificate_follows_web_names_while_running() {
    // The managed certificate covers core's names; a change to them is served without a restart,
    // and so is a renewal before it runs out.
    let c = start_core(None).await;
    assert_eq!(served_names(&c), ["picket.home.arpa"], "the default name");
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"names": ["ui.home.arpa"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert!(
        common::wait::poll_within(Duration::from_secs(10), || async {
            served_names(&c) == vec!["ui.home.arpa"]
        })
        .await,
        "certificate refresh"
    );
    // Nothing changed since: no new certificate.
    assert!(!picket_core::web::refresh_web_cert(&c.state).unwrap());
}

#[test]
fn the_openapi_command_prints_the_document_without_an_instance() {
    // #145: `picket-core openapi` (ui/scripts/update-openapi.sh) needs no data directory,
    // network or password, and prints what `/api/ui/v1/openapi.json` serves, as the UI's copy
    // holds it.
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(bin())
        .arg("openapi")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text, picket_core::web::openapi::document_pretty());
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc, picket_core::web::openapi::document());
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "it wrote nothing"
    );
}

/// PUTs without the version they were made from: the last of two saves wins. The console compares
/// what it read with what core has just before it sends one, which leaves a short gap; these are
/// seldom changed, and by one person at a time. The file of a plugin's upload replaces nothing: each upload
/// takes one. The switch of a rule of Picket's own sets that rule alone to what it says.
const PUTS_WITHOUT_A_BASE: &[&str] = &[
    "/account/preferences",
    "/feeds/{id}/picket-rules/{rule}",
    "/forward-zones/{id}",
    "/plugin-uploads/{id}",
    "/proxies/{id}",
    "/sqs-queues/{id}",
    "/trust-stores/{id}",
    "/upstream-groups/{id}",
    "/upstreams/{id}",
];

/// A save made from an outdated form must not silently undo what was saved since. Four kinds of
/// object got a PUT without such a check before anyone noticed, so a new one must decide.
#[test]
fn every_put_names_the_version_it_was_made_from_or_is_listed() {
    let doc = picket_core::web::openapi::document();
    let schemas = &doc["components"]["schemas"];
    let mut without = vec![];
    for (path, item) in doc["paths"].as_object().unwrap() {
        let Some(put) = item.get("put") else { continue };
        let params = put["parameters"].as_array().into_iter().flatten();
        let body = &put["requestBody"]["content"]["application/json"]["schema"];
        let body = match body["$ref"].as_str() {
            Some(r) => &schemas[r.rsplit('/').next().unwrap()],
            None => body,
        };
        let names = params
            .filter(|p| p["in"] == "query")
            .filter_map(|p| p["name"].as_str())
            .chain(body["properties"].get("base").map(|_| "base"));
        if !names
            .into_iter()
            .any(|n| ["base", "base_revision", "base_version", "revision"].contains(&n))
        {
            without.push(path.trim_start_matches("/api/ui/v1"));
        }
    }
    without.sort_unstable();
    assert_eq!(without, PUTS_WITHOUT_A_BASE);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_documented_operation_is_routed() {
    // The OpenAPI document generates the UI's client (api.md §7): each operation it describes
    // must reach a handler (no 405, no API fallback 404) and never fail with a 500.
    let c = start_core(plain()).await;
    let doc = picket_core::web::openapi::document();
    let paths = doc["paths"].as_object().unwrap();
    assert!(paths.len() > 20);
    let mut checked = 0;
    for (path, item) in paths {
        if path.ends_with("/events") {
            continue; // the WebSocket upgrade (tested with its Origin rules)
        }
        for (method, _) in item.as_object().unwrap() {
            let Ok(m) = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes()) else {
                continue;
            };
            if ![
                reqwest::Method::GET,
                reqwest::Method::PUT,
                reqwest::Method::POST,
                reqwest::Method::DELETE,
                reqwest::Method::PATCH,
            ]
            .contains(&m)
            {
                continue;
            }
            if m == reqwest::Method::DELETE && path.ends_with("/session") {
                continue; // signing out would end the session the rest of the loop uses
            }
            let concrete: String = path
                .split('/')
                .map(|seg| match seg {
                    "{fp}" => "AAAA",
                    s if s.starts_with('{') => "zz-none",
                    s => s,
                })
                .collect::<Vec<_>>()
                .join("/");
            let mut req = ui(&c, m.clone(), &concrete);
            if m != reqwest::Method::GET {
                req = req.header("Content-Type", "application/json").body("{}");
            }
            let r = req.send().await.unwrap();
            let status = r.status();
            let text = r.text().await.unwrap();
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path} isn't routed"
            );
            assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {text}");
            assert!(
                !(status == StatusCode::NOT_FOUND && text.contains("no such UI API endpoint")),
                "{method} {path} isn't routed"
            );
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method} {path}: {text}"
            );
            checked += 1;
        }
    }
    assert!(checked > 30, "{checked}");
}

/// The next `job` event's data, within 10 s.
async fn next_job(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
) -> Result<Value, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let e = rx.recv().await.unwrap();
            if e.kind == "job" {
                return e.data;
            }
        }
    })
    .await
}

/// The `job` events up to a no-op job's end, which the pacing sends after every report queued
/// before it: once it is in, no older report is left to send.
async fn job_events_drained(
    c: &common::Core,
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
) -> Vec<Value> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let marker = N.fetch_add(1, Ordering::Relaxed).to_string();
    c.state
        .scheduler
        .heavy
        .submit_fn("drain", &marker, picket_core::scheduler::Priority::P3, || async {
            Ok(())
        });
    let job = format!("drain:{marker}");
    let mut got = Vec::new();
    loop {
        let e = next_job(rx).await.expect("the drain job's end");
        if e["job"] == job.as_str() {
            if e["phase"] == "end" {
                return got;
            }
        } else {
            got.push(e);
        }
    }
}

/// A core whose start-up work, and the `job` events it reported, are over, and a receiver of the
/// events that come after.
async fn quiet_core() -> (
    common::Core,
    tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
) {
    let c = start_core(plain()).await;
    common::settled(&c).await;
    let mut rx = c.state.events.subscribe();
    job_events_drained(&c, &mut rx).await;
    (c, rx)
}

/// F6 (api.md §7 UI WebSocket `job`): each heavy job's start and end reach the event bus with the
/// fields `GET jobs` returns; a burst is paced (at most one event per gap), each job's end stands
/// for its start not sent yet (`coalesced`), reports past the bound are counted in `dropped`, and
/// the newest report comes last, showing the burst done.
#[tokio::test(flavor = "multi_thread")]
async fn job_events_report_heavy_jobs_paced_and_coalesced() {
    use picket_core::scheduler::Priority;
    let (c, mut rx) = quiet_core().await;
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "one", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    let start = loop {
        let e = next_job(&mut rx).await.expect("a start event");
        if e["job"] == "test:one" {
            break e;
        }
    };
    assert_eq!(
        (
            start["phase"].as_str(),
            start["job"].as_str(),
            start["outcome"].clone()
        ),
        (Some("start"), Some("test:one"), Value::Null),
        "{start}"
    );
    assert_eq!(start["heavy_running"], "test:one", "{start}");
    let start_epoch = start["snapshot_epoch"]
        .as_str()
        .expect("job start frame carries snapshot_epoch");
    let start_seq = start["snapshot_seq"]
        .as_u64()
        .expect("job start frame carries snapshot_seq");
    let mid_resp = get(&c, "/api/ui/v1/jobs", Some(&c.cookie())).await;
    assert_eq!(mid_resp.status(), StatusCode::OK);
    let mid_http: Value = mid_resp.json().await.unwrap();
    assert_eq!(mid_http["snapshot_epoch"].as_str(), Some(start_epoch));
    assert!(
        mid_http["snapshot_seq"].as_u64().unwrap() >= start_seq,
        "GET /jobs shares comparable monotonic snapshot_seq with job WS frames: http={mid_http} ws={start}"
    );
    for k in [
        "snapshot_seq",
        "light_depth",
        "light_dropped",
        "heavy_depth",
        "heavy_dropped",
        "heavy_completed",
        "heavy_failed",
    ] {
        assert!(start[k].is_u64(), "{k}: {start}");
    }
    gate.notify_one();
    let end = next_job(&mut rx).await.expect("an end event");
    assert_eq!(
        (
            end["phase"].as_str(),
            end["job"].as_str(),
            end["outcome"].as_str()
        ),
        (Some("end"), Some("test:one"), Some("ok")),
        "{end}"
    );
    assert_eq!(end["snapshot_epoch"].as_str(), Some(start_epoch));
    let end_seq = end["snapshot_seq"].as_u64().unwrap();
    assert!(
        end_seq > start_seq,
        "end frame snapshot_seq must advance past start: {start_seq} -> {end_seq}"
    );
    let after_resp = get(&c, "/api/ui/v1/jobs", Some(&c.cookie())).await;
    assert_eq!(after_resp.status(), StatusCode::OK);
    let after_http: Value = after_resp.json().await.unwrap();
    assert_eq!(after_http["snapshot_epoch"].as_str(), Some(start_epoch));
    assert!(after_http["snapshot_seq"].as_u64().unwrap() >= end_seq);
    assert!(end["ms"].is_u64(), "{end}");
    assert!(start["run"].is_u64(), "{start}");
    assert_eq!(end["run"], start["run"], "a run's start and end carry its id");
    // A burst of 300 jobs: paced and coalesced, the last event showing them all done.
    job_events_drained(&c, &mut rx).await;
    let before: Value = get(&c, "/api/ui/v1/jobs", Some(&c.cookie()))
        .await
        .json()
        .await
        .unwrap();
    let completed_before = before["heavy_completed"].as_u64().unwrap();
    let t0 = std::time::Instant::now();
    for i in 0..300 {
        c.state
            .scheduler
            .heavy
            .submit_fn("burst", &i.to_string(), Priority::P3, || async { Ok(()) });
    }
    let mut events = Vec::new();
    loop {
        match next_job(&mut rx).await {
            Ok(e) => {
                let last = e["phase"] == "end" && e["job"] == "burst:299";
                events.push(e);
                if last {
                    break;
                }
            }
            Err(_) => panic!("no end of the last job; got {} events", events.len()),
        }
    }
    let elapsed = t0.elapsed();
    let allowed = (elapsed.as_millis() / 100) as usize + 2;
    assert!(events.len() <= allowed, "{} events in {elapsed:?}", events.len());
    let sum = |k: &str| -> u64 { events.iter().map(|e| e[k].as_u64().unwrap()).sum() };
    assert!(sum("coalesced") > 0, "each end stands for its start");
    let max = picket_core::web::events::MAX_PENDING_JOB_REPORTS;
    assert!(
        sum("dropped") > 0,
        "300 jobs' ends overflow the {max} waiting: counted"
    );
    // Each of the 600 reports was sent, stood for by its job's end, or counted as dropped
    // (more if another job ran meanwhile).
    let total = events.len() as u64 + sum("coalesced") + sum("dropped");
    assert!(total >= 600, "{total} reports accounted for");
    let last = events.last().unwrap();
    // Core's own heavy jobs (a browser-list build) may be running or waiting by then.
    assert!(
        last["heavy_completed"].as_u64().unwrap() >= completed_before + 300,
        "the newest report comes last, every burst job done: {last}"
    );
    for e in job_events_drained(&c, &mut rx).await {
        // Other core jobs can start at any time. The burst's final event must stay final.
        assert!(e["kind"] != "burst", "a stale burst report: {e}");
    }
}

/// F7 (core.md §12: the UI routes on the client): an unknown non-API GET path is a client-side
/// route, served the UI document even when its last segment holds a dot (a device's address),
/// while a missing asset (under `assets/`, or a top-level file such as a script, icon or
/// manifest) is a 404 and never HTML; only GET and HEAD are served the document.
#[tokio::test(flavor = "multi_thread")]
async fn dotted_client_routes_get_the_ui_and_missing_assets_404() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    for path in [
        "/clients/device/192.168.1.20",
        "/logs/qname/example.com",
        "/feeds/hagezi-tif",
        "/settings",
    ] {
        let r = get(&c, path, Some(&pw)).await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html"),
            "{path}"
        );
    }
    for path in [
        "/assets/missing-abc123.js",
        "/assets/sub/missing.css",
        "/assets/missing",
        "/missing.js",
        "/favicon.ico",
        "/robots.txt",
        "/site.webmanifest",
    ] {
        let r = get(&c, path, Some(&pw)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        let body = r.text().await.unwrap();
        assert!(!body.contains("<html"), "{path}: {body}");
    }
    let r = ui(&c, reqwest::Method::POST, "/clients/device/192.168.1.20")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "a POST to a client route");
}

/// X2 (api.md §7 `job` events; README §2 Bounded): the reports of a burst are coalesced per job
/// (a job's end stands for its start not sent yet), never across jobs: each job's end reaches the
/// bus, a failure included, while the events stay paced.
#[tokio::test(flavor = "multi_thread")]
async fn job_events_never_lose_another_jobs_end() {
    use picket_core::scheduler::Priority;
    let (c, mut rx) = quiet_core().await;
    let g1 = std::sync::Arc::new(tokio::sync::Notify::new());
    let g2 = std::sync::Arc::new(tokio::sync::Notify::new());
    let (a, b) = (g1.clone(), g2.clone());
    c.state
        .scheduler
        .heavy
        .submit_fn("gate", "g", Priority::P0, move || async move {
            a.notified().await;
            Ok(())
        });
    loop {
        let e = next_job(&mut rx).await.expect("the gate's start");
        if e["job"] == "gate:g" {
            break;
        }
    }
    // Within one gap: the gate ends, a quick job starts and fails, a long one starts.
    c.state
        .scheduler
        .heavy
        .submit_fn("quick", "x", Priority::P1, || async { anyhow::bail!("x failed") });
    c.state
        .scheduler
        .heavy
        .submit_fn("long", "y", Priority::P2, move || async move {
            b.notified().await;
            Ok(())
        });
    let t0 = std::time::Instant::now();
    g1.notify_one();
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let e = next_job(&mut rx).await.expect("the burst's events");
        seen.push((
            e["phase"].as_str().unwrap().to_string(),
            e["job"].as_str().unwrap().to_string(),
            e["outcome"].as_str().map(str::to_string),
            e["coalesced"].as_u64().unwrap(),
            e["dropped"].as_u64(),
        ));
    }
    let elapsed = t0.elapsed();
    g2.notify_one();
    let names: Vec<_> = seen
        .iter()
        .map(|(p, j, o, _, _)| (p.as_str(), j.as_str(), o.as_deref()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("end", "gate:g", Some("ok")),
            ("end", "quick:x", Some("failed")),
            ("start", "long:y", None),
        ],
        "{seen:?}"
    );
    assert_eq!(seen[1].3, 1, "the quick job's end stands for its start: {seen:?}");
    assert!(seen.iter().all(|s| s.4 == Some(0)), "nothing dropped: {seen:?}");
    assert!(
        elapsed >= picket_core::web::events::JOB_EVENT_GAP * 2,
        "paced: {elapsed:?}"
    );
}

/// X5 (README §2 JSON everywhere; api.md §7 error shape): a query or path value the UI API can't
/// read is answered with the API's JSON error object, on the import endpoints and every other.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_query_and_path_values_get_the_json_error_shape() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let check = |what: String, r: reqwest::Response| async move {
        let st = r.status();
        let ct = r
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let text = r.text().await.unwrap();
        assert_eq!(st, StatusCode::BAD_REQUEST, "{what}: {text}");
        assert!(ct.starts_with("application/json"), "{what}: {ct} {text}");
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        assert_eq!(v["error"]["code"], "bad_request", "{what}: {text}");
        assert!(
            v["error"]["message"].as_str().is_some_and(|m| !m.is_empty()),
            "{what}: {text}"
        );
    };
    for path in [
        "/api/ui/v1/feeds/import?id=p&redirects=maybe",
        "/api/ui/v1/feeds/import?id=p&format=nope",
        "/api/ui/v1/feeds/m/import?mode=merge&browser_changes=maybe",
    ] {
        let r = ui(&c, reqwest::Method::POST, path)
            .header("content-type", "text/plain")
            .body("a.example\n")
            .send()
            .await
            .unwrap();
        check(format!("POST {path}"), r).await;
    }
    for path in [
        "/api/ui/v1/feeds?limit=lots",
        "/api/ui/v1/alerts?limit=-1",
        "/api/ui/v1/alerts/not-a-number",
        "/api/ui/v1/feeds/m/runs/not-a-number",
    ] {
        check(format!("GET {path}"), get(&c, path, Some(&pw)).await).await;
    }
}

/// `GET identity`'s `plain_http`, over `scheme`.
async fn plain_http_over(c: &Core, scheme: &str) -> Value {
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base(scheme)))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json::<Value>().await.unwrap()["plain_http"].clone()
}

/// `PUT settings` with `patch`, over `scheme`.
async fn save_settings_over(c: &Core, scheme: &str, patch: Value) {
    let r = client()
        .put(format!("{}/api/ui/v1/settings", c.base(scheme)))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&patch)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cleartext_warning_follows_the_connection_until_a_restart() {
    // core.md §12: with `web.tls` off the UI warns that credentials cross the network in clear.
    // A saved `web.tls` change applies at the next start, so a plain-HTTP port keeps warning
    // after `managed` is saved, and a TLS port doesn't start warning when `off` is.
    let c = start_core(plain()).await;
    assert_eq!(plain_http_over(&c, "http").await, json!(true));
    save_settings_over(&c, "http", json!({"web": {"tls": "managed"}})).await;
    assert_eq!(c.state.settings().web.tls, picket_core::settings::WebTls::Managed);
    assert_eq!(plain_http_over(&c, "http").await, json!(true), "still cleartext");

    let t = start_core(None).await;
    assert_eq!(plain_http_over(&t, "https").await, json!(false));
    save_settings_over(&t, "https", json!({"web": {"tls": "off"}})).await;
    assert_eq!(plain_http_over(&t, "https").await, json!(false), "still TLS");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsupported_method_gets_the_error_shape_and_allow() {
    // api.md §7 (errors in the §2 shape) and RFC 9110 §15.5.6: a method a UI API route doesn't
    // take is a 405 with the routes' `Allow` and the JSON error body, nested entity routes too.
    let c = start_core(plain()).await;
    for (method, path, allowed) in [
        (reqwest::Method::DELETE, "/api/ui/v1/identity", vec!["GET"]),
        (reqwest::Method::PATCH, "/api/ui/v1/settings", vec!["GET", "PUT"]),
        (reqwest::Method::PATCH, "/api/ui/v1/profiles", vec!["GET", "POST"]),
    ] {
        let r = ui(&c, method.clone(), path)
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        let allow = r
            .headers()
            .get("allow")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        for m in allowed {
            assert!(
                allow.split(',').any(|a| a.trim() == m),
                "{method} {path}: Allow {allow:?}"
            );
        }
        let body: Value = r.json().await.unwrap_or(Value::Null);
        assert_eq!(
            body["error"]["code"], "method_not_allowed",
            "{method} {path}: {body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_addresses_are_hosts_but_never_in_the_certificate() {
    let c = start_core(None).await;
    let patch =
        json!({"web": {"addresses": ["192.168.42.5", "::ffff:192.168.42.5", "fd00::5", "203.0.113.5"]}});
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&patch)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        c.state.settings().web.addresses,
        ["192.168.42.5", "fd00::5", "203.0.113.5"]
    );
    let invalid = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"addresses": ["192.168.42.5/24"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        c.state.settings().web.addresses,
        ["192.168.42.5", "fd00::5", "203.0.113.5"]
    );
    let http1 = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .tls_danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    for (host, status) in [
        ("192.168.42.5:9999", StatusCode::OK),
        ("[::ffff:192.168.42.5]:9999", StatusCode::OK),
        ("[fd00::5]:9999", StatusCode::OK),
        ("203.0.113.5:9999", StatusCode::OK),
        ("picket.home.arpa:9999", StatusCode::OK),
        ("192.168.42.6:9999", StatusCode::FORBIDDEN),
        ("evil.example:9999", StatusCode::FORBIDDEN),
    ] {
        let r = http1
            .get(format!("{}/healthz", c.base("https")))
            .header("Host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "{host}");
    }
    for (authority, allowed) in [
        ("[fd00::5]:9999", true),
        ("[::ffff:192.168.42.5]:9999", true),
        ("evil.example:9999", false),
    ] {
        let request = axum::http::Request::builder()
            .uri(format!("https://{authority}/healthz"))
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            picket_core::web::protect::host_allowed(&c.state, &request),
            allowed,
            "{authority}"
        );
    }
    // The LAN CA signs names alone: opened by an address, the page has a certificate warning.
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(
            c.state.lanca.load().cert_der.clone(),
        ))
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    for (name, trusted) in [
        ("picket.home.arpa", true),
        ("192.168.42.5", false),
        ("fd00::5", false),
    ] {
        let tcp = tokio::net::TcpStream::connect(c.web()).await.unwrap();
        let server = rustls_pki_types::ServerName::try_from(name).unwrap();
        assert_eq!(connector.connect(server, tcp).await.is_ok(), trusted, "{name}");
    }
    // The links to HTTPS ports carry core's name; the root's the address the browser came by, as it
    // may not find core by name before it has the root.
    let port = c.info.web.downloads.port();
    let named = format!("https://picket.home.arpa:{port}");
    let links = |host| {
        let s = picket_core::web::service_urls(&c.state, Some(host), true);
        (s.downloads.unwrap(), s.root.unwrap())
    };
    let by_address = format!("https://192.168.42.5:{port}");
    assert_eq!(links("192.168.42.5"), (named.clone(), by_address));
    assert_eq!(links("picket.home.arpa"), (named.clone(), named));
}

/// With the operator's certificate (`web.tls = file`) for a name and the service ports bound to
/// one address, the links name the HTTPS ports by a name the certificate covers rather than by
/// the bind address it doesn't: the name the browser came by, or, when it came by address, the
/// first of the certificate's names the `Host` allowlist takes. A public downloads URL still wins.
#[tokio::test(flavor = "multi_thread")]
async fn file_certificate_links_use_the_name_it_covers() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    // Its first name isn't one of core's (`web.names`), so the Host allowlist would refuse it.
    let leaf = rcgen::CertificateParams::new(vec!["other.test".to_owned(), "core.home.arpa".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let files = tempfile::tempdir().unwrap();
    let (cert, key) = (files.path().join("web.crt"), files.path().join("web.key"));
    std::fs::write(&cert, leaf.pem()).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();
    let c = start_core(Some(json!({
        "web": {"tls": "file", "cert_file": cert, "key_file": key, "names": ["core.home.arpa"]},
        "downloads": {"bind": "127.0.0.1"},
        "metrics": {"enabled": true, "bind": "127.0.0.1"},
    })))
    .await;
    let w = c.info.web;
    let (downloads, metrics) = (w.downloads.port(), w.metrics.unwrap().port());
    let urls = |host: &str| {
        picket_core::web::service_urls(&c.state, Some(&format!("{host}:{}", w.admin.port())), true)
    };
    let named = urls("core.home.arpa");
    let base = format!("https://core.home.arpa:{downloads}");
    assert_eq!(named.downloads.as_deref(), Some(base.as_str()));
    assert_eq!(named.root.as_deref(), Some(base.as_str()));
    let metrics_url = format!("https://core.home.arpa:{metrics}/metrics");
    assert_eq!(named.metrics.as_deref(), Some(metrics_url.as_str()));
    // Each link passes a certificate check against the operator's CA.
    let http = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_pem(ca_cert.pem().as_bytes()).unwrap()])
        .resolve("core.home.arpa", std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .build()
        .unwrap();
    for (url, want) in [
        (format!("{base}/lanca/ca.crt"), Some(StatusCode::OK)),
        (format!("{base}/lists/none.txt"), None),
        (metrics_url, None),
    ] {
        let r = http
            .get(&url)
            .send()
            .await
            .unwrap_or_else(|e| panic!("{url}: {e:?}"));
        assert_ne!(r.status(), StatusCode::FORBIDDEN, "{url}");
        if let Some(want) = want {
            assert_eq!(r.status(), want, "{url}");
        }
    }
    let by_address = urls("127.0.0.1");
    assert_eq!(
        (&by_address.downloads, &by_address.metrics),
        (&named.downloads, &named.metrics)
    );
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"downloads": {"public_url": "https://files.example"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        urls("core.home.arpa").downloads.as_deref(),
        Some("https://files.example")
    );
}

/// A self-signed certificate for `name`: its DER, its PEM and its key's PEM.
fn file_pair(name: &str) -> (Vec<u8>, String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.der().to_vec(), cert.pem(), key.serialize_pem())
}

/// The operator's renewed certificate files (`web.tls = file`) are served without a restart, and
/// the links follow the names they cover. A pair that isn't complete keeps the one before, and an
/// open connection outlives the change.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewed_certificate_file_is_served_without_a_restart() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Conn = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
    let (old_der, old_cert, old_key) = file_pair("old.home.arpa");
    let (new_der, new_cert, new_key) = file_pair("new.home.arpa");
    let files = tempfile::tempdir().unwrap();
    let (cert, key) = (files.path().join("web.crt"), files.path().join("web.key"));
    std::fs::write(&cert, &old_cert).unwrap();
    std::fs::write(&key, &old_key).unwrap();
    let c = start_core(Some(json!({
        "web": {"tls": "file", "cert_file": cert, "key_file": key,
                "names": ["old.home.arpa", "new.home.arpa"]},
    })))
    .await;
    let port = c.info.web.admin.port();
    let connect = || async { handshake(port, &rustls::version::TLS13).await.unwrap() };
    let served = || async {
        let conn = connect().await;
        conn.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    };
    let downloads = || {
        let urls = picket_core::web::service_urls(&c.state, Some("127.0.0.1"), true);
        urls.downloads.unwrap()
    };
    // One request on an open connection, its whole answer read.
    async fn ask(conn: &mut Conn) {
        conn.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\nok\n") {
            assert_ne!(
                conn.read_buf(&mut answer).await.unwrap(),
                0,
                "the connection closed"
            );
        }
    }
    let reload = || picket_core::web::reload_file_cert(&c.state);
    let mut open = connect().await;
    ask(&mut open).await;
    assert!(!reload().unwrap(), "nothing changed");

    // The new certificate beside the old key (a tool replaces one file, then the other), then
    // half a file, then no file.
    std::fs::write(&cert, &new_cert).unwrap();
    assert!(reload().is_err(), "the key isn't the certificate's");
    std::fs::write(&key, &new_key[..new_key.len() / 2]).unwrap();
    assert!(reload().is_err(), "half a key");
    std::fs::remove_file(&key).unwrap();
    assert!(reload().is_err(), "no key");
    std::fs::write(&key, &new_key).unwrap();
    let damaged = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(&cert, format!("{new_cert}{damaged}")).unwrap();
    assert!(reload().is_err(), "a damaged intermediate certificate");
    assert_eq!(served().await, old_der, "the last good certificate");
    assert!(
        downloads().starts_with("https://old.home.arpa:"),
        "{}",
        downloads()
    );

    // Core looks at the files every minute, and when its names change.
    std::fs::write(&cert, &new_cert).unwrap();
    let names = json!({"web": {"names": ["old.home.arpa", "new.home.arpa", "ui.home.arpa"]}});
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings").json(&names);
    assert_eq!(r.send().await.unwrap().status(), StatusCode::OK);
    common::wait::poll("the new certificate", || async { served().await == new_der }).await;
    assert!(
        downloads().starts_with("https://new.home.arpa:"),
        "{}",
        downloads()
    );
    ask(&mut open).await;
}

/// A core started between a renewal's two writes, with the new certificate and the old key, serves
/// the pair once its key is there too.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_between_a_renewals_two_files_recovers() {
    let (_, _, old_key) = file_pair("core.home.arpa");
    let (_, new_cert, new_key) = file_pair("core.home.arpa");
    let files = tempfile::tempdir().unwrap();
    let (cert, key) = (files.path().join("web.crt"), files.path().join("web.key"));
    std::fs::write(&cert, &new_cert).unwrap();
    std::fs::write(&key, &old_key).unwrap();
    let c = start_core(Some(
        json!({"web": {"tls": "file", "cert_file": cert, "key_file": key}}),
    ))
    .await;
    let port = c.info.web.admin.port();
    assert!(handshake(port, &rustls::version::TLS13).await.is_none());
    std::fs::write(&key, &new_key).unwrap();
    assert!(picket_core::web::reload_file_cert(&c.state).unwrap());
    assert!(handshake(port, &rustls::version::TLS13).await.is_some());
    assert!(!picket_core::web::reload_file_cert(&c.state).unwrap());
}
