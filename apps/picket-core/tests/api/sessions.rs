//! UI sessions (#142, docs/decisions/0009, `web::session`): signing in and out, the cookie per
//! scheme, what a session's end looks like to the API and to an open UI WebSocket, fixation and
//! cross-site requests at sign-in and sign-out, and the expiry settings.

use crate::common;

use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

async fn get_session(base: &str, cookie: &str) -> reqwest::Response {
    client()
        .get(format!("{base}/api/ui/v1/session"))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap()
}

async fn sign_out(base: &str, cookie: Option<&str>) -> reqwest::Response {
    let mut r = client()
        .delete(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        r = r.header("cookie", c);
    }
    r.send().await.unwrap()
}

async fn code(r: reqwest::Response) -> String {
    let v: Value = r.json().await.unwrap();
    v["error"]["code"].as_str().unwrap_or_default().to_string()
}

fn set_cookie(r: &reqwest::Response) -> String {
    r.headers()
        .get("set-cookie")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_in_use_and_sign_out_over_tls() {
    let c = start_core(None).await; // managed TLS
    let base = c.base("https");
    let r = sign_in(&base, &c.init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    // The token travels only in the cookie: __Host- (Secure, Path=/, no Domain), HttpOnly,
    // SameSite=Strict, no lifetime of its own (the server ends it).
    let set = set_cookie(&r);
    let token = set_session(&r).unwrap();
    assert_eq!(token.len(), 43, "{set}");
    assert_eq!(
        set,
        format!("__Host-picket-session={token}; Path=/; HttpOnly; SameSite=Strict; Secure")
    );
    let body = r.text().await.unwrap();
    assert!(!body.contains(&token), "{body}");
    let view: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["user"], "admin");
    assert_eq!(view["provider"], "local");
    assert_eq!(view["idle_timeout_s"], 3600);
    let created: jiff::Timestamp = view["created_at"].as_str().unwrap().parse().unwrap();
    let expires: jiff::Timestamp = view["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        expires.duration_since(created),
        jiff::SignedDuration::from_hours(12)
    );

    let cookie = format!("__Host-picket-session={token}");
    let r = get_session(&base, &cookie).await;
    assert_eq!(r.status(), StatusCode::OK);
    let again: Value = r.json().await.unwrap();
    assert_eq!(again["created_at"], view["created_at"]);
    // Over TLS only the __Host- name counts: the plain one names nothing here.
    let r = get_session(&base, &format!("picket-session={token}")).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "unauthenticated");

    // Signing out ends it and clears the cookie; the ended cookie is then session_expired, an
    // answer that sets no cookie (#131: `a_late_session_expired_keeps_the_replacement_cookie`).
    let r = sign_out(&base, Some(&cookie)).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let cleared = set_cookie(&r);
    assert!(
        cleared.starts_with("__Host-picket-session=;") && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    let r = get_session(&base, &cookie).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(set_cookie(&r), "");
    assert_eq!(code(r).await, "session_expired");
    // Signing out without a session is fine too.
    assert_eq!(sign_out(&base, None).await.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        c.state.auth.sessions.count(),
        1,
        "only the harness's session is left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_uses_a_cookie_without_secure() {
    // web.tls off: a __Host- cookie needs Secure, which a browser drops over plain HTTP, so the
    // cookie is picket-session without it; the __Host- name counts only over TLS.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let r = sign_in(&base, &c.init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    let token = set_session(&r).unwrap();
    assert_eq!(
        set_cookie(&r),
        format!("picket-session={token}; Path=/; HttpOnly; SameSite=Strict")
    );
    assert_eq!(
        get_session(&base, &format!("picket-session={token}"))
            .await
            .status(),
        StatusCode::OK
    );
    let r = get_session(&base, &format!("__Host-picket-session={token}")).await;
    assert_eq!(code(r).await, "unauthenticated");
    let r = sign_out(&base, Some(&format!("picket-session={token}"))).await;
    assert_eq!(
        set_cookie(&r),
        "picket-session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    );
    // Behind a proxy that ends TLS (web.tls off, the page https://): the plain name core reads on
    // this connection, but Secure, so the browser never sends it in clear.
    let page = format!("https://127.0.0.1:{}", c.web().port());
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("Origin", &page)
        .json(&json!({"user": "admin", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let token = set_session(&r).unwrap();
    assert_eq!(
        set_cookie(&r),
        format!("picket-session={token}; Path=/; HttpOnly; SameSite=Strict; Secure")
    );
    // #131: there a password change renews it with the same attributes; a late answer to the
    // replaced cookie sets none; signing out expires it with the attributes it was set with.
    let old = format!("picket-session={token}");
    let r = client()
        .post(format!("{base}/api/ui/v1/account/password"))
        .header("cookie", &old)
        .header("X-Picket-UI", "1")
        .header("Origin", &page)
        .json(&json!({"current": c.init.password, "new": "a new long password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let renewed = set_session(&r).unwrap();
    assert_eq!(
        set_cookie(&r),
        format!("picket-session={renewed}; Path=/; HttpOnly; SameSite=Strict; Secure")
    );
    let r = get_session(&base, &old).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().get("set-cookie").is_none());
    let r = client()
        .delete(format!("{base}/api/ui/v1/session"))
        .header("cookie", format!("picket-session={renewed}"))
        .header("X-Picket-UI", "1")
        .header("Origin", &page)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        set_cookie(&r),
        "picket-session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0"
    );
    assert_eq!(
        code(get_session(&base, &format!("picket-session={renewed}")).await).await,
        "session_expired"
    );
}

/// #131: a request the browser sent with its cookie before a password change replaced that
/// cookie can be answered after the change's `Set-Cookie` arrived. Its `401 session_expired`
/// sets no cookie, so the browser keeps the replacement; signing out still clears the cookie.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_session_expired_keeps_the_replacement_cookie() {
    for (tls, scheme, name) in [
        (false, "http", "picket-session"),
        (true, "https", "__Host-picket-session"),
    ] {
        let c = start_core(if tls { None } else { plain() }).await;
        let base = c.base(scheme);
        let old = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
        let r = client()
            .post(format!("{base}/api/ui/v1/account/password"))
            .header("cookie", &old)
            .header("X-Picket-UI", "1")
            .json(&json!({"current": c.init.password, "new": "a new long password"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        let renewed = cookie_for(&set_session(&r).unwrap());
        // Requests still carrying the replaced cookie, a read and a change, answered late.
        let r = get_session(&base, &old).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(
            r.headers().get("set-cookie").is_none(),
            "{scheme}: {:?}",
            r.headers()
        );
        assert_eq!(code(r).await, "session_expired");
        let r = client()
            .put(format!("{base}/api/ui/v1/settings"))
            .header("cookie", &old)
            .header("X-Picket-UI", "1")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(
            r.headers().get("set-cookie").is_none(),
            "{scheme}: {:?}",
            r.headers()
        );
        // The replacement the browser holds still stands.
        assert_eq!(get_session(&base, &renewed).await.status(), StatusCode::OK);
        // Signing out expires the cookie, with the ended one as with the current one.
        for cookie in [&old, &renewed] {
            let r = sign_out(&base, Some(cookie)).await;
            assert_eq!(r.status(), StatusCode::NO_CONTENT);
            let cleared = set_cookie(&r);
            assert!(
                cleared.starts_with(&format!("{name}=;")) && cleared.contains("Max-Age=0"),
                "{cleared}"
            );
        }
        assert_eq!(code(get_session(&base, &renewed).await).await, "session_expired");
    }
}

/// #131: every answer of the UI API is `Cache-Control: no-store`, however it was answered (a
/// handler, the guard's refusals, a 401, a sign-in, an unknown endpoint), checked on the API
/// itself: whether a cache sits in front of core is the deployment's. Paths outside the API keep
/// their own policy.
#[tokio::test(flavor = "multi_thread")]
async fn every_ui_api_answer_is_no_store() {
    let c = start_core(None).await;
    let base = c.base("https");
    let api = |p: &str| format!("{base}/api/ui/v1{p}");
    let ended = cookie_for("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let cases: Vec<(&str, reqwest::RequestBuilder, StatusCode)> = vec![
        (
            "a read",
            client().get(api("/session")).header("cookie", c.cookie()),
            StatusCode::OK,
        ),
        (
            "data",
            client().get(api("/identity")).header("cookie", c.cookie()),
            StatusCode::OK,
        ),
        (
            "no session",
            client().get(api("/identity")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "an ended session",
            client().get(api("/identity")).header("cookie", &ended),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "an unknown endpoint",
            client().get(api("/no-such-thing")).header("cookie", c.cookie()),
            StatusCode::NOT_FOUND,
        ),
        (
            "a change without X-Picket-UI",
            client()
                .put(api("/settings"))
                .header("cookie", c.cookie())
                .json(&json!({})),
            StatusCode::FORBIDDEN,
        ),
        (
            "a refused sign-in",
            client()
                .post(api("/session"))
                .header("X-Picket-UI", "1")
                .json(&json!({"user": "admin", "password": "not the password"})),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a sign-in",
            client()
                .post(api("/session"))
                .header("X-Picket-UI", "1")
                .json(&json!({"user": "admin", "password": c.init.password})),
            StatusCode::OK,
        ),
        (
            "a sign-out",
            client().delete(api("/session")).header("X-Picket-UI", "1"),
            StatusCode::NO_CONTENT,
        ),
    ];
    for (what, req, want) in cases {
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), want, "{what}");
        let cc: Vec<_> = r.headers().get_all("cache-control").iter().collect();
        assert_eq!(cc, ["no-store"], "{what}");
    }
    // Outside the API: the LAN CA root keeps its own (none).
    let r = client()
        .get(format!("{}/lanca/ca.pem", c.downloads("https")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get("cache-control").is_none());
}

/// #131: a retried sign-out names the session it is for (`DELETE session?session=<id>`). Core ends
/// only that session: when the browser now presents another (another tab signed in and replaced the
/// cookie), nothing is ended and no cookie is set (`409 session_mismatch`); when it presents the
/// named session's cookie after that session ended, the stale cookie is cleared (`204`).
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_sign_out_ends_only_the_session_it_names() {
    let c = start_core(plain()).await;
    let base = c.base("http");
    let cookie = |t: &str| format!("picket-session={t}");
    let sign_in_as = || async { set_session(&sign_in(&base, &c.init.password).await).unwrap() };
    let id_of = |t: String| {
        let base = base.clone();
        async move {
            let v: Value = get_session(&base, &format!("picket-session={t}"))
                .await
                .json()
                .await
                .unwrap();
            v["id"].as_str().unwrap().to_string()
        }
    };
    let retry = |cookies: String, id: String| {
        let base = base.clone();
        async move {
            client()
                .delete(format!("{base}/api/ui/v1/session?session={id}"))
                .header("X-Picket-UI", "1")
                .header("cookie", cookies)
                .send()
                .await
                .unwrap()
        }
    };
    let a = sign_in_as().await;
    let b = sign_in_as().await;
    let (id_a, id_b) = (id_of(a.clone()).await, id_of(b.clone()).await);
    assert_eq!(id_a.len(), 22);
    assert_ne!(id_a, id_b);
    // The id is no credential: presented as a cookie, it names nothing.
    assert_eq!(
        code(get_session(&base, &cookie(&id_a)).await).await,
        "session_expired"
    );

    // The browser now holds B (another tab's sign-in): a retry for A ends nothing, sets no cookie.
    let r = retry(cookie(&b), id_a.clone()).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert!(r.headers().get("set-cookie").is_none());
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(code(r).await, "session_mismatch");
    assert_eq!(get_session(&base, &cookie(&a)).await.status(), StatusCode::OK);
    assert_eq!(get_session(&base, &cookie(&b)).await.status(), StatusCode::OK);

    // Both cookies presented at once, in either order: the cookie can't be cleared for A alone, so
    // nothing is ended and none is set.
    for cookies in [
        format!("{}; {}", cookie(&b), cookie(&a)),
        format!("{}; {}", cookie(&a), cookie(&b)),
    ] {
        let r = retry(cookies, id_a.clone()).await;
        assert_eq!(r.status(), StatusCode::CONFLICT);
        assert!(r.headers().get("set-cookie").is_none());
        assert_eq!(code(r).await, "session_mismatch");
        assert_eq!(get_session(&base, &cookie(&a)).await.status(), StatusCode::OK);
        assert_eq!(get_session(&base, &cookie(&b)).await.status(), StatusCode::OK);
    }

    // A retry for A with A's cookie alone ends A.
    let r = retry(cookie(&a), id_a.clone()).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(set_cookie(&r).contains("Max-Age=0"));
    assert_eq!(
        code(get_session(&base, &cookie(&a)).await).await,
        "session_expired"
    );
    assert_eq!(get_session(&base, &cookie(&b)).await.status(), StatusCode::OK);

    // Again for A, already ended, while the browser still presents A's cookie: true of A, the stale
    // cookie is cleared.
    let r = retry(cookie(&a), id_a.clone()).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(set_cookie(&r).contains("Max-Age=0"));
    assert_eq!(get_session(&base, &cookie(&b)).await.status(), StatusCode::OK);

    // A retry for B with B's cookie ends B; a sign-out naming nothing signs out what it presents.
    let r = retry(cookie(&b), id_b).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        code(get_session(&base, &cookie(&b)).await).await,
        "session_expired"
    );
    let d = sign_in_as().await;
    let r = sign_out(&base, Some(&cookie(&d))).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        code(get_session(&base, &cookie(&d)).await).await,
        "session_expired"
    );
}

/// #203: a retried sign-out that presents no cookie for the session it names can't confirm that
/// session ended (another tab's sign-out may have cleared the cookie while it stays live). Core ends
/// nothing and sets no cookie (`409 session_unconfirmed`), whether the request presents no cookie,
/// one that names nothing, or another session's that ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_sign_out_without_the_named_cookie_ends_nothing() {
    let c = start_core(plain()).await;
    let base = c.base("http");
    let cookie = |t: &str| format!("picket-session={t}");
    let a = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let b = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let id_a = get_session(&base, &cookie(&a))
        .await
        .json::<Value>()
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    // Another tab signs out B, which clears the browser's cookie.
    assert_eq!(
        sign_out(&base, Some(&cookie(&b))).await.status(),
        StatusCode::NO_CONTENT
    );
    for cookies in [None, Some(cookie("bogus")), Some(cookie(&b))] {
        let mut req = client()
            .delete(format!("{base}/api/ui/v1/session?session={id_a}"))
            .header("X-Picket-UI", "1");
        if let Some(cookies) = &cookies {
            req = req.header("cookie", cookies);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT, "{cookies:?}");
        assert!(r.headers().get("set-cookie").is_none(), "{cookies:?}");
        assert_eq!(code(r).await, "session_unconfirmed", "{cookies:?}");
        assert_eq!(get_session(&base, &cookie(&a)).await.status(), StatusCode::OK);
    }
}

/// Sign-in is read before there is a session,/// Sign-in is read before there is a session, and the password change checks a password: their
/// bodies are bounded at 8 KiB and 16 KiB rather than the API's 1 MiB, so stalled ones can't
/// hold much memory. A password at its length limit fits even with every character escaped.
#[tokio::test(flavor = "multi_thread")]
async fn credential_bodies_are_small() {
    let c = start_core(plain()).await;
    let base = c.base("http");
    let sign_in_raw = |body: String| {
        client()
            .post(format!("{base}/api/ui/v1/session"))
            .header("X-Picket-UI", "1")
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    let r = sign_in_raw(json!({"user": "admin", "password": "x".repeat(9 * 1024)}).to_string())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // 1024 characters, each written \u0061: read whole, and refused as the wrong password.
    let escaped = format!(r#"{{"user": "admin", "password": "{}"}}"#, "\\u0061".repeat(1024));
    let r = sign_in_raw(escaped).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "invalid_credentials");
    let r = client()
        .post(format!("{base}/api/ui/v1/account/password"))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&json!({"current": c.init.password, "new": "y".repeat(17 * 1024)}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // Nothing changed: the session stands.
    assert_eq!(get_session(&base, &c.cookie()).await.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_set_before_sign_in_never_becomes_the_session() {
    // Session fixation: core issues every token itself, so a value planted in the browser
    // beforehand names nothing, and signing in replaces whatever session the browser held.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let planted = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("cookie", format!("picket-session={planted}"))
        .json(&json!({"user": "admin", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mine = set_session(&r).unwrap();
    assert_ne!(mine, planted);
    let r = get_session(&base, &format!("picket-session={planted}")).await;
    assert_eq!(code(r).await, "session_expired");
    // Signing in again from a browser that holds a session ends the old one.
    let old = format!("picket-session={mine}");
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("cookie", &old)
        .json(&json!({"user": "admin", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    let new = set_session(&r).unwrap();
    assert_ne!(new, mine);
    assert_eq!(code(get_session(&base, &old).await).await, "session_expired");
    assert_eq!(
        get_session(&base, &format!("picket-session={new}"))
            .await
            .status(),
        StatusCode::OK
    );
    // A wrong password sets no cookie.
    let r = sign_in(&base, "not the password").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(set_session(&r).is_none());
    // Neither does an unknown field or another user.
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .json(&json!({"user": "admin", "password": c.init.password, "remember": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .json(&json!({"user": "root", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(code(r).await, "invalid_credentials");
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_in_and_out_need_the_mutation_guards() {
    // CSRF: a cross-site page can send a form post or a simple request without a preflight, but
    // not X-Picket-UI. Signing in (login CSRF) and out are mutations like any
    // other; the Origin rule is in web::mandatory_protections.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let url = format!("{base}/api/ui/v1/session");
    let form = format!("user=admin&password={}", c.init.password);
    // Without the header: 403, whatever the body. With it, a body that isn't JSON is the
    // endpoint's to refuse: 415.
    for (r, want) in [
        (
            client()
                .post(&url)
                .json(&json!({"user": "admin", "password": c.init.password})),
            StatusCode::FORBIDDEN,
        ),
        (
            client()
                .post(&url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form.clone()),
            StatusCode::FORBIDDEN,
        ),
        (
            client()
                .post(&url)
                .header("X-Picket-UI", "1")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form.clone()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            client()
                .post(&url)
                .header("X-Picket-UI", "1")
                .header("content-type", "text/plain")
                .body(json!({"user": "admin", "password": c.init.password}).to_string()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
    ] {
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), want);
        assert!(set_session(&r).is_none());
    }
    // A sign-out from another page ends nothing.
    let r = client()
        .delete(&url)
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(get_session(&base, &c.cookie()).await.status(), StatusCode::OK);
    // A GET never signs in or out.
    let r = client().get(format!("{url}?user=admin")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_limits_are_settings_that_apply_at_once() {
    let c = start_core(plain()).await;
    let base = c.base("http");
    let put = |patch: Value| {
        client()
            .put(format!("{base}/api/ui/v1/settings"))
            .header("cookie", c.cookie())
            .header("X-Picket-UI", "1")
            .json(&patch)
            .send()
    };
    let r = put(json!({"web": {"session_idle": "30m", "session_lifetime": "2h"}}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    let view: Value = get_session(&base, &c.cookie()).await.json().await.unwrap();
    assert_eq!(view["idle_timeout_s"], 1800);
    let created: jiff::Timestamp = view["created_at"].as_str().unwrap().parse().unwrap();
    let expires: jiff::Timestamp = view["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        expires.duration_since(created),
        jiff::SignedDuration::from_hours(2)
    );
    for bad in [
        json!({"web": {"session_idle": "1m"}}),
        json!({"web": {"session_idle": "3h", "session_lifetime": "2h"}}),
        json!({"web": {"session_lifetime": "31d"}}),
    ] {
        let r = put(bad.clone()).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

/// Opens the UI WebSocket over plain HTTP with `cookie`.
async fn open_events(
    c: &Core,
    cookie: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let port = c.web().port();
    let mut req = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", format!("http://127.0.0.1:{port}").parse().unwrap());
    req.headers_mut().insert("Cookie", cookie.parse().unwrap());
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

/// The close code the server ends `ws` with (frames before it are skipped); None if it stays
/// open for `wait`.
async fn close_code<S>(ws: &mut S, wait: Duration) -> Option<u16>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    tokio::time::timeout(wait, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(Some(f)))) => return u16::from(f.code),
                Some(Ok(Message::Close(None))) | None => return 1005,
                Some(Ok(_)) => {}
                Some(Err(e)) => panic!("{e}"),
            }
        }
    })
    .await
    .ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn ended_sessions_close_their_websockets() {
    // An open UI WebSocket can't outlive its session: signing out closes it at once with 4401
    // (the UI then shows its sign-in form), other sessions' sockets stay open, and a password
    // change closes every socket.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let a = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let b = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let mut ws_a = open_events(&c, &a).await;
    let mut ws_b = open_events(&c, &b).await;
    let mut ws_harness = open_events(&c, &c.cookie()).await;
    assert_eq!(sign_out(&base, Some(&a)).await.status(), StatusCode::NO_CONTENT);
    assert_eq!(close_code(&mut ws_a, Duration::from_secs(10)).await, Some(4401));
    assert_eq!(
        close_code(&mut ws_b, Duration::from_millis(500)).await,
        None,
        "b's session stands"
    );
    // A password change from b ends every session; b's browser gets a new one.
    let r = client()
        .post(format!("{base}/api/ui/v1/account/password"))
        .header("cookie", &b)
        .header("X-Picket-UI", "1")
        .json(&json!({"current": c.init.password, "new": "a new long password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let renewed = cookie_for(&set_session(&r).unwrap());
    assert_eq!(close_code(&mut ws_b, Duration::from_secs(10)).await, Some(4401));
    assert_eq!(
        close_code(&mut ws_harness, Duration::from_secs(10)).await,
        Some(4401)
    );
    // A new socket needs a current session.
    let mut ws = open_events(&c, &renewed).await;
    assert_eq!(close_code(&mut ws, Duration::from_millis(500)).await, None);
    let port = c.web().port();
    let mut req = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", format!("http://127.0.0.1:{port}").parse().unwrap());
    req.headers_mut().insert("Cookie", b.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => assert_eq!(resp.status().as_u16(), 401),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// A session that ends while its socket upgrades closes the socket at once, not at the next ping
/// (#94). The upgrade checks the session before its 101, and the socket's pump hears only the
/// ends after it subscribes: a sign-out between the two used to leave the socket open for up to
/// `PING`. The router is driven over a 16-byte pipe, so the server can't finish writing its 101,
/// and the pump can't start, until the client reads the rest; the sign-out goes in that window.
/// On a manual clock no ping comes, so only the pump's own check can close the socket.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_ended_during_the_upgrade_closes_its_websocket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;
    let time = picket_core::clock::ManualTime::new();
    let c = start_core_at(plain(), &time).await;
    let base = c.base("http");
    let port = c.web().port();
    let cookie = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let (mut client_end, server_end) = tokio::io::duplex(16);
    let peer: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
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
    client_end.write_all(req.as_bytes()).await.unwrap();
    let mut status = [0u8; 12];
    client_end.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 101", "the upgrade passed the session check");
    // The rest of the 101 is still in the pipe: the pump hasn't started.
    assert_eq!(
        sign_out(&base, Some(&cookie)).await.status(),
        StatusCode::NO_CONTENT
    );
    // Read the rest of the 101 a byte at a time, so no WebSocket frame is read with it.
    let mut tail = [0u8; 4];
    while &tail != b"\r\n\r\n" {
        tail.rotate_left(1);
        tail[3] = client_end.read_u8().await.unwrap();
    }
    conn.await.unwrap().unwrap();
    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        client_end,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    assert_eq!(close_code(&mut ws, Duration::from_secs(5)).await, Some(4401));
}

/// An expiry, which nothing signals, ends an open socket at its next ping: core checks the
/// session again on its clock every 20 s (`web::events::PING`), without counting it as a use.
/// Driven by a manual clock: nothing waits the hour.
#[tokio::test(flavor = "multi_thread")]
async fn an_expired_session_closes_its_websocket_at_the_next_ping() {
    let time = picket_core::clock::ManualTime::new();
    let c = start_core_at(plain(), &time).await;
    let base = c.base("http");
    let cookie = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    // Opening the socket half an hour later doesn't count as a use either.
    time.advance(Duration::from_secs(30 * 60));
    let mut ws = open_events(&c, &cookie).await;
    // Within web.session_idle (1 h) of the sign-in, the pings find it current.
    for _ in 0..3 {
        time.advance(picket_core::web::events::PING);
    }
    time.advance(Duration::from_secs(28 * 60));
    assert_eq!(close_code(&mut ws, Duration::from_millis(500)).await, None);
    // Past it, the next ping finds the session over: 4401.
    time.advance(Duration::from_secs(61));
    assert_eq!(close_code(&mut ws, Duration::from_secs(10)).await, Some(4401));
    // The pings didn't keep it alive: the API says it ended too.
    let r = get_session(&base, &cookie).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "session_expired");
}

/// #131: the UI's check of its session while its event socket can't connect
/// (`GET session?activity=false`) doesn't renew the session's idle time, so an idle page that
/// keeps retrying its socket doesn't keep the session alive; a plain `GET session` still counts
/// as a use, like any request. Driven by a manual clock (`web.session_idle` is 1 h).
#[tokio::test(flavor = "multi_thread")]
async fn a_status_check_is_not_activity() {
    let time = picket_core::clock::ManualTime::new();
    let c = start_core_at(plain(), &time).await;
    let base = c.base("http");
    let check = |cookie: String| {
        client()
            .get(format!("{base}/api/ui/v1/session?activity=false"))
            .header("cookie", cookie)
            .send()
    };
    let probed = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let used = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    time.advance(Duration::from_secs(50 * 60));
    // Within the idle time both stand; one is checked, the other read as usual.
    let r = check(probed.clone()).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let view: Value = r.json().await.unwrap();
    assert_eq!(view["user"], "admin");
    assert_eq!(get_session(&base, &used).await.status(), StatusCode::OK);
    // Checks every few minutes, as a socket's retries would: none renews the idle time.
    for _ in 0..2 {
        time.advance(Duration::from_secs(5 * 60));
        assert_eq!(check(probed.clone()).await.unwrap().status(), StatusCode::OK);
    }
    time.advance(Duration::from_secs(5 * 60) + Duration::from_secs(1));
    // 65 min since its sign-in, its last use: ended. The other was used 15 min ago: current.
    let r = check(probed.clone()).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().get("set-cookie").is_none());
    assert_eq!(code(r).await, "session_expired");
    assert_eq!(get_session(&base, &used).await.status(), StatusCode::OK);
    // `activity=true` (or left out) is an ordinary read, which renews the idle time: read 30 min
    // after the plain read just above, it carries the session past that read's own deadline.
    time.advance(Duration::from_secs(30 * 60));
    let r = client()
        .get(format!("{base}/api/ui/v1/session?activity=true"))
        .header("cookie", &used)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    time.advance(Duration::from_secs(59 * 60));
    // 89 min after the plain read, 59 after the `activity=true` one: current only if the latter renewed.
    assert_eq!(check(used.clone()).await.unwrap().status(), StatusCode::OK);
    let r = client()
        .get(format!("{base}/api/ui/v1/session?activity=maybe"))
        .header("cookie", &used)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(code(r).await, "bad_request");
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_password_changes_from_one_current_password() {
    // #142 (the password-change race): two changes made with the same current password, sent
    // together. One applies; the other is refused and changes nothing, so exactly one new
    // password signs in. How it is refused depends on where the first one's commit fell: 409
    // between its password check and its write, 403 between its session check and its password
    // check (the current password is the old one then), 401 before its session check.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let x = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let y = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    let change = |cookie: String, new: &'static str| {
        let (base, current) = (base.clone(), c.init.password.clone());
        tokio::spawn(async move {
            client()
                .post(format!("{base}/api/ui/v1/account/password"))
                .header("cookie", cookie)
                .header("X-Picket-UI", "1")
                .json(&json!({"current": current, "new": new}))
                .send()
                .await
                .unwrap()
                .status()
        })
    };
    let (one, two) = (
        change(x, "the first new password"),
        change(y, "the second new password"),
    );
    let (one, two) = (one.await.unwrap(), two.await.unwrap());
    let ok = [one, two]
        .iter()
        .filter(|s| **s == StatusCode::NO_CONTENT)
        .count();
    assert_eq!(ok, 1, "{one} {two}");
    for s in [one, two] {
        assert!(
            matches!(
                s,
                StatusCode::NO_CONTENT
                    | StatusCode::CONFLICT
                    | StatusCode::FORBIDDEN
                    | StatusCode::UNAUTHORIZED
            ),
            "{s}"
        );
    }
    let first = sign_in(&base, "the first new password").await.status() == StatusCode::OK;
    let second = sign_in(&base, "the second new password").await.status() == StatusCode::OK;
    assert!(first != second, "exactly one new password works");
    assert_eq!(first, one == StatusCode::NO_CONTENT);
    assert_eq!(
        sign_in(&base, &c.init.password).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_ends_every_session_and_an_offline_reset_applies_at_it() {
    // Sessions live in memory, so a restart ends them all. `picket-core passwd` runs only while
    // core is stopped (it takes the data directory's lock: datadir::one_process_per_data_directory),
    // so the reset password applies at the start that follows, with no session from before it.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let before = cookie_for(&set_session(&sign_in(&base, &c.init.password).await).unwrap());
    assert_eq!(get_session(&base, &before).await.status(), StatusCode::OK);
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    snapshot_dir(c.dir.path(), dir.path());
    let old_password = c.init.password.clone();
    drop(c);
    let o = run_bin(&[
        "passwd",
        "--data-dir",
        &dir.path().display().to_string(),
        "--generate",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    let reset = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let (state, info) = picket_core::run::start_with(dir.path(), stop.clone(), opts)
        .await
        .unwrap();
    let _stop = stop.drop_guard();
    assert_eq!(state.auth.sessions.count(), 0);
    let base = format!("http://127.0.0.1:{}", info.web.admin.port());
    let r = get_session(&base, &before).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "session_expired");
    assert_eq!(
        sign_in(&base, &old_password).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sign_in(&base, &reset).await.status(), StatusCode::OK);
}

/// #256: a retried sign-out that names its session and presents more than `MAX_PRESENTED` matching
/// cookies is refused for the overflow (`400`) before the named-session check, even when another
/// live session is among them: nothing is ended and no cookie is set.
#[tokio::test(flavor = "multi_thread")]
async fn a_named_sign_out_with_too_many_cookies_ends_nothing() {
    use picket_core::web::session::{MAX_PRESENTED, PLAIN_COOKIE};

    let c = start_core(plain()).await;
    let base = c.base("http");
    let tok_a = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let tok_b = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let cookie_a = format!("{PLAIN_COOKIE}={tok_a}");
    let cookie_b = format!("{PLAIN_COOKIE}={tok_b}");
    let v: Value = get_session(&base, &cookie_a).await.json().await.unwrap();
    let id_a = v["id"].as_str().unwrap().to_string();

    // A and B within the first 32 matching cookies, 33 in all.
    let bogus = (0..(MAX_PRESENTED - 1))
        .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let r = client()
        .delete(format!("{base}/api/ui/v1/session?session={id_a}"))
        .header("X-Picket-UI", "1")
        .header("cookie", format!("{cookie_a}; {cookie_b}; {bogus}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&r), "", "a refused named sign-out sets no cookie");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "bad_request");
    assert_eq!(
        v["error"]["message"],
        format!(
            "too many session cookies (more than {MAX_PRESENTED} matching cookies were presented); nothing was signed out"
        )
    );
    assert_eq!(get_session(&base, &cookie_a).await.status(), StatusCode::OK);
    assert_eq!(get_session(&base, &cookie_b).await.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_out_and_sign_in_handle_cookie_overflow_with_bounded_revocation() {
    use picket_core::web::session::{MAX_PRESENTED, PLAIN_COOKIE, TLS_COOKIE};

    let c = start_core(plain()).await;
    let base = c.base("http");
    let tok_a = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let tok_b = set_session(&sign_in(&base, &c.init.password).await).unwrap();
    let cookie_a = format!("{PLAIN_COOKIE}={tok_a}");
    let cookie_b = format!("{PLAIN_COOKIE}={tok_b}");

    // 1. POST /session with > MAX_PRESENTED (32 bogus + live session B at #33): refuses with
    //    400 bad_request, sets NO Set-Cookie, creates NO new session, and leaves session B intact.
    let bogus_32 = (0..MAX_PRESENTED)
        .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("cookie", format!("{bogus_32}; {cookie_b}"))
        .json(&json!({"user": "admin", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        set_cookie(&r),
        "",
        "refused sign-in must not set a session cookie"
    );
    assert_eq!(code(r).await, "bad_request");
    assert_eq!(get_session(&base, &cookie_a).await.status(), StatusCode::OK);
    assert_eq!(get_session(&base, &cookie_b).await.status(), StatusCode::OK);

    // 2. Ordinary auth still works when > 32 matching cookies are sent and session A is within
    //    the first 32.
    let extra = (0..MAX_PRESENTED)
        .map(|i| format!("{PLAIN_COOKIE}=b{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let over_auth = client()
        .get(format!("{base}/api/ui/v1/session"))
        .header("cookie", format!("{cookie_a}; {extra}"))
        .send()
        .await
        .unwrap();
    assert_eq!(over_auth.status(), StatusCode::OK);

    // 3. DELETE /session beyond MAX_PRESENTED (33 matching cookies across multiple Cookie headers,
    //    with live session A at #1 and live session B at #33, plus unrelated cookies): revokes
    //    session A (within the first 32 — every session auth inspects), still refuses with
    //    400 bad_request and NO Set-Cookie rather than confirming complete sign-out (session B at
    //    #33 was beyond the bound and remains active until presented within the bound).
    let mut req = client()
        .delete(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("cookie", format!("theme=dark; {TLS_COOKIE}=ignored; {cookie_a}"));
    let mid = (0..15)
        .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    req = req.header("cookie", mid);
    let tail = (15..31)
        .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    req = req.header("cookie", tail);
    req = req.header("cookie", format!("other=1; {cookie_b}"));
    let r = req.send().await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&r), "", "refused logout must not clear cookies");
    assert_eq!(code(r).await, "bad_request");
    assert_eq!(
        get_session(&base, &cookie_a).await.status(),
        StatusCode::UNAUTHORIZED,
        "session within the first 32 matching cookies must be revoked on overflow logout"
    );
    assert_eq!(
        get_session(&base, &cookie_b).await.status(),
        StatusCode::OK,
        "session beyond the 32-cookie bound was not inspected"
    );

    // 4. At the bound (exactly 32 matching cookies): POST /session succeeds and revokes session B,
    //    then DELETE /session at the bound succeeds with 204, clears cookie, and ends the new
    //    session.
    let bogus_31 = (0..(MAX_PRESENTED - 1))
        .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let r = client()
        .post(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header(
            "cookie",
            format!("u1=1; {TLS_COOKIE}=ignored; {bogus_31}; {cookie_b}"),
        )
        .json(&json!({"user": "admin", "password": c.init.password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tok_c = set_session(&r).unwrap();
    let cookie_c = format!("{PLAIN_COOKIE}={tok_c}");
    assert_eq!(
        get_session(&base, &cookie_b).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get_session(&base, &cookie_c).await.status(), StatusCode::OK);

    let mut req_ok = client()
        .delete(format!("{base}/api/ui/v1/session"))
        .header("X-Picket-UI", "1")
        .header("cookie", format!("u1=1; u2=2; {TLS_COOKIE}=ignored; {cookie_c}"));
    req_ok = req_ok.header("cookie", bogus_31);
    let r = req_ok.send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(set_cookie(&r).contains("Max-Age=0"));
    assert_eq!(
        get_session(&base, &cookie_c).await.status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Definite idempotent logout with missing or <=32 ended cookies still answers 204.
    assert_eq!(sign_out(&base, None).await.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        sign_out(&base, Some(&cookie_c)).await.status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn account_preferences_first_login_and_password_bounds() {
    let c = start_core(plain()).await;
    let base = c.base("http");

    // Unauthenticated reads and writes are refused.
    assert_eq!(
        client()
            .get(format!("{base}/api/ui/v1/account"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client()
            .put(format!("{base}/api/ui/v1/account/preferences"))
            .header("X-Picket-UI", "1")
            .json(&json!({"theme": "dark"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let r = sign_in(&base, &c.init.password).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookie = cookie_for(&set_session(&r).unwrap());

    // Fresh instance reports initial_password=true and theme=null (follow browser).
    let acct: Value = client()
        .get(format!("{base}/api/ui/v1/account"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acct["user"], "admin");
    assert_eq!(acct["provider"], "local");
    assert_eq!(acct["initial_password"], true);
    assert_eq!(acct["theme"], Value::Null);
    assert_eq!(acct["compact_rows"], false);
    assert!(acct["password_changed_at"].as_str().is_some());

    // Saving theme requires X-Picket-UI and validates values.
    assert_eq!(
        client()
            .put(format!("{base}/api/ui/v1/account/preferences"))
            .header("cookie", &cookie)
            .json(&json!({"theme": "dark"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for (bad, want) in [
        (json!({}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"theme": "auto"}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"theme": "blue"}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"theme": 123}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"compact_rows": null}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"compact_rows": 1}), StatusCode::UNPROCESSABLE_ENTITY),
        (
            json!({"theme": "dark", "extra": 1}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        assert_eq!(
            client()
                .put(format!("{base}/api/ui/v1/account/preferences"))
                .header("cookie", &cookie)
                .header("X-Picket-UI", "1")
                .json(&bad)
                .send()
                .await
                .unwrap()
                .status(),
            want,
            "{bad}"
        );
    }

    // Light, dark, and null round-trip cleanly.
    for want in [json!("dark"), json!("light"), Value::Null, json!("dark")] {
        let r = client()
            .put(format!("{base}/api/ui/v1/account/preferences"))
            .header("cookie", &cookie)
            .header("X-Picket-UI", "1")
            .json(&json!({"theme": want}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["theme"], want);
    }

    // Compact rows saves on its own and keeps the theme; a theme save keeps Compact rows.
    let put = |body: Value| {
        client()
            .put(format!("{base}/api/ui/v1/account/preferences"))
            .header("cookie", &cookie)
            .header("X-Picket-UI", "1")
            .json(&body)
            .send()
    };
    for on in [true, false, true] {
        let r = put(json!({"compact_rows": on})).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["compact_rows"], on);
        assert_eq!(body["theme"], "dark");
    }
    let r = put(json!({"theme": null})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["theme"], Value::Null);
    assert_eq!(body["compact_rows"], true);
    // Both in one body change both.
    let r = put(json!({"theme": "dark", "compact_rows": false}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(
        (&body["theme"], &body["compact_rows"]),
        (&json!("dark"), &json!(false))
    );
    let r = put(json!({"compact_rows": true})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Empty, control characters, and >1,024 UTF-8 bytes are rejected; 1,024 bytes and short passwords work.
    let over_utf8 = "é".repeat(513);
    for bad in ["", "a\nb", "a\tb", "a\0b", over_utf8.as_str()] {
        let r = client()
            .post(format!("{base}/api/ui/v1/account/password"))
            .header("cookie", &cookie)
            .header("X-Picket-UI", "1")
            .json(&json!({"current": c.init.password, "new": bad}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
    }

    // Exact 1,024 bytes succeeds, clears initial_password, preserves preferences, and signs in.
    let exact_1024 = "p".repeat(picket_core::web::auth::MAX_PASSWORD);
    let r = client()
        .post(format!("{base}/api/ui/v1/account/password"))
        .header("cookie", &cookie)
        .header("X-Picket-UI", "1")
        .json(&json!({"current": c.init.password, "new": exact_1024}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let cookie2 = cookie_for(&set_session(&r).unwrap());
    let acct: Value = client()
        .get(format!("{base}/api/ui/v1/account"))
        .header("cookie", &cookie2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acct["initial_password"], false);
    assert_eq!(acct["theme"], "dark");
    assert_eq!(acct["compact_rows"], true);

    // Short 1-character password also succeeds and works for sign-in.
    let r = client()
        .post(format!("{base}/api/ui/v1/account/password"))
        .header("cookie", &cookie2)
        .header("X-Picket-UI", "1")
        .json(&json!({"current": exact_1024, "new": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(sign_in(&base, "x").await.status(), StatusCode::OK);
    // Sign-in verification still refuses over-limit passwords without erroring.
    assert_eq!(
        sign_in(&base, &"x".repeat(picket_core::web::auth::MAX_PASSWORD + 1))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A backup whose client doesn't read on takes nothing from a sign-in or from live events, and is
/// whole once it is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_backup_leaves_sign_in_and_events_alone() {
    let c = start_core(plain()).await;
    let base = c.base("http");
    let mut ws = open_events(&c, &c.cookie()).await;
    let backup = stalling_client()
        .get(format!("{base}/api/ui/v1/instance/backup"))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(backup.status(), StatusCode::OK);
    assert_eq!(sign_in(&base, &c.init.password).await.status(), StatusCode::OK);
    bundles::put_entity(
        &c,
        "bundles",
        "seen",
        json!({"id": "seen", "name": "seen", "feeds": []}),
    )
    .await;
    let event = async {
        while let Some(m) = ws.next().await {
            if m.unwrap().to_text().is_ok_and(|t| t.contains("\"seen\"")) {
                return;
            }
        }
        panic!("the events ended");
    };
    tokio::time::timeout(Duration::from_secs(30), event)
        .await
        .expect("the change's event");
    assert!(!backup.bytes().await.expect("the whole backup").is_empty());
}
