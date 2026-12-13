//! The mandatory protections of core's HTTP ports, applied to every request in this order:
//!
//! 0. the audience ([`audience`]): a port answers `404` to the paths of another port's audience
//!    (`web::Listener`), before anything else;
//! 1. the `Host` allowlist (`web.names`, declared addresses and core's IPs; defeats DNS rebinding);
//! 2. no CORS: preflights are refused and no CORS header is ever sent;
//! 3. mutating requests need `X-Picket-UI: 1`, else `403` (a cross-site form can't send it, and
//!    a cross-origin script can't without a preflight core never approves), and, when the browser
//!    sends an `Origin`, the page's own ([`origin_allowed`]; a request without one passes, as
//!    non-browser clients send none). Each endpoint checks its body's media type itself
//!    (`web::media`: JSON, or a file as it is), `415` otherwise;
//! 4. a session (`web::session`) on `/api/ui/v1`, the UI WebSocket upgrade included, except
//!    signing in and out (`POST` and `DELETE /api/ui/v1/session`): `401` without one; then
//!    [`auth::authorize`](super::auth::authorize), `403` when the identity may not use the API.
//!    The UI's assets (they hold no data; the page shows its sign-in form when the API answers
//!    `401`), `/lists/*`, the LAN CA root, the extension downloads, `/healthz` and `/metrics` need
//!    no session.
//!
//! Core doesn't filter peers by address: which networks reach a port is decided by its bind
//! address and the network (a firewall, a Core VLAN).
//!
//! The Content-Security-Policy header goes on every response, and `Cache-Control: no-store` on
//! every `/api/ui/v1` response ([`headers`], a layer of every port's router).

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::Listener;
use super::error::ApiError;
use super::session::{self, Auth};
use crate::state::SharedState;

/// The CSP on every response.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// The peer address of a connection, put in each request's extensions by the server.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// Which port and auth rule a path falls under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathClass {
    /// Lists and LAN CA bootstrap on both download listeners.
    Lists,
    /// Extension packages require the main downloads listener.
    Extension,
    /// `/metrics`: the metrics port, no session.
    Metrics,
    /// `/healthz`: the administration port, no session.
    Health,
    /// `/api/ui/v1`, the UI WebSocket included: the administration port, and a session (but for
    /// signing in and out).
    Api,
    /// The UI's assets and client-side routes: the administration port, no session.
    Ui,
}

impl PathClass {
    /// Whether `listener` serves this class's paths.
    pub fn served_on(self, listener: Listener) -> bool {
        match listener {
            Listener::Admin => matches!(self, Self::Health | Self::Api | Self::Ui),
            Listener::Downloads => matches!(self, Self::Lists | Self::Extension),
            Listener::DownloadsHttp => self == Self::Lists,
            Listener::Metrics => self == Self::Metrics,
        }
    }
}

/// The UI API's path prefix.
const API: &str = "/api/ui/v1";
/// Signing in (`POST`) and out (`DELETE`): the API paths that need no session.
const SESSION: &str = "/api/ui/v1/session";

/// A path's class. It reads the path exactly as the router matches it (undecoded), so a path is
/// in [`PathClass::Api`] exactly when the API router serves it.
pub fn classify(path: &str) -> PathClass {
    if path == "/metrics" {
        PathClass::Metrics
    } else if path == "/healthz" {
        PathClass::Health
    } else if path.starts_with("/lists/") || path == "/lists" || path.starts_with("/lanca/") {
        PathClass::Lists
    } else if path.starts_with("/browser-extension/") {
        PathClass::Extension
    } else if path == API || path.strip_prefix(API).is_some_and(|rest| rest.starts_with('/')) {
        PathClass::Api
    } else {
        PathClass::Ui
    }
}

/// Whether a request signs in or out, the API's only requests without a session.
pub(crate) fn signs_in_or_out(method: &Method, path: &str) -> bool {
    path == SESSION && (method == Method::POST || method == Method::DELETE)
}

fn plain(status: StatusCode, text: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

/// The authority a request names: HTTP/2's `:authority`, else the `Host` header (port included).
pub fn request_authority(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    uri.authority().map(|a| a.as_str().to_string()).or_else(|| {
        headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
    })
}

/// True when the `Host` (or HTTP/2 `:authority`) names core: one of `web.names`, declared addresses or core's IPs.
pub fn host_allowed(state: &SharedState, req: &Request) -> bool {
    let authority = request_authority(req.uri(), req.headers());
    let Some(host) = authority.as_deref().and_then(crate::net::host_without_port) else {
        return false;
    };
    let settings = state.settings();
    if settings
        .web
        .names
        .iter()
        .any(|n| n.trim_end_matches('.').eq_ignore_ascii_case(&host))
    {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => {
            let ip = crate::net::canonical_ip(ip);
            settings
                .web
                .addresses
                .iter()
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .any(|c| crate::net::canonical_ip(c) == ip)
                || state
                    .core_ips()
                    .iter()
                    .any(|c| crate::net::canonical_ip(*c) == ip)
        }
        Err(_) => false,
    }
}

/// The header a page sends its dataset id in (`GET identity`'s `dataset`) with each change.
pub const DATASET_HEADER: &str = "x-picket-dataset";

/// Whether a request must carry `X-Picket-UI: 1` (step 4 of [`guard`]; the OpenAPI document's
/// `ui` security scheme marks the same operations).
pub(crate) fn is_mutating(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE)
}

/// The UI WebSocket's path (`web::events`).
const EVENTS_PATH: &str = "/api/ui/v1/events";

/// The protection middleware of every port.
pub async fn guard(State(state): State<SharedState>, mut req: Request, next: Next) -> Response {
    let class = classify(req.uri().path());
    let tls = session::conn_tls(&state, req.extensions().get::<super::ConnTls>());

    // 1. Host allowlist.
    if !host_allowed(&state, &req) {
        return plain(StatusCode::FORBIDDEN, "forbidden: unknown Host\n");
    }

    // 2. No CORS: preflights are refused.
    if req.method() == Method::OPTIONS {
        return plain(StatusCode::FORBIDDEN, "forbidden\n");
    }

    // 3. Mutations need X-Picket-UI: 1 and, from a browser, the page's own Origin.
    if is_mutating(req.method()) {
        let ui = req
            .headers()
            .get("x-picket-ui")
            .is_some_and(|v| v.as_bytes() == b"1");
        if !ui {
            return ApiError::forbidden("mutating requests need the X-Picket-UI: 1 header").into_response();
        }
        if let Some(origin) = req.headers().get(header::ORIGIN) {
            let host = request_authority(req.uri(), req.headers());
            if !origin_allowed(Some(origin.to_str().unwrap_or("")), host.as_deref(), tls) {
                return ApiError::forbidden("the request's Origin isn't this page's").into_response();
            }
        }
    }

    // 4. A session on the UI API, then authorization.
    if class == PathClass::Api && !signs_in_or_out(req.method(), req.uri().path()) {
        // The UI WebSocket's upgrade doesn't count as a use: an open socket isn't activity. Nor
        // does a `GET session?activity=false`: the UI's check while its socket can't connect.
        let touch =
            req.uri().path() != EVENTS_PATH && !session::SessionQuery::not_activity(req.method(), req.uri());
        match session::authenticate(&state, req.headers(), tls, touch) {
            Auth::Ok(a) => {
                if !super::auth::authorize(&a.identity) {
                    return ApiError::forbidden("this account may not use the UI API").into_response();
                }
                req.extensions_mut().insert(a);
            }
            Auth::Missing => return session::unauthenticated(false),
            Auth::Ended => return session::unauthenticated(true),
            Auth::Inconclusive => return session::policy_unavailable(),
        }
    }

    // 5. No change while the install this start runs is unconfirmed (decision record 0240): a
    // rollback would undo it. Confirmation follows the listeners within moments. Only on the UI
    // API, once the session is checked: other paths answer as their router does.
    if class == PathClass::Api
        && is_mutating(req.method())
        && !state.recovery.confirmed()
        && !signs_in_or_out(req.method(), req.uri().path())
    {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "starting",
            "core is finishing an instance recovery; try again in a moment",
        )
        .into_response();
    }

    // 6. A change from a page that read another dataset (decision record 0240): an instance
    // recovery replaced what it was made from. Checked once the session is: a recovery ends every
    // session, so a page of the replaced dataset is asked to sign in first, and the dataset is
    // never told to a request without one. Signing in and out change no data.
    if class == PathClass::Api
        && is_mutating(req.method())
        && let Some(d) = req.headers().get(DATASET_HEADER)
        && d.as_bytes() != state.recovery.dataset.as_bytes()
        && !signs_in_or_out(req.method(), req.uri().path())
    {
        return ApiError::new(
            StatusCode::CONFLICT,
            "dataset_replaced",
            "an instance recovery replaced the data this page read; reload it and make the change again",
        )
        .into_response();
    }
    next.run(req).await
}

/// A port answers `404` to the paths of another port's audience ([`PathClass::served_on`]),
/// before the other protections: the plain-HTTP port so never takes a sign-in or a session
/// cookie in clear, and the administration port serves no download.
pub async fn audience(State(listener): State<Listener>, req: Request, next: Next) -> Response {
    if !classify(req.uri().path()).served_on(listener) {
        return plain(StatusCode::NOT_FOUND, "not found\n");
    }
    next.run(req).await
}

/// Adds the CSP and a few hardening headers to every response, and `Cache-Control: no-store` to
/// every UI API response ([`PathClass::Api`]), whatever answered it: a handler, the guard's
/// refusals, a `401`. What the API answers belongs to a session, and whether a cache sits between
/// the browser and core (a proxy that ends TLS, a browser's own) depends on the deployment, so no
/// answer may be stored anywhere. It replaces any `Cache-Control` a handler set.
///
/// `Strict-Transport-Security` is intentionally omitted:
/// - browsers ignore HSTS for IP literals (RFC 6797 §8.1);
/// - for a name in `web.names`, HSTS rewrites `http://<name>:<downloads.http_port>/...` to
///   `https://` on the same port (RFC 6797 §8.3), breaking LAN-CA root bootstrap before the
///   browser trusts the CA;
/// - it removes click-through on certificate errors and outlives a switch to `web.tls = off`.
///
/// The TLS ports accept only TLS 1.3 and `downloads.http_port` serves only `/lists/*` and the
/// LAN CA root without authentication, so there is nothing to downgrade.
pub async fn headers(req: Request<Body>, next: Next) -> Response {
    let api = classify(req.uri().path()) == PathClass::Api;
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    if api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.remove(header::ACCESS_CONTROL_ALLOW_ORIGIN);
    r
}

/// Whether an `Origin` is the page's own: `https://` followed by the request's own authority
/// (`Host`, port included). With `web.tls` off, `http://` too, and `https://` still, since core
/// may then sit behind a proxy that ends TLS. A missing, `null` or other `Origin` is refused (the
/// UI WebSocket needs one; mutations check it only when the browser sends one).
pub fn origin_allowed(origin: Option<&str>, host: Option<&str>, tls: bool) -> bool {
    match (origin, host) {
        (Some(o), Some(h)) if !h.is_empty() => o
            .strip_prefix("https://")
            .or_else(|| if tls { None } else { o.strip_prefix("http://") })
            .is_some_and(|rest| rest.eq_ignore_ascii_case(h)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(classify("/lists/block-common.txt"), PathClass::Lists);
        assert_eq!(classify("/lanca/ca.crt"), PathClass::Lists);
        assert_eq!(classify("/metrics"), PathClass::Metrics);
        assert_eq!(classify("/healthz"), PathClass::Health);
        assert_eq!(classify("/api/ui/v1/profiles"), PathClass::Api);
        assert_eq!(classify("/api/ui/v1"), PathClass::Api);
        assert_eq!(classify("/api/ui/v1x"), PathClass::Ui);
        assert_eq!(classify("/"), PathClass::Ui);
        assert_eq!(classify("/listsx"), PathClass::Ui);
        assert!(signs_in_or_out(&Method::POST, "/api/ui/v1/session"));
        assert!(signs_in_or_out(&Method::DELETE, "/api/ui/v1/session"));
        assert!(!signs_in_or_out(&Method::GET, "/api/ui/v1/session"));
        assert!(!signs_in_or_out(&Method::POST, "/api/ui/v1/session/"));
    }

    /// Each port serves its own audience's paths only.
    #[test]
    fn each_listener_serves_its_audience() {
        use Listener::*;
        let on = |path: &str| {
            [Admin, Downloads, DownloadsHttp, Metrics]
                .into_iter()
                .filter(|l| classify(path).served_on(*l))
                .collect::<Vec<_>>()
        };
        for p in [
            "/",
            "/settings",
            "/browser-extension",
            "/healthz",
            "/api/ui/v1/identity",
        ] {
            assert_eq!(on(p), [Admin], "{p}");
        }
        for p in ["/lists/block.txt", "/lanca/ca.crt", "/lanca/ca.pem"] {
            assert_eq!(on(p), [Downloads, DownloadsHttp], "{p}");
        }
        assert_eq!(on("/browser-extension/x.zip"), [Downloads]);
        assert_eq!(on("/metrics"), [Metrics]);
    }

    #[test]
    fn origins() {
        assert!(origin_allowed(
            Some("https://core.home.arpa:8443"),
            Some("core.home.arpa:8443"),
            true
        ));
        assert!(!origin_allowed(
            Some("http://core.home.arpa:8443"),
            Some("core.home.arpa:8443"),
            true
        ));
        assert!(origin_allowed(
            Some("http://10.0.0.2:8443"),
            Some("10.0.0.2:8443"),
            false
        ));
        // With TLS off, a proxy may end TLS in front of core.
        assert!(origin_allowed(
            Some("https://core.home.arpa"),
            Some("core.home.arpa"),
            false
        ));
        // The port is part of the origin.
        assert!(!origin_allowed(
            Some("https://core.home.arpa:9443"),
            Some("core.home.arpa:8443"),
            true
        ));
        assert!(!origin_allowed(Some("null"), Some("core.home.arpa:8443"), false));
        assert!(!origin_allowed(
            Some("https://evil.example"),
            Some("core.home.arpa:8443"),
            true
        ));
        assert!(!origin_allowed(None, Some("core.home.arpa:8443"), true));
        assert!(!origin_allowed(
            Some("https://core.home.arpa:8443.evil"),
            Some("core.home.arpa:8443"),
            true
        ));
    }
}
