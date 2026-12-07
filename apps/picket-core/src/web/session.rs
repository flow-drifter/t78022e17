//! Browser sessions for the UI (core.md §12, docs/decisions/0009): how a browser stays signed in
//! once a verifier (`web::auth`) established who it is.
//!
//! **The credential.** Signing in creates a session and sends its token, 32 random bytes in
//! base64url, in a cookie: `__Host-picket-session` (`Secure; Path=/; HttpOnly; SameSite=Strict`)
//! over TLS, `picket-session` (the same without `Secure`) with `web.tls` off. Core reads only the
//! name that matches the connection's scheme. The token is never in a URL, a response body, a
//! log line or an export; core keeps only its BLAKE3 hash, in memory.
//!
//! **Lifetime.** A session ends `web.session_idle` after the last request that used it (from any
//! tab: there is no separate user-inactivity timer; the UI WebSocket and a `GET session` with
//! `activity=false`, the UI's check while its socket can't connect, don't count as activity) and `web.session_lifetime` after it began, whatever the activity. Both are read at
//! each check, so shortening them applies at once, also to the session that saved the change.
//! Signing out ends the session; a password change ends every session and gives the browser
//! that made it a new one; a restart ends every session (they live only in memory). At most
//! [`MAX_SESSIONS`] exist: a new one replaces the least recently used. Ages are read on core's
//! clock ([`crate::clock::Clock::instant`]), so a test can drive them.
//!
//! **A password change and a sign-in at once.** A sign-in reads the credential generation
//! before it reads the stored hash, and creates its session only if the generation is unchanged.
//! A password change commits its new hash and moves the generation on under one lock
//! ([`Sessions::change_credentials`]) that creating a session also takes. So a sign-in checked
//! against the old password either created its session before the commit (and the change ends
//! it) or finds the generation moved on and creates none: no session is ever created from the
//! old password after the new one is stored.
//!
//! **Answers.** `/api/ui/v1` without a session cookie is `401 unauthenticated`; with a cookie that
//! names no current session (ended, expired, from before a restart) it is
//! `401 session_expired`. That answer leaves the cookie alone: it may answer a request the
//! browser sent before a password change or sign-in in another request replaced its cookie, and
//! clearing it then would end the replacement. Only signing out clears it. Signing in
//! (`POST session`) and out (`DELETE session`) need no session. The UI's assets are public: they
//! hold no data, and the page shows its sign-in form when the API answers `401`. A UI WebSocket needs a session to
//! upgrade; core re-checks it every 20 s and when sessions end, and closes the socket with code
//! [`WS_SESSION_ENDED`] once it is gone.
//!
//! **CSRF and fixation.** Sign-in, sign-out and every other mutation carry `X-Picket-UI: 1` (a
//! CORS preflight core refuses), name an allowed `Host`, and, when the browser sends an
//! `Origin`, the page's own (`web::protect`); sign-in's body is JSON (`web::media`). The cookie is `SameSite=Strict`. Core issues
//! every token itself and replaces the browser's session at sign-in and at a password change, so
//! a token planted beforehand is never one that signs in.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::time::Instant;

use super::auth::{Identity, Refused};
use super::error::{ApiError, ApiJson};
use super::protect::PeerAddr;
use crate::clock::Clock;
use crate::state::SharedState;

/// Sessions at once; beyond it the least recently used one ends.
pub const MAX_SESSIONS: usize = 64;

/// The cookie over TLS: `__Host-` makes the browser require `Secure`, `Path=/` and no `Domain`.
pub const TLS_COOKIE: &str = "__Host-picket-session";
/// The cookie with `web.tls` off (a `__Host-` cookie needs `Secure`, which plain HTTP can't set).
pub const PLAIN_COOKIE: &str = "picket-session";

/// The largest sign-in body (`POST session`), read before there is a session: a password of
/// [`super::auth::MAX_PASSWORD`] bytes even with every character `\u`-escaped, and the rest. The
/// API-wide bound (1 MiB) would let stalled sign-ins hold that much each until their deadline.
pub const SIGN_IN_BODY_LIMIT: usize = 8 * 1024;

/// The UI WebSocket's close code when its session ended (the UI shows its sign-in form).
pub const WS_SESSION_ENDED: u16 = 4401;

/// A session's key: the BLAKE3 hash of its token.
pub type Key = [u8; 32];

struct Entry {
    identity: Identity,
    created: Instant,
    created_at: Timestamp,
    last_used: Instant,
}

#[derive(Default)]
struct Store {
    map: HashMap<Key, Entry>,
}

/// What [`Sessions::check`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Valid(Authenticated),
    /// A token was presented, but it names no current session.
    Ended,
}

/// An authenticated request: who, and through which session. The guard puts it in the request's
/// extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authenticated {
    pub identity: Identity,
    pub key: Key,
    pub created_at: Timestamp,
}

/// The session store (in memory).
#[derive(Clone)]
pub struct Sessions {
    store: Arc<Mutex<Store>>,
    /// The credential generation: it moves on with every password change, ending every session.
    /// A change holds this lock across its commit and the move; [`Sessions::create`] holds it
    /// while it checks and inserts (lock order: this, then `store`). Requests' checks don't take
    /// it, so a change's commit delays only sign-ins.
    credentials: Arc<Mutex<u64>>,
    /// Counts the ends of sessions other than by expiry (sign-out, password change), so open UI
    /// WebSockets re-check theirs at once.
    ended: Arc<watch::Sender<u64>>,
    clock: Arc<Clock>,
}

impl Default for Sessions {
    /// On the system clock.
    fn default() -> Self {
        Self::new(Arc::default())
    }
}

/// The session lifetime settings, as a check reads them.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub idle: Duration,
    pub lifetime: Duration,
}

impl Limits {
    pub fn of(s: &crate::settings::Settings) -> Self {
        Self {
            idle: s.web.session_idle.as_duration(),
            lifetime: s.web.session_lifetime.as_duration(),
        }
    }
}

fn key_of(token: &str) -> Option<Key> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .filter(|r| r.len() == 32)?;
    Some(*blake3::hash(&raw).as_bytes())
}

impl Sessions {
    /// An empty store whose ages `clock` measures.
    pub fn new(clock: Arc<Clock>) -> Self {
        Self {
            store: Arc::new(Mutex::new(Store::default())),
            credentials: Arc::new(Mutex::new(0)),
            ended: Arc::new(watch::channel(0).0),
            clock,
        }
    }

    /// The generation lock. A poisoned one is still sound: it guards a counter that is only ever
    /// incremented.
    fn credentials(&self) -> std::sync::MutexGuard<'_, u64> {
        self.credentials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The credential generation now. A sign-in reads it before it reads the stored hash and
    /// passes it to [`Self::create`].
    pub fn generation(&self) -> u64 {
        *self.credentials()
    }

    /// Creates a session for `identity` and returns its token, unless the credentials changed
    /// since `generation` was read (the password it was verified against is no longer current).
    /// The check and the insert hold the generation lock, so no change commits between them.
    pub fn create(
        &self,
        identity: Identity,
        generation: u64,
        limits: Limits,
    ) -> Option<(String, Authenticated)> {
        let credentials = self.credentials();
        if *credentials != generation {
            return None;
        }
        let mut s = self.store.lock().ok()?;
        let now = self.clock.instant();
        s.map.retain(|_, e| live(e, now, limits));
        let evicted = s.map.len() >= MAX_SESSIONS
            && s.map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k)
                .is_some_and(|oldest| s.map.remove(&oldest).is_some());
        if evicted {
            tracing::info!(
                max = MAX_SESSIONS,
                "a UI session ended to make room for a new one: the least recently used"
            );
            // Its WebSockets close now rather than at their next ping.
            self.ended.send_modify(|n| *n += 1);
        }
        let raw = crate::util::random_bytes::<32>();
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let key = *blake3::hash(&raw).as_bytes();
        let created_at = self.clock.now();
        s.map.insert(
            key,
            Entry {
                identity: identity.clone(),
                created: now,
                created_at,
                last_used: now,
            },
        );
        Some((
            token,
            Authenticated {
                identity,
                key,
                created_at,
            },
        ))
    }

    /// The session `token` names, if it is current under `limits`; `touch` counts this as a use
    /// (requests do; the WebSocket's re-checks don't). An ended or expired session is removed.
    pub fn check(&self, token: &str, limits: Limits, touch: bool) -> Check {
        match key_of(token) {
            Some(key) => self.check_key(&key, limits, touch),
            None => Check::Ended,
        }
    }

    /// [`Self::check`] by key.
    pub fn check_key(&self, key: &Key, limits: Limits, touch: bool) -> Check {
        let Ok(mut s) = self.store.lock() else {
            return Check::Ended;
        };
        let now = self.clock.instant();
        let Some(e) = s.map.get_mut(key) else {
            return Check::Ended;
        };
        if !live(e, now, limits) {
            s.map.remove(key);
            return Check::Ended;
        }
        if touch {
            e.last_used = now;
        }
        Check::Valid(Authenticated {
            identity: e.identity.clone(),
            key: *key,
            created_at: e.created_at,
        })
    }

    /// Ends one session (sign-out).
    pub fn end(&self, key: &Key) {
        let removed = self.store.lock().is_ok_and(|mut s| s.map.remove(key).is_some());
        if removed {
            self.ended.send_modify(|n| *n += 1);
        }
    }

    /// Runs a credential change's `commit` and, if it succeeds, moves the credential generation
    /// on and ends every session, all under the generation lock: no session is created between
    /// the commit and the move (a sign-in verified against the old password creates none after
    /// it). Holding a lock across the commit is the price: sign-ins wait for it, requests don't.
    pub fn change_credentials<T, E>(&self, commit: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let mut credentials = self.credentials();
        let out = commit()?;
        *credentials += 1;
        if let Ok(mut s) = self.store.lock() {
            s.map.clear();
        }
        drop(credentials);
        self.ended.send_modify(|n| *n += 1);
        Ok(out)
    }

    /// Moves the credential generation on and ends every session, with nothing to commit.
    pub fn end_all(&self) {
        let _ = self.change_credentials(|| Ok::<(), std::convert::Infallible>(()));
    }

    /// Changes whenever sessions end other than by expiry. Every end removes the session before
    /// it moves this on, so a subscriber that checks its session right after subscribing misses
    /// none: an end before the subscription shows in the check, one after it in the receiver.
    pub fn ended(&self) -> watch::Receiver<u64> {
        self.ended.subscribe()
    }

    /// Sessions held (tests).
    #[doc(hidden)]
    pub fn count(&self) -> usize {
        self.store.lock().map(|s| s.map.len()).unwrap_or(0)
    }
}

fn live(e: &Entry, now: Instant, limits: Limits) -> bool {
    now.duration_since(e.last_used) <= limits.idle && now.duration_since(e.created) <= limits.lifetime
}

/// The cookie name for a connection's scheme.
pub fn cookie_name(tls: bool) -> &'static str {
    if tls { TLS_COOKIE } else { PLAIN_COOKIE }
}

/// The most session tokens one request is checked for. A browser sends more than one cookie of a
/// name when another site of the same host name (a sibling port, or a parent domain for the plain
/// cookie) planted one; each is checked, so planted ones can't hide the real one unless there are
/// more than this many (each check is a hash and a lookup).
pub const MAX_PRESENTED: usize = 32;

/// The session tokens a request presents under the cookie name of its scheme (a browser may send
/// more than one cookie of a name, and HTTP/2 splits `Cookie` into several fields), at most
/// [`MAX_PRESENTED`].
pub fn tokens(headers: &HeaderMap, tls: bool) -> Vec<String> {
    let name = cookie_name(tls);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(n, _)| *n == name)
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
        .take(MAX_PRESENTED)
        .collect()
}

/// Whether the page that sent the request is `https://` (its `Origin`). With `web.tls` off behind
/// a proxy that ends TLS, the session cookie is then still `Secure` (under the plain name, the one
/// core reads on that connection), so the browser never sends it over plain HTTP.
pub fn https_page(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.starts_with("https://"))
}

/// `Set-Cookie` for a new session's token: `Secure` over TLS, or when the page is `https://`
/// ([`https_page`]).
pub fn set_cookie(tls: bool, https_page: bool, token: &str) -> HeaderValue {
    let secure = if tls || https_page { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Strict{secure}",
        cookie_name(tls)
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// `Set-Cookie` that removes the session cookie: the name, path and attributes [`set_cookie`]
/// gives it, `Secure` included (over TLS, or when the page is `https://` behind a proxy that ends
/// TLS), and `Max-Age=0`.
pub fn clear_cookie(tls: bool, https_page: bool) -> HeaderValue {
    HeaderValue::from_static(match (tls, https_page) {
        (true, _) => "__Host-picket-session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0",
        (false, true) => "picket-session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0",
        (false, false) => "picket-session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
    })
}

/// How a request stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Auth {
    Ok(Authenticated),
    /// No session cookie.
    Missing,
    /// A session cookie that names no current session.
    Ended,
}

/// The session a request presents, checked (and used, when `touch`).
pub fn authenticate(state: &SharedState, headers: &HeaderMap, tls: bool, touch: bool) -> Auth {
    let presented = tokens(headers, tls);
    if presented.is_empty() {
        return Auth::Missing;
    }
    let limits = Limits::of(&state.settings());
    for t in &presented {
        if let Check::Valid(a) = state.auth.sessions.check(t, limits, touch) {
            return Auth::Ok(a);
        }
    }
    Auth::Ended
}

/// The `401` for a request without a current session: `session_expired` when it presented one,
/// else `unauthenticated`. Neither sets a cookie: the request may have been sent before another
/// one (a sign-in, a password change) gave the browser a new session, and a `Set-Cookie` here
/// could land after that one's and end it. A stale cookie names nothing and is replaced at the
/// next sign-in; signing out ([`logout`]) is what clears it.
pub fn unauthenticated(ended: bool) -> Response {
    if ended {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "session_expired",
            "the session ended (signed out, expired, the password changed or core restarted); sign in again",
        )
        .into_response()
    } else {
        ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first").into_response()
    }
}

/// Whether the connection uses TLS (`web::ConnTls`; the setting when the extension is missing).
pub fn conn_tls(state: &SharedState, conn: Option<&super::ConnTls>) -> bool {
    match conn {
        Some(super::ConnTls(t)) => *t,
        None => state.settings().web.tls != crate::settings::WebTls::Off,
    }
}

/// A sign-in.
#[derive(Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// The account: `admin`.
    pub user: String,
    /// Its password.
    pub password: String,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The session a request used.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SessionView {
    /// The account: `admin`.
    pub user: String,
    /// What verified its credentials: `local` (the administrator's password in core).
    pub provider: String,
    /// When the session began: the sign-in, or the password change that replaced it.
    pub created_at: String,
    /// When it ends however active it is: `created_at` plus `web.session_lifetime` as set now.
    pub expires_at: String,
    /// `web.session_idle` in seconds: the session ends this long after its last request.
    pub idle_timeout_s: u64,
    /// This session's identifier: not a credential (derived one way from the session's key, it
    /// signs in as nothing and reveals nothing of the token), so a page can name the session a
    /// sign-out is for (`DELETE session?session=`). Two sessions don't share one.
    pub id: String,
}

impl SessionView {
    pub fn of(a: &Authenticated, limits: Limits) -> Self {
        let lifetime = jiff::SignedDuration::try_from(limits.lifetime).unwrap_or(jiff::SignedDuration::MAX);
        Self {
            user: a.identity.subject.clone(),
            provider: a.identity.provider.as_str().to_string(),
            created_at: crate::util::ts(&a.created_at),
            expires_at: a
                .created_at
                .checked_add(lifetime)
                .map(|t| crate::util::ts(&t))
                .unwrap_or_default(),
            idle_timeout_s: limits.idle.as_secs(),
            id: session_id(&a.key),
        }
    }
}

/// The identifier of the session with key `key` (`SessionView::id`): 128 bits derived one way
/// from the key (itself a hash of the token), in base64url.
pub fn session_id(key: &Key) -> String {
    let derived = blake3::derive_key("picket-core 2026-12 UI session identifier", key);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&derived[..16])
}

/// The answer to a refused sign-in: `401 invalid_credentials`, or `429`/`503` with `Retry-After`.
pub fn refused(r: Refused) -> Response {
    let (status, code, msg, retry) = match r {
        Refused::Blocked(d) => (
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "too many failed sign-ins; try again later",
            d.as_secs().max(1),
        ),
        Refused::Throttled => (
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "too many password checks from this address at once; try again",
            1,
        ),
        Refused::Busy => (
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many password checks at once; try again",
            2,
        ),
        Refused::Failed => {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "wrong user or password",
            )
            .into_response();
        }
    };
    let mut resp = ApiError::new(status, code, msg).into_response();
    if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn peer_ip(peer: Option<axum::Extension<PeerAddr>>) -> std::net::IpAddr {
    peer.map(|p| p.0.0.ip())
        .unwrap_or(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
}

/// `POST session`: signs in. A session the request presented ends once the password is
/// accepted, before the new one is created (so at [`MAX_SESSIONS`] it is the one that makes
/// room), and the browser holds only the new one.
pub async fn login(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    conn: Option<axum::Extension<super::ConnTls>>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Login>,
) -> Response {
    let tls = conn_tls(&s, conn.as_ref().map(|c| &c.0));
    let limits = Limits::of(&s.settings());
    let ip = peer_ip(peer);
    let presented = match authenticate(&s, &headers, tls, false) {
        Auth::Ok(old) => Some(old.key),
        Auth::Missing | Auth::Ended => None,
    };
    match s
        .auth
        .login(ip, &body.user, &body.password, limits, presented.as_ref())
        .await
    {
        Ok((token, a)) => {
            tracing::info!(peer = %ip, user = %a.identity.subject, "signed in to the UI");
            let mut r = Json(SessionView::of(&a, limits)).into_response();
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(tls, https_page(&headers), &token));
            r
        }
        Err(r) => refused(r),
    }
}

/// `GET session`'s query string.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct SessionQuery {
    /// `false`: this read doesn't count as a use of the session, so its idle time isn't renewed
    /// (the UI's check of its session while its event socket can't connect, which an idle page
    /// would otherwise repeat for as long as it stays open). Left out or `true`: a request like
    /// any other.
    pub activity: Option<bool>,
}

impl SessionQuery {
    /// Whether a request is a `GET session` that asks not to count as activity
    /// (`activity=false`). The guard reads it before checking the session; one whose query
    /// string can't be read counts as activity (and the handler refuses it: `400`).
    pub fn not_activity(method: &axum::http::Method, uri: &axum::http::Uri) -> bool {
        method == axum::http::Method::GET
            && uri.path() == "/api/ui/v1/session"
            && axum::extract::Query::<Self>::try_from_uri(uri).is_ok_and(|q| q.0.activity == Some(false))
    }
}

/// `GET session`: the session this request used (the guard has checked it, without counting it as
/// a use when the query says `activity=false`).
pub async fn current(
    State(s): State<SharedState>,
    auth: Option<axum::Extension<Authenticated>>,
    super::error::ApiQuery(_): super::error::ApiQuery<SessionQuery>,
) -> Result<Json<SessionView>, ApiError> {
    let a =
        auth.ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first"))?;
    Ok(Json(SessionView::of(&a.0, Limits::of(&s.settings()))))
}

/// `DELETE session`'s query string.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct SignOutQuery {
    /// The session this sign-out is for (`SessionView::id`), when it retries one that wasn't
    /// confirmed: core then ends only that session. When the request presents any other current
    /// session (another tab signed in since, replacing the browser's cookie, or beside it), nothing
    /// is ended and no cookie is set: `409 session_mismatch`. Left out: the session the request
    /// presents.
    pub session: Option<String>,
}

/// `DELETE session`: signs out. Ends the session the request presents, if any (with `session`,
/// only that one: [`SignOutQuery`]), and clears the cookie, the only answer that does
/// ([`unauthenticated`]). A request that presents no current session ends nothing and clears the
/// stale cookie: whatever it was for has ended. `409 session_mismatch` ends nothing and sets no
/// cookie.
pub async fn logout(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    conn: Option<axum::Extension<super::ConnTls>>,
    headers: HeaderMap,
    super::error::ApiQuery(q): super::error::ApiQuery<SignOutQuery>,
) -> Response {
    let tls = conn_tls(&s, conn.as_ref().map(|c| &c.0));
    let limits = Limits::of(&s.settings());
    // Every current session the request presents (a browser may send several cookies of the name,
    // at most `MAX_PRESENTED` read), in the order presented.
    let live: Vec<Authenticated> = tokens(&headers, tls)
        .iter()
        .filter_map(|t| match s.auth.sessions.check(t, limits, false) {
            Check::Valid(a) => Some(a),
            Check::Ended => None,
        })
        .collect();
    let ending = match q.session.as_deref() {
        None => live.first(),
        // The browser presents another current session than the one named (alone, or beside it):
        // clearing the cookie, which goes by name and path, could expire that one's. Nothing is
        // ended and no cookie is set.
        Some(id) if live.iter().any(|a| session_id(&a.key) != id) => {
            return ApiError::new(
                StatusCode::CONFLICT,
                "session_mismatch",
                "this browser holds another session than the one the sign-out names; nothing was signed out",
            )
            .into_response();
        }
        Some(_) => live.first(),
    };
    if let Some(a) = ending {
        s.auth.sessions.end(&a.key);
        tracing::info!(peer = %peer_ip(peer), user = %a.identity.subject, "signed out of the UI");
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, clear_cookie(tls, https_page(&headers)));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::auth::Provider;

    fn admin() -> Identity {
        Identity {
            provider: Provider::Local,
            subject: "admin".into(),
        }
    }

    const LIMITS: Limits = Limits {
        idle: Duration::from_secs(3600),
        lifetime: Duration::from_secs(12 * 3600),
    };

    #[tokio::test(start_paused = true)]
    async fn idle_and_lifetime_end_a_session() {
        let s = Sessions::default();
        let (t, _) = s.create(admin(), s.generation(), LIMITS).unwrap();
        assert!(matches!(s.check(&t, LIMITS, true), Check::Valid(_)));
        // Used every 50 minutes: idle never ends it, the lifetime does.
        for _ in 0..14 {
            tokio::time::advance(Duration::from_secs(50 * 60)).await;
            assert!(matches!(s.check(&t, LIMITS, true), Check::Valid(_)));
        }
        tokio::time::advance(Duration::from_secs(50 * 60)).await;
        assert_eq!(s.check(&t, LIMITS, true), Check::Ended);
        assert_eq!(s.count(), 0, "an ended session is removed");
        // Idle: an hour without a request. A check without touch doesn't keep it alive.
        let (t, _) = s.create(admin(), s.generation(), LIMITS).unwrap();
        tokio::time::advance(Duration::from_secs(40 * 60)).await;
        assert!(matches!(s.check(&t, LIMITS, false), Check::Valid(_)));
        tokio::time::advance(Duration::from_secs(21 * 60)).await;
        assert_eq!(s.check(&t, LIMITS, false), Check::Ended);
        // Shorter limits apply at once.
        let (t, _) = s.create(admin(), s.generation(), LIMITS).unwrap();
        tokio::time::advance(Duration::from_secs(10 * 60)).await;
        let short = Limits {
            idle: Duration::from_secs(300),
            lifetime: Duration::from_secs(300),
        };
        assert_eq!(s.check(&t, short, true), Check::Ended);
    }

    #[tokio::test]
    async fn a_password_change_ends_every_session_and_stale_sign_ins() {
        let s = Sessions::default();
        let mut ended = s.ended();
        let g = s.generation();
        let (a, _) = s.create(admin(), g, LIMITS).unwrap();
        let (b, _) = s.create(admin(), g, LIMITS).unwrap();
        s.end_all();
        assert!(ended.has_changed().unwrap());
        ended.mark_unchanged();
        assert_eq!(s.check(&a, LIMITS, true), Check::Ended);
        assert_eq!(s.check(&b, LIMITS, true), Check::Ended);
        // A sign-in verified against the old password makes no session.
        assert!(s.create(admin(), g, LIMITS).is_none());
        let (c, _) = s.create(admin(), s.generation(), LIMITS).unwrap();
        let Check::Valid(cv) = s.check(&c, LIMITS, true) else {
            panic!()
        };
        s.end(&cv.key);
        assert!(ended.has_changed().unwrap());
        assert_eq!(s.check(&c, LIMITS, true), Check::Ended);
    }

    #[test]
    fn a_sign_in_during_a_password_change_waits_and_creates_nothing() {
        // A sign-in verified against the old password reaches `create` while the change commits:
        // it waits for the commit and the generation's move, then finds the generation moved on.
        let s = Sessions::default();
        let g = s.generation();
        let (tx, rx) = std::sync::mpsc::channel();
        let signing_in = s.clone();
        let mut waiter = None;
        s.change_credentials(|| {
            waiter = Some(std::thread::spawn(move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = tx.send(signing_in.create(admin(), g, LIMITS).is_some());
            }));
            assert!(
                rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "no session is created while the change commits"
            );
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(false));
        waiter.unwrap().join().unwrap();
        assert_eq!(s.count(), 0);
        // A failed commit moves nothing: the sign-in that read the generation before it goes on.
        let g = s.generation();
        assert_eq!(s.change_credentials(|| Err::<(), _>("refused")), Err("refused"));
        assert!(s.create(admin(), g, LIMITS).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_are_capped_and_the_least_recently_used_goes() {
        let s = Sessions::default();
        let first = s.create(admin(), s.generation(), LIMITS).unwrap().0;
        tokio::time::advance(Duration::from_secs(1)).await;
        let second = s.create(admin(), s.generation(), LIMITS).unwrap().0;
        for _ in 2..MAX_SESSIONS {
            tokio::time::advance(Duration::from_secs(1)).await;
            s.create(admin(), s.generation(), LIMITS).unwrap();
        }
        assert_eq!(s.count(), MAX_SESSIONS);
        let ended = s.ended();
        // The first one is used again: the second is now the least recently used.
        assert!(matches!(s.check(&first, LIMITS, true), Check::Valid(_)));
        s.create(admin(), s.generation(), LIMITS).unwrap();
        assert_eq!(s.count(), MAX_SESSIONS);
        // Its WebSockets re-check at once.
        assert!(ended.has_changed().unwrap());
        assert!(matches!(s.check(&first, LIMITS, true), Check::Valid(_)));
        assert_eq!(s.check(&second, LIMITS, true), Check::Ended);
    }

    #[test]
    fn tokens_are_opaque_and_malformed_ones_name_nothing() {
        let s = Sessions::default();
        let (t, a) = s.create(admin(), s.generation(), LIMITS).unwrap();
        assert_eq!(t.len(), 43);
        assert_ne!(
            a.key.to_vec(),
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&t)
                .unwrap()
        );
        for bad in ["", "x", "%%%", &t[..42], &format!("{t}A")] {
            assert_eq!(s.check(bad, LIMITS, true), Check::Ended, "{bad}");
        }
    }

    #[test]
    fn cookies_by_scheme() {
        let set = set_cookie(true, false, "tok");
        assert_eq!(
            set.to_str().unwrap(),
            "__Host-picket-session=tok; Path=/; HttpOnly; SameSite=Strict; Secure"
        );
        let set = set_cookie(false, false, "tok");
        assert_eq!(
            set.to_str().unwrap(),
            "picket-session=tok; Path=/; HttpOnly; SameSite=Strict"
        );
        // web.tls off behind a proxy that ends TLS: the plain name, still Secure.
        let set = set_cookie(false, true, "tok");
        assert_eq!(
            set.to_str().unwrap(),
            "picket-session=tok; Path=/; HttpOnly; SameSite=Strict; Secure"
        );
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; picket-session=plain; __Host-picket-session=tls"
                .parse()
                .unwrap(),
        );
        h.append(header::COOKIE, "picket-session=second".parse().unwrap());
        assert_eq!(tokens(&h, true), vec!["tls".to_string()]);
        assert_eq!(tokens(&h, false), vec!["plain".to_string(), "second".to_string()]);
        // Clearing mirrors setting, Secure included behind a proxy that ends TLS.
        for (tls, https) in [(true, false), (true, true), (false, false), (false, true)] {
            let set = set_cookie(tls, https, "tok");
            let set = set.to_str().unwrap();
            let clear = clear_cookie(tls, https);
            let clear = clear.to_str().unwrap();
            assert_eq!(
                clear,
                format!("{}; Max-Age=0", set.replacen("=tok", "=", 1)),
                "tls {tls}, https page {https}"
            );
        }
    }
}
