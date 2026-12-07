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
//! tab: there is no separate user-inactivity timer, and the UI WebSocket doesn't count as
//! activity) and `web.session_lifetime` after it began, whatever the activity. Both are read at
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
//! `401 session_expired`, and the response clears the cookie. Signing in (`POST session`) and out
//! (`DELETE session`) need no session. The UI's assets are public: they hold no data, and the
//! page shows its sign-in form when the API answers `401`. A UI WebSocket needs a session to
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
    /// A token was presented, and it positively names no current session (absent, ended, or expired).
    Ended,
    /// The token matched a stored session, but settings policy kept changing across all bounded
    /// observation attempts so expiry could not be established coherently; the stored session is
    /// left intact.
    Inconclusive,
}

/// What [`Sessions::if_current`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfCurrent<T> {
    /// The session was coherently current and the callback ran under `Sessions.store`.
    Current(T),
    /// The session is positively gone (absent, ended, or expired under a coherent policy).
    Ended,
    /// The session was present, but settings policy kept changing across all bounded observation
    /// attempts so expiry could not be established coherently; the callback did not run and the
    /// stored session is left intact.
    Inconclusive,
}

/// What [`Sessions::create_with`] / [`Sessions::create_replacing_with`] produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Created {
    /// A new session was created under a coherent `(clock, limits)` policy observation, returning
    /// `(token, authenticated, limits)` so callers (e.g. `POST session`) report [`SessionView`]
    /// using the exact limits observed under the lock.
    Created(String, Authenticated, Limits),
    /// Credentials changed since `generation` was read (a password change committed); nothing was
    /// created, pruned, replaced, or evicted.
    StaleGeneration,
    /// Settings policy kept changing across all bounded observation attempts so existing sessions
    /// could not be pruned coherently; nothing was created, pruned, replaced, or evicted.
    Inconclusive,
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
    #[cfg(test)]
    on_policy_retry: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for Sessions {
    /// On the system clock.
    fn default() -> Self {
        Self::new(Arc::default())
    }
}

/// The session lifetime settings, as a check reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// A publication-identified snapshot of [`Limits`].
///
/// Comparing two snapshots checks publication identity (`Arc::ptr_eq` for live `ConfigStore`
/// settings, or an explicit monotonic version for fixed/test snapshots) rather than field-value
/// equality, preventing ABA when a newer publication restores identical limits.
#[derive(Clone, Debug)]
pub struct PolicySnapshot {
    limits: Limits,
    identity: PolicyIdentity,
}

#[derive(Clone, Debug)]
enum PolicyIdentity {
    /// Holds the live `Arc<Settings>` across the second load so its allocation cannot be reused
    /// before comparison (`Arc::ptr_eq` is immune to ABA).
    Settings(Arc<crate::settings::Settings>),
    /// Explicit publication version for fixed limits or unit-test fixtures.
    Version(u64),
}

impl PolicySnapshot {
    /// Snapshot backed by a live `ConfigStore` `Arc<Settings>` publication.
    pub fn from_settings(settings: Arc<crate::settings::Settings>) -> Self {
        let limits = Limits::of(&settings);
        Self {
            limits,
            identity: PolicyIdentity::Settings(settings),
        }
    }

    /// Snapshot with a constant policy (for fixed-limit callers such as [`Sessions::check`]).
    pub const fn fixed(limits: Limits) -> Self {
        Self {
            limits,
            identity: PolicyIdentity::Version(0),
        }
    }

    /// Snapshot tagged with an explicit publication version (unit tests).
    #[cfg(test)]
    pub(crate) const fn versioned(version: u64, limits: Limits) -> Self {
        Self {
            limits,
            identity: PolicyIdentity::Version(version),
        }
    }

    pub const fn limits(&self) -> Limits {
        self.limits
    }

    fn same_publication(&self, other: &Self) -> bool {
        match (&self.identity, &other.identity) {
            (PolicyIdentity::Settings(a), PolicyIdentity::Settings(b)) => Arc::ptr_eq(a, b),
            (PolicyIdentity::Version(a), PolicyIdentity::Version(b)) => a == b,
            _ => false,
        }
    }
}

/// Maximum attempts to bracket `clock.instant()` within a single unbroken settings publication
/// while holding `Sessions.store` (releasing the lock before retrying on mismatch) before
/// returning an inconclusive result without deleting the stored session.
const MAX_POLICY_OBSERVATION_ATTEMPTS: usize = 8;

fn key_of(token: &str) -> Option<Key> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .filter(|r| r.len() == 32)?;
    Some(*blake3::hash(&raw).as_bytes())
}

/// Result of read-only token inspection used while resolving multiple cookies before any mutation.
enum ReadonlyCheck {
    Valid(Authenticated),
    Expired(Key),
    Absent,
    Inconclusive,
}

impl Sessions {
    /// An empty store whose ages `clock` measures.
    pub fn new(clock: Arc<Clock>) -> Self {
        Self {
            store: Arc::new(Mutex::new(Store::default())),
            credentials: Arc::new(Mutex::new(0)),
            ended: Arc::new(watch::channel(0).0),
            clock,
            #[cfg(test)]
            on_policy_retry: None,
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
        match self.create_with(identity, generation, || PolicySnapshot::fixed(limits)) {
            Created::Created(token, auth, _) => Some((token, auth)),
            Created::StaleGeneration | Created::Inconclusive => None,
        }
    }

    /// [`Self::create`], observing a coherent `(clock, limits)` pair from one unbroken settings
    /// publication under `credentials -> store` so pruning never drops healthy unrelated sessions
    /// using stale limits (e.g. limits extended while password verification ran) and releases both
    /// locks between mismatch retries so concurrent password changes or session operations are
    /// never blocked.
    pub fn create_with(
        &self,
        identity: Identity,
        generation: u64,
        snapshot: impl FnMut() -> PolicySnapshot,
    ) -> Created {
        self.create_replacing_with(identity, generation, None, snapshot)
    }

    /// [`Self::create_with`], atomically ending `replacing` (if present) under the same
    /// `credentials -> store` critical section once `generation` and the policy observation are
    /// coherently validated. On [`Created::StaleGeneration`] or [`Created::Inconclusive`],
    /// `replacing` and every existing session remain untouched.
    pub fn create_replacing_with(
        &self,
        identity: Identity,
        generation: u64,
        replacing: Option<&Key>,
        mut snapshot: impl FnMut() -> PolicySnapshot,
    ) -> Created {
        for _ in 0..MAX_POLICY_OBSERVATION_ATTEMPTS {
            let credentials = self.credentials();
            if *credentials != generation {
                return Created::StaleGeneration;
            }
            let Ok(mut s) = self.store.lock() else {
                return Created::StaleGeneration;
            };
            let before = snapshot();
            let now = self.clock.instant();
            let after = snapshot();
            if !before.same_publication(&after) {
                drop(s);
                drop(credentials);
                #[cfg(test)]
                if let Some(hook) = &self.on_policy_retry {
                    hook();
                }
                std::thread::yield_now();
                continue;
            }
            let limits = before.limits();
            let replaced = replacing.is_some_and(|key| s.map.remove(key).is_some());
            s.map.retain(|_, e| live(e, now, limits));
            let evicted = s.map.len() >= MAX_SESSIONS
                && s.map
                    .iter()
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| *k)
                    .is_some_and(|oldest| s.map.remove(&oldest).is_some());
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
            drop(s);
            drop(credentials);
            if evicted {
                tracing::info!(
                    max = MAX_SESSIONS,
                    "a UI session ended to make room for a new one: the least recently used"
                );
            }
            if replaced || evicted {
                // Replaced or evicted sessions' WebSockets close now rather than at their next ping.
                self.ended.send_modify(|n| *n += 1);
            }
            return Created::Created(
                token,
                Authenticated {
                    identity,
                    key,
                    created_at,
                },
                limits,
            );
        }
        Created::Inconclusive
    }

    /// Inserts a replacement session after a committed password change without pruning any other
    /// sessions, used only if settings policy churn made [`Self::create_with`] inconclusive right
    /// after [`Self::change_credentials`] already committed.
    pub(crate) fn create_without_pruning(
        &self,
        identity: Identity,
        generation: u64,
    ) -> Option<(String, Authenticated)> {
        let credentials = self.credentials();
        if *credentials != generation {
            return None;
        }
        let mut s = self.store.lock().ok()?;
        let now = self.clock.instant();
        let evicted = s.map.len() >= MAX_SESSIONS
            && s.map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k)
                .is_some_and(|oldest| s.map.remove(&oldest).is_some());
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
        drop(s);
        drop(credentials);
        if evicted {
            tracing::info!(
                max = MAX_SESSIONS,
                "a UI session ended to make room for a new one: the least recently used"
            );
            self.ended.send_modify(|n| *n += 1);
        }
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
        self.check_with(token, || PolicySnapshot::fixed(limits), touch)
    }

    /// [`Self::check`], observing a coherent `(clock, limits)` pair from one unbroken settings
    /// publication under `Sessions.store` so `now` is ordered against `e.last_used`/`e.created`
    /// and a concurrent settings change can neither resurrect an already-expired session nor
    /// falsely expire a session kept live by an extension in effect.
    pub fn check_with(&self, token: &str, snapshot: impl FnMut() -> PolicySnapshot, touch: bool) -> Check {
        match key_of(token) {
            Some(key) => self.check_key_with(&key, snapshot, touch),
            None => Check::Ended,
        }
    }

    /// [`Self::check`] by key.
    pub fn check_key(&self, key: &Key, limits: Limits, touch: bool) -> Check {
        self.check_key_with(key, || PolicySnapshot::fixed(limits), touch)
    }

    /// [`Self::check_key`] acquiring `Sessions.store` before sampling `clock.instant()` on each
    /// bounded attempt, bracketing `clock.instant()` by settings publication identity (`before`,
    /// `now`, `after`), and releasing `Sessions.store` before retrying on mismatch.
    ///
    /// Absent keys return [`Check::Ended`] immediately on the first attempt even under policy
    /// churn. If a present entry exhausts all bounded attempts without a coherent observation, the
    /// stored session is left intact and [`Check::Inconclusive`] is returned.
    pub fn check_key_with(
        &self,
        key: &Key,
        mut snapshot: impl FnMut() -> PolicySnapshot,
        touch: bool,
    ) -> Check {
        for _ in 0..MAX_POLICY_OBSERVATION_ATTEMPTS {
            let Ok(mut s) = self.store.lock() else {
                return Check::Ended;
            };
            let Some(e) = s.map.get_mut(key) else {
                return Check::Ended;
            };
            let before = snapshot();
            let now = self.clock.instant();
            let after = snapshot();
            if !before.same_publication(&after) {
                drop(s);
                #[cfg(test)]
                if let Some(hook) = &self.on_policy_retry {
                    hook();
                }
                std::thread::yield_now();
                continue;
            }
            if !live(e, now, before.limits()) {
                s.map.remove(key);
                return Check::Ended;
            }
            if touch {
                e.last_used = e.last_used.max(now);
            }
            return Check::Valid(Authenticated {
                identity: e.identity.clone(),
                key: *key,
                created_at: e.created_at,
            });
        }
        Check::Inconclusive
    }

    /// Read-only inspection of `token` under a coherent `(clock, limits)` observation: never
    /// touches `last_used` and never removes an expired entry from `store`, so a multi-cookie
    /// resolver can abort with `503` without mutating earlier entries, or revoke every resolved
    /// key (including currently expired ones) once resolution succeeds.
    fn inspect_readonly(&self, token: &str, mut snapshot: impl FnMut() -> PolicySnapshot) -> ReadonlyCheck {
        let Some(key) = key_of(token) else {
            return ReadonlyCheck::Absent;
        };
        for _ in 0..MAX_POLICY_OBSERVATION_ATTEMPTS {
            let Ok(s) = self.store.lock() else {
                return ReadonlyCheck::Absent;
            };
            let Some(e) = s.map.get(&key) else {
                return ReadonlyCheck::Absent;
            };
            let before = snapshot();
            let now = self.clock.instant();
            let after = snapshot();
            if !before.same_publication(&after) {
                drop(s);
                #[cfg(test)]
                if let Some(hook) = &self.on_policy_retry {
                    hook();
                }
                std::thread::yield_now();
                continue;
            }
            if !live(e, now, before.limits()) {
                return ReadonlyCheck::Expired(key);
            }
            return ReadonlyCheck::Valid(Authenticated {
                identity: e.identity.clone(),
                key,
                created_at: e.created_at,
            });
        }
        ReadonlyCheck::Inconclusive
    }

    /// Runs `f` while holding the session store lock if `key` is still current under a coherent
    /// `(clock, limits)` observation (without counting as a use), ordering `now` and `f`
    /// atomically with `last_used` updates, sign-out, password changes, eviction and expiry.
    ///
    /// Each attempt acquires `Sessions.store` before sampling `clock.instant()`, brackets the
    /// sample by publication identity (`before`, `now`, `after`), and releases `Sessions.store`
    /// before retrying on mismatch. `snapshot` must perform only a cheap read-only publication
    /// load (e.g. `ArcSwap::load_full`), and `f` must perform only O(1) synchronous, non-blocking
    /// in-memory state transitions free of locks that could invert with the session store (never
    /// await, wait on backpressure, or perform transport I/O or framing inside it).
    ///
    /// Absent keys return [`IfCurrent::Ended`] immediately even under policy churn. Exhausted
    /// retries on a present entry leave the stored session intact and return
    /// [`IfCurrent::Inconclusive`] without running `f`.
    pub fn if_current<T>(
        &self,
        key: &Key,
        mut snapshot: impl FnMut() -> PolicySnapshot,
        f: impl FnOnce() -> T,
    ) -> IfCurrent<T> {
        for _ in 0..MAX_POLICY_OBSERVATION_ATTEMPTS {
            let Ok(mut s) = self.store.lock() else {
                return IfCurrent::Ended;
            };
            let Some(e) = s.map.get(key) else {
                return IfCurrent::Ended;
            };
            let before = snapshot();
            let now = self.clock.instant();
            let after = snapshot();
            if !before.same_publication(&after) {
                drop(s);
                #[cfg(test)]
                if let Some(hook) = &self.on_policy_retry {
                    hook();
                }
                std::thread::yield_now();
                continue;
            }
            if !live(e, now, before.limits()) {
                s.map.remove(key);
                return IfCurrent::Ended;
            }
            return IfCurrent::Current(f());
        }
        IfCurrent::Inconclusive
    }

    /// Reports whether the global session store mutex is currently unlocked (unit tests).
    #[cfg(test)]
    pub(crate) fn store_is_free(&self) -> bool {
        self.store.try_lock().is_ok()
    }

    /// Reports whether the credential generation mutex is currently unlocked (unit tests).
    #[cfg(test)]
    pub(crate) fn credentials_is_free(&self) -> bool {
        self.credentials.try_lock().is_ok()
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

fn matching_cookie_tokens(headers: &HeaderMap, tls: bool) -> impl Iterator<Item = String> + '_ {
    let name = cookie_name(tls).as_bytes();
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b';'))
        .filter_map(move |pair| {
            let eq = pair.iter().position(|&b| b == b'=')?;
            let (k, rest) = pair.split_at(eq);
            if k.trim_ascii() != name {
                return None;
            }
            let val = rest[1..].trim_ascii();
            let s = std::str::from_utf8(val)
                .map(|s| s.trim_matches('"').to_string())
                .unwrap_or_default();
            Some(s)
        })
}

/// Result of collecting every matching session cookie up to [`MAX_PRESENTED`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum PresentedTokens {
    /// Complete set of matching session cookies (at most [`MAX_PRESENTED`]).
    Complete(Vec<String>),
    /// More than [`MAX_PRESENTED`] matching session cookies were sent (detected after inspecting
    /// at most `MAX_PRESENTED + 1` matching entries).
    Overflow,
}

fn collect_tokens(headers: &HeaderMap, tls: bool) -> PresentedTokens {
    let mut it = matching_cookie_tokens(headers, tls);
    let mut out = Vec::new();
    for tok in it.by_ref().take(MAX_PRESENTED) {
        out.push(tok);
    }
    if it.next().is_some() {
        PresentedTokens::Overflow
    } else {
        PresentedTokens::Complete(out)
    }
}

/// The session tokens a request presents under the cookie name of its scheme (a browser may send
/// more than one cookie of a name, and HTTP/2 splits `Cookie` into several fields), at most
/// [`MAX_PRESENTED`].
pub fn tokens(headers: &HeaderMap, tls: bool) -> Vec<String> {
    matching_cookie_tokens(headers, tls).take(MAX_PRESENTED).collect()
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

/// `Set-Cookie` that removes the session cookie.
pub fn clear_cookie(tls: bool) -> HeaderValue {
    HeaderValue::from_static(if tls {
        "__Host-picket-session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0"
    } else {
        "picket-session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    })
}

/// How a request stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Auth {
    Ok(Authenticated),
    /// No session cookie.
    Missing,
    /// Every presented session cookie positively names no current session.
    Ended,
    /// No presented cookie validated, and at least one matched a stored session whose expiry could
    /// not be coherently established due to concurrent settings churn.
    Inconclusive,
}

fn authenticate_with(
    sessions: &Sessions,
    mut snapshot: impl FnMut() -> PolicySnapshot,
    headers: &HeaderMap,
    tls: bool,
    touch: bool,
) -> Auth {
    let presented = tokens(headers, tls);
    if presented.is_empty() {
        return Auth::Missing;
    }
    let mut saw_inconclusive = false;
    for t in &presented {
        match sessions.check_with(t, &mut snapshot, touch) {
            Check::Valid(a) => return Auth::Ok(a),
            Check::Inconclusive => saw_inconclusive = true,
            Check::Ended => {}
        }
    }
    if saw_inconclusive {
        Auth::Inconclusive
    } else {
        Auth::Ended
    }
}

/// The session a request presents, checked (and used, when `touch`).
pub fn authenticate(state: &SharedState, headers: &HeaderMap, tls: bool, touch: bool) -> Auth {
    authenticate_with(
        &state.auth.sessions,
        || PolicySnapshot::from_settings(state.settings()),
        headers,
        tls,
        touch,
    )
}

/// The `401` for a request without a current session: `session_expired` (clearing the cookie)
/// when it presented one, else `unauthenticated`.
pub fn unauthenticated(tls: bool, ended: bool) -> Response {
    if ended {
        let mut r = ApiError::new(
            StatusCode::UNAUTHORIZED,
            "session_expired",
            "the session ended (signed out, expired, the password changed or core restarted); sign in again",
        )
        .into_response();
        r.headers_mut().insert(header::SET_COOKIE, clear_cookie(tls));
        r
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

/// Retryable `503` when a presented session cookie matched a stored session whose expiry could not
/// be coherently established due to concurrent settings churn. Never clears the cookie or signs
/// the browser out.
pub fn policy_unavailable() -> Response {
    let mut r = ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "session policy is updating; try again",
    )
    .into_response();
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    r
}

/// Refusal (`400 bad_request`) when `DELETE session` carries more than [`MAX_PRESENTED`] matching
/// session cookies, so core cannot inspect every presented session and confirm sign-out (`204`)
/// without risking leaving an uninspected session active. Never ends any session or clears cookies.
pub fn too_many_session_cookies() -> Response {
    ApiError::bad_request(format!(
        "too many session cookies (at most {MAX_PRESENTED} matching cookies may be presented to sign out); nothing ended"
    ))
    .into_response()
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
        }
    }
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

/// Result of resolving any existing session presented to `POST session`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginSession {
    /// Every presented cookie resolved coherently; holds the first valid key to replace, if any.
    Resolved(Option<Key>),
    /// At least one presented cookie was [`Check::Inconclusive`]; refuse with `503`.
    Inconclusive,
}

/// Resolves the existing session (if any) presented to `POST session` so sign-in can replace it
/// once credentials verify. Returns [`LoginSession::Inconclusive`] if any presented cookie is
/// [`Check::Inconclusive`] rather than leaving an unverified live session orphaned or evicting an
/// unrelated session at [`MAX_SESSIONS`].
fn presented_for_login(
    sessions: &Sessions,
    mut snapshot: impl FnMut() -> PolicySnapshot,
    headers: &HeaderMap,
    tls: bool,
) -> LoginSession {
    let mut replacing = None;
    for t in tokens(headers, tls) {
        match sessions.inspect_readonly(&t, &mut snapshot) {
            ReadonlyCheck::Valid(a) => {
                replacing.get_or_insert(a.key);
            }
            ReadonlyCheck::Expired(_) | ReadonlyCheck::Absent => {}
            ReadonlyCheck::Inconclusive => return LoginSession::Inconclusive,
        }
    }
    LoginSession::Resolved(replacing)
}

/// Result of resolving every session cookie presented to `DELETE session`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LogoutSessions {
    /// Every matching session cookie was collected completely (at most [`MAX_PRESENTED`]) and
    /// checked coherently without mutating the store; holds the deduplicated live sessions to log
    /// and every presented stored key (including currently expired ones) to revoke before
    /// returning `204` so a later policy extension cannot resurrect an expired session.
    Resolved {
        live: Vec<Authenticated>,
        revoke_keys: Vec<Key>,
    },
    /// More than [`MAX_PRESENTED`] matching session cookies were sent, so logout cannot verify
    /// that every presented session would be ended; refuse with `400 bad_request` before mutating.
    TooManyCookies,
    /// At least one matching cookie matched a stored session whose expiry could not be coherently
    /// established due to settings churn; refuse with `503 unavailable` before mutating.
    Inconclusive,
}

/// Resolves the sessions presented to `DELETE session` read-only. Validates that at most
/// [`MAX_PRESENTED`] matching cookies were presented BEFORE checking any session, never removes
/// entries during resolution, and refuses if any presented cookie is inconclusive, so `logout`
/// never confirms `204` or mutates any session on incomplete or inconclusive inspection. Missing,
/// unrelated, unknown, and already-ended cookies (within the bound) return `Resolved` so definite
/// idempotent sign-out continues to return `204` while revoking any stored expired keys.
fn presented_for_logout(
    sessions: &Sessions,
    mut snapshot: impl FnMut() -> PolicySnapshot,
    headers: &HeaderMap,
    tls: bool,
) -> LogoutSessions {
    let PresentedTokens::Complete(presented) = collect_tokens(headers, tls) else {
        return LogoutSessions::TooManyCookies;
    };
    let mut live = Vec::new();
    let mut revoke_keys = Vec::new();
    for t in presented {
        match sessions.inspect_readonly(&t, &mut snapshot) {
            ReadonlyCheck::Valid(a) => {
                if !revoke_keys.contains(&a.key) {
                    revoke_keys.push(a.key);
                }
                if !live.iter().any(|existing: &Authenticated| existing.key == a.key) {
                    live.push(a);
                }
            }
            ReadonlyCheck::Expired(key) => {
                if !revoke_keys.contains(&key) {
                    revoke_keys.push(key);
                }
            }
            ReadonlyCheck::Absent => {}
            ReadonlyCheck::Inconclusive => return LogoutSessions::Inconclusive,
        }
    }
    LogoutSessions::Resolved { live, revoke_keys }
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
    let ip = peer_ip(peer);
    let presented = match presented_for_login(
        &s.auth.sessions,
        || PolicySnapshot::from_settings(s.settings()),
        &headers,
        tls,
    ) {
        LoginSession::Resolved(key) => key,
        LoginSession::Inconclusive => return policy_unavailable(),
    };
    match s
        .auth
        .login_with(
            ip,
            &body.user,
            &body.password,
            || PolicySnapshot::from_settings(s.settings()),
            presented.as_ref(),
        )
        .await
    {
        Ok((token, a, limits)) => {
            tracing::info!(peer = %ip, user = %a.identity.subject, "signed in to the UI");
            let mut r = Json(SessionView::of(&a, limits)).into_response();
            r.headers_mut()
                .insert(header::SET_COOKIE, set_cookie(tls, https_page(&headers), &token));
            r
        }
        Err(super::auth::LoginRefused::Refused(r)) => refused(r),
        Err(super::auth::LoginRefused::PolicyUnavailable) => policy_unavailable(),
    }
}

/// `GET session`: the session this request used (the guard has checked it).
pub async fn current(
    State(s): State<SharedState>,
    auth: Option<axum::Extension<Authenticated>>,
) -> Result<Json<SessionView>, ApiError> {
    let a =
        auth.ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "sign in first"))?;
    Ok(Json(SessionView::of(&a.0, Limits::of(&s.settings()))))
}

/// `DELETE session`: signs out. Ends the session the request presents, if any, and clears the
/// cookie either way.
pub async fn logout(
    State(s): State<SharedState>,
    peer: Option<axum::Extension<PeerAddr>>,
    conn: Option<axum::Extension<super::ConnTls>>,
    headers: HeaderMap,
) -> Response {
    let tls = conn_tls(&s, conn.as_ref().map(|c| &c.0));
    let (live, revoke_keys) = match presented_for_logout(
        &s.auth.sessions,
        || PolicySnapshot::from_settings(s.settings()),
        &headers,
        tls,
    ) {
        LogoutSessions::Resolved { live, revoke_keys } => (live, revoke_keys),
        LogoutSessions::TooManyCookies => return too_many_session_cookies(),
        LogoutSessions::Inconclusive => return policy_unavailable(),
    };
    let ip = peer_ip(peer);
    for key in revoke_keys {
        s.auth.sessions.end(&key);
    }
    for a in live {
        tracing::info!(peer = %ip, user = %a.identity.subject, "signed out of the UI");
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(header::SET_COOKIE, clear_cookie(tls));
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
        assert!(clear_cookie(true).to_str().unwrap().contains("Max-Age=0"));
    }

    #[tokio::test(start_paused = true)]
    async fn if_current_orders_work_with_invalidation_without_touching_idle() {
        let s = Sessions::default();
        let (tok, auth) = s.create(admin(), s.generation(), LIMITS).unwrap();

        // Valid session runs the closure without extending idle timeout (60m).
        tokio::time::advance(Duration::from_secs(40 * 60)).await;
        assert_eq!(
            s.if_current(&auth.key, || PolicySnapshot::fixed(LIMITS), || 42),
            IfCurrent::Current(42)
        );
        tokio::time::advance(Duration::from_secs(21 * 60)).await;
        assert_eq!(
            s.if_current(
                &auth.key,
                || PolicySnapshot::fixed(LIMITS),
                || panic!("expired session must not run")
            ),
            IfCurrent::Ended
        );
        assert_eq!(s.check(&tok, LIMITS, false), Check::Ended);
        assert_eq!(s.count(), 0);

        // Current limits are checked coherently: shortening them rejects immediately.
        let (_, auth_short) = s.create(admin(), s.generation(), LIMITS).unwrap();
        tokio::time::advance(Duration::from_secs(400)).await;
        let shortened = Limits {
            idle: Duration::from_secs(300),
            lifetime: LIMITS.lifetime,
        };
        assert_eq!(
            s.if_current(
                &auth_short.key,
                || PolicySnapshot::fixed(shortened),
                || { panic!("session expired under shortened limits must not run") }
            ),
            IfCurrent::Ended
        );
        assert_eq!(s.count(), 0);

        // Coherent (clock, policy) observation tests using ordinary local clock/settings fixtures:
        let manual = crate::clock::ManualTime::new();
        let manual_clock = Arc::new(Clock::with_time(Some(manual.clone())));
        let ms = Sessions::new(manual_clock);
        let five_min = Limits {
            idle: Duration::from_secs(300),
            lifetime: LIMITS.lifetime,
        };
        let ten_min = Limits {
            idle: Duration::from_secs(600),
            lifetime: LIMITS.lifetime,
        };

        // 1. Review regression (CWE-613): if idle changes 5m -> 10m just after a session reaches
        //    10m idle (expired under BOTH policies when each is in effect), straddling the
        //    publication (now=599s before, limits=10m after) must retry and reject rather than
        //    accepting or touching `last_used`. Each attempt acquires `Sessions.store` BEFORE
        //    sampling `clock.instant()`, ordering `now` with `last_used`/`created` under the lock.
        for use_if_current in [false, true] {
            let (tok_race, auth_race) = ms.create(admin(), ms.generation(), five_min).unwrap();
            manual.advance(Duration::from_secs(599));
            let mut reads = 0usize;
            let mut snap = || {
                assert!(
                    !ms.store_is_free(),
                    "each attempt must hold Sessions.store across (before, now, after)"
                );
                reads += 1;
                if reads == 1 {
                    PolicySnapshot::versioned(1, five_min)
                } else {
                    if reads == 2 {
                        // Publication lands at t = 601s (> 10m) right after `now` was sampled.
                        manual.advance(Duration::from_secs(2));
                    }
                    PolicySnapshot::versioned(2, ten_min)
                }
            };
            if use_if_current {
                assert_eq!(
                    ms.if_current(&auth_race.key, &mut snap, || panic!(
                        "expired session must not run"
                    )),
                    IfCurrent::Ended
                );
            } else {
                assert_eq!(ms.check_with(&tok_race, &mut snap, true), Check::Ended);
            }
            assert_eq!(
                reads, 4,
                "must reject straddled attempt 1 and decide on coherent attempt 2"
            );
            // Session was expired and removed, never refreshed to a new idle window.
            assert_eq!(ms.check(&tok_race, ten_min, false), Check::Ended);
        }

        // 2. Concurrent extension in effect: if idle changes 5m -> 10m at t = 301s while the
        //    session is live under the newly published 10m limit, retrying lands on the coherent
        //    (301s, 10m) observation and keeps the session live (and honors `touch = false`).
        let (tok_ext, auth_ext) = ms.create(admin(), ms.generation(), five_min).unwrap();
        manual.advance(Duration::from_secs(299));
        let mut reads = 0usize;
        assert_eq!(
            ms.if_current(
                &auth_ext.key,
                || {
                    reads += 1;
                    if reads == 1 {
                        PolicySnapshot::versioned(1, five_min)
                    } else {
                        if reads == 2 {
                            manual.advance(Duration::from_secs(2));
                        }
                        PolicySnapshot::versioned(2, ten_min)
                    }
                },
                || "extended-live"
            ),
            IfCurrent::Current("extended-live")
        );
        assert_eq!(reads, 4);
        // `touch = false` (#131 activity=false / WS re-check) still keeps the session live under
        // 10m without refreshing idle, and expires once past 10m from creation.
        assert!(matches!(
            ms.check_with(&tok_ext, || PolicySnapshot::versioned(2, ten_min), false),
            Check::Valid(_)
        ));
        manual.advance(Duration::from_secs(300));
        assert_eq!(
            ms.check_with(&tok_ext, || PolicySnapshot::versioned(2, ten_min), false),
            Check::Ended
        );

        // 3. Value-equal ABA detection with real `ArcSwap<Settings>`: publishing a fresh
        //    `Arc<Settings>` with identical `Limits` (5m -> 10m -> 5m) between `before` and
        //    `after` is caught by `Arc::ptr_eq` because `before` stays alive across `after`.
        let make_settings = |idle_mins: u64| {
            let mut st = crate::settings::Settings::default();
            st.web.session_idle = picket_api::DurationStr::minutes(idle_mins);
            st.web.session_lifetime = picket_api::DurationStr::hours(12);
            Arc::new(st)
        };
        let published = arc_swap::ArcSwap::new(make_settings(5));
        let (tok_aba, _) = ms.create(admin(), ms.generation(), five_min).unwrap();
        manual.advance(Duration::from_secs(299));
        let mut aba_reads = 0usize;
        assert_eq!(
            ms.check_with(
                &tok_aba,
                || {
                    aba_reads += 1;
                    if aba_reads == 2 {
                        // Simulate 5m -> 10m -> 5m (same Limits values, new Arc) + clock past 5m.
                        published.store(make_settings(10));
                        published.store(make_settings(5));
                        manual.advance(Duration::from_secs(2));
                    }
                    PolicySnapshot::from_settings(published.load_full())
                },
                true
            ),
            Check::Ended,
            "Arc::ptr_eq must detect value-equal ABA publication and retry at the coherent time"
        );
        assert_eq!(aba_reads, 4);

        // 4. Bounded retries under persistent publication churn: returns `Inconclusive` (distinct
        //    from positively `Ended`) after `MAX_POLICY_OBSERVATION_ATTEMPTS` without deleting the
        //    live session, whereas an absent key returns `Ended` immediately on attempt 1 with
        //    zero policy reads.
        let (tok_churn, auth_churn) = ms.create(admin(), ms.generation(), five_min).unwrap();
        let mut ver = 0u64;
        assert_eq!(
            ms.check_with(
                &tok_churn,
                || {
                    assert!(!ms.store_is_free());
                    ver += 1;
                    PolicySnapshot::versioned(ver, five_min)
                },
                true
            ),
            Check::Inconclusive
        );
        assert_eq!(ver as usize, MAX_POLICY_OBSERVATION_ATTEMPTS * 2);
        let mut ver2 = 100u64;
        assert_eq!(
            ms.if_current(
                &auth_churn.key,
                || {
                    assert!(!ms.store_is_free());
                    ver2 += 1;
                    PolicySnapshot::versioned(ver2, five_min)
                },
                || panic!("inconclusive churn must not run callback")
            ),
            IfCurrent::Inconclusive
        );
        assert_eq!((ver2 - 100) as usize, MAX_POLICY_OBSERVATION_ATTEMPTS * 2);
        // The live session was NOT evicted by inconclusive churn; a coherent check still accepts it.
        assert!(matches!(
            ms.check_with(&tok_churn, || PolicySnapshot::fixed(five_min), false),
            Check::Valid(_)
        ));
        // An absent / unknown key returns `Ended` immediately on attempt 1 without reading policy.
        let missing_key = [0xAA; 32];
        let mut absent_reads = 0usize;
        assert_eq!(
            ms.check_key_with(
                &missing_key,
                || {
                    absent_reads += 1;
                    PolicySnapshot::versioned(absent_reads as u64, five_min)
                },
                true
            ),
            Check::Ended
        );
        assert_eq!(
            ms.if_current(
                &missing_key,
                || {
                    absent_reads += 1;
                    PolicySnapshot::versioned(absent_reads as u64, five_min)
                },
                || panic!("absent session must not run")
            ),
            IfCurrent::Ended
        );
        assert_eq!(
            absent_reads, 0,
            "absent keys must resolve Ended before reading policy"
        );

        // 5. `Sessions.store` is released between mismatch retries: a deterministic retry hook
        //    running after `drop(s)` directly verifies `store_is_free()` and runs `end(&key)`
        //    from another thread before attempt 2 acquires the lock, so attempt 2 observes
        //    `Ended` immediately (`reads == 2`).
        for use_if_current in [false, true] {
            let mut ms_rel = Sessions::new(Arc::new(Clock::with_time(Some(manual.clone()))));
            let (_, auth_rel) = ms_rel.create(admin(), ms_rel.generation(), five_min).unwrap();
            let ms2 = ms_rel.clone();
            let key_rel = auth_rel.key;
            ms_rel.on_policy_retry = Some(Arc::new(move || {
                assert!(
                    ms2.store_is_free(),
                    "Sessions.store must be unlocked between policy observation retries"
                );
                // Complete `end(&key_rel)` on a second thread before attempt 2 re-acquires.
                let ms3 = ms2.clone();
                std::thread::spawn(move || ms3.end(&key_rel)).join().unwrap();
            }));
            let mut reads = 0usize;
            let mut snap = || {
                assert!(
                    !ms_rel.store_is_free(),
                    "Sessions.store must be held during each attempt's policy bracket"
                );
                reads += 1;
                PolicySnapshot::versioned(reads as u64, five_min)
            };
            if use_if_current {
                assert_eq!(
                    ms_rel.if_current(&auth_rel.key, &mut snap, || panic!("revoked must not run")),
                    IfCurrent::Ended
                );
            } else {
                assert_eq!(
                    ms_rel.check_key_with(&auth_rel.key, &mut snap, false),
                    Check::Ended
                );
            }
            assert_eq!(
                reads, 2,
                "store must be released after attempt 1 mismatch so end() completes before attempt 2"
            );
        }

        // Concurrent `end` is ordered with `if_current` under the store lock: while the callback
        // runs, another thread directly observes `TryLockError::WouldBlock` on `store.try_lock()`,
        // and once the callback returns it acquires the lock to complete `end`.
        let (_, auth2) = s.create(admin(), s.generation(), LIMITS).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (contended_tx, contended_rx) = std::sync::mpsc::channel();
        let (ended_tx, ended_rx) = std::sync::mpsc::channel();
        let s2 = s.clone();
        let key2 = auth2.key;
        let ender = std::thread::spawn(move || {
            entered_rx.recv().unwrap();
            let would_block = matches!(s2.store.try_lock(), Err(std::sync::TryLockError::WouldBlock));
            contended_tx.send(would_block).unwrap();
            s2.end(&key2);
            ended_tx.send(()).unwrap();
        });
        assert_eq!(
            s.if_current(
                &auth2.key,
                || PolicySnapshot::fixed(LIMITS),
                || {
                    entered_tx.send(()).unwrap();
                    assert_eq!(
                        contended_rx.recv_timeout(Duration::from_secs(5)),
                        Ok(true),
                        "session store lock must be held while if_current runs its callback"
                    );
                    "enqueued"
                }
            ),
            IfCurrent::Current("enqueued")
        );
        assert_eq!(ended_rx.recv_timeout(Duration::from_secs(5)), Ok(()));
        ender.join().unwrap();
        assert_eq!(
            s.if_current(
                &auth2.key,
                || PolicySnapshot::fixed(LIMITS),
                || panic!("revoked session must not run")
            ),
            IfCurrent::Ended
        );
    }

    #[test]
    fn inconclusive_policy_churn_distinguished_from_ended_across_auth_login_and_logout() {
        let s = Sessions::default();
        let (tok_a, auth_a) = s.create(admin(), s.generation(), LIMITS).unwrap();
        let (tok_b, auth_b) = s.create(admin(), s.generation(), LIMITS).unwrap();
        let (tok_ended, auth_ended) = s.create(admin(), s.generation(), LIMITS).unwrap();
        s.end(&auth_ended.key);

        let cookies = |toks: &[&str]| {
            let mut h = HeaderMap::new();
            for t in toks {
                h.append(header::COOKIE, format!("{PLAIN_COOKIE}={t}").parse().unwrap());
            }
            h
        };

        // 1. `policy_unavailable` is retryable 503 with Retry-After and no Set-Cookie.
        let resp = policy_unavailable();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert!(resp.headers().get(header::SET_COOKIE).is_none());

        // 2. Multi-cookie `authenticate_with` distinguishes Missing / Ended / Inconclusive / Ok.
        let mut ver = 0u64;
        let mut churn = || {
            ver += 1;
            PolicySnapshot::versioned(ver, LIMITS)
        };
        assert_eq!(
            authenticate_with(&s, &mut churn, &HeaderMap::new(), false, true),
            Auth::Missing
        );
        // Unknown or already-ended cookies resolve positively Ended even during policy churn.
        assert_eq!(
            authenticate_with(&s, &mut churn, &cookies(&["bogus", &tok_ended]), false, true),
            Auth::Ended
        );
        // A present cookie under churn is Inconclusive, regardless of sibling unknown cookies.
        assert_eq!(
            authenticate_with(&s, &mut churn, &cookies(&[&tok_a]), false, true),
            Auth::Inconclusive
        );
        assert_eq!(
            authenticate_with(&s, &mut churn, &cookies(&[&tok_ended, &tok_a]), false, true),
            Auth::Inconclusive
        );
        assert_eq!(
            authenticate_with(&s, &mut churn, &cookies(&[&tok_a, &tok_ended]), false, true),
            Auth::Inconclusive
        );
        // If cookie #1 churns (16 reads) and cookie #2 then observes a coherent policy, Ok wins.
        let mut calls = 0usize;
        let mut churn_first_only = || {
            calls += 1;
            if calls <= MAX_POLICY_OBSERVATION_ATTEMPTS * 2 {
                PolicySnapshot::versioned(calls as u64, LIMITS)
            } else {
                PolicySnapshot::versioned(999, LIMITS)
            }
        };
        assert_eq!(
            authenticate_with(
                &s,
                &mut churn_first_only,
                &cookies(&[&tok_a, &tok_b]),
                false,
                false
            ),
            Auth::Ok(auth_b.clone())
        );

        // 3. `presented_for_login`: returns Inconclusive (-> 503) whenever ANY presented cookie is
        //    Inconclusive, so sign-in never leaves an unverified live session orphaned or evicts
        //    another session.
        assert_eq!(
            presented_for_login(&s, &mut churn, &HeaderMap::new(), false),
            LoginSession::Resolved(None)
        );
        assert_eq!(
            presented_for_login(&s, &mut churn, &cookies(&[&tok_ended]), false),
            LoginSession::Resolved(None)
        );
        assert_eq!(
            presented_for_login(&s, &mut churn, &cookies(&[&tok_a]), false),
            LoginSession::Inconclusive
        );
        let mut calls = 0usize;
        assert_eq!(
            presented_for_login(
                &s,
                || {
                    calls += 1;
                    if calls <= 2 {
                        PolicySnapshot::versioned(1, LIMITS)
                    } else {
                        PolicySnapshot::versioned(calls as u64, LIMITS)
                    }
                },
                &cookies(&[&tok_a, &tok_b]),
                false,
            ),
            LoginSession::Inconclusive
        );
        assert_eq!(
            presented_for_login(
                &s,
                || PolicySnapshot::fixed(LIMITS),
                &cookies(&[&tok_ended, &tok_a]),
                false
            ),
            LoginSession::Resolved(Some(auth_a.key))
        );

        // 4. `presented_for_logout`: returns Inconclusive (-> 503, no 204, no cookie clear, no
        //    deletion) if ANY presented cookie is Inconclusive; idempotent empty list for
        //    missing/ended cookies even during churn; deduplicates repeated valid cookies.
        assert_eq!(
            presented_for_logout(&s, &mut churn, &HeaderMap::new(), false),
            LogoutSessions::Resolved {
                live: vec![],
                revoke_keys: vec![],
            }
        );
        assert_eq!(
            presented_for_logout(&s, &mut churn, &cookies(&["bogus", &tok_ended]), false),
            LogoutSessions::Resolved {
                live: vec![],
                revoke_keys: vec![],
            }
        );
        assert_eq!(
            presented_for_logout(&s, &mut churn, &cookies(&[&tok_a]), false),
            LogoutSessions::Inconclusive
        );
        assert_eq!(
            presented_for_logout(&s, &mut churn, &cookies(&[&tok_ended, &tok_a]), false),
            LogoutSessions::Inconclusive
        );
        let mut calls = 0usize;
        assert_eq!(
            presented_for_logout(
                &s,
                || {
                    calls += 1;
                    if calls <= 2 {
                        PolicySnapshot::versioned(1, LIMITS)
                    } else {
                        PolicySnapshot::versioned(calls as u64, LIMITS)
                    }
                },
                &cookies(&[&tok_a, &tok_b]),
                false,
            ),
            LogoutSessions::Inconclusive,
            "mixed valid + inconclusive cookies must refuse logout rather than partially confirm 204"
        );
        // Both live sessions are still intact in memory after every inconclusive check above.
        assert_eq!(s.count(), 2);
        assert_eq!(
            presented_for_logout(
                &s,
                || PolicySnapshot::fixed(LIMITS),
                &cookies(&[&tok_a, &tok_a, &tok_b]),
                false
            ),
            LogoutSessions::Resolved {
                revoke_keys: vec![auth_a.key, auth_b.key],
                live: vec![auth_a, auth_b],
            }
        );
    }

    #[test]
    fn logout_detects_cookie_overflow_before_mutations_while_preserving_bound_and_auth() {
        let s = Sessions::default();
        let (tok_first, auth_first) = s.create(admin(), s.generation(), LIMITS).unwrap();
        let (tok_last, auth_last) = s.create(admin(), s.generation(), LIMITS).unwrap();

        // 1. `too_many_session_cookies` is 400 bad_request with no Set-Cookie.
        let resp = too_many_session_cookies();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());

        // 2. At the bound (`MAX_PRESENTED == 32`) split across multiple Cookie headers alongside
        //    unrelated cookies (and the opposite scheme's cookie name + a non-ASCII sibling
        //    cookie): collection is complete, both live sessions are found, and auth works.
        let mut at_bound = HeaderMap::new();
        // 40 unrelated cookies + opposite-scheme cookies do NOT count toward MAX_PRESENTED.
        let unrelated = (0..20)
            .map(|i| format!("other{i}=val{i}; {TLS_COOKIE}=tls{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        at_bound.append(header::COOKIE, unrelated.parse().unwrap());
        // Sibling non-ASCII cookie before a matching cookie in the same Cookie header must not
        // hide the matching cookie.
        let mut raw_header = b"junk=\xff\xfe; ".to_vec();
        raw_header.extend_from_slice(format!("{PLAIN_COOKIE}={tok_first}").as_bytes());
        at_bound.append(header::COOKIE, HeaderValue::from_bytes(&raw_header).unwrap());
        // Add 15 matching cookies in header 2 and 16 (ending with tok_last) in header 3 -> 32 total.
        let mid = (0..15)
            .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
            .collect::<Vec<_>>()
            .join("; ");
        at_bound.append(header::COOKIE, mid.parse().unwrap());
        let mut tail = (15..30)
            .map(|i| format!("{PLAIN_COOKIE}=bogus{i}"))
            .collect::<Vec<_>>();
        tail.push(format!("{PLAIN_COOKIE}={tok_last}"));
        at_bound.append(header::COOKIE, tail.join("; ").parse().unwrap());

        assert_eq!(tokens(&at_bound, false).len(), MAX_PRESENTED);
        assert_eq!(
            authenticate_with(&s, || PolicySnapshot::fixed(LIMITS), &at_bound, false, false),
            Auth::Ok(auth_first.clone())
        );
        assert_eq!(
            presented_for_logout(&s, || PolicySnapshot::fixed(LIMITS), &at_bound, false),
            LogoutSessions::Resolved {
                revoke_keys: vec![auth_first.key, auth_last.key],
                live: vec![auth_first.clone(), auth_last.clone()],
            }
        );

        // 3. Beyond the bound (`MAX_PRESENTED + 1 == 33`) across multiple Cookie headers (with
        //    live session #1 at index 0 and live session #2 at index 32): overflow is detected
        //    BEFORE any policy read or mutation, refusing with TooManyCookies and leaving BOTH
        //    live sessions intact (no partial sign-out), while ordinary authentication still finds
        //    session #1 within the first 32.
        let mut beyond = at_bound.clone();
        beyond.append(header::COOKIE, format!("{PLAIN_COOKIE}=extra33").parse().unwrap());
        let mut snap_reads = 0usize;
        assert_eq!(
            presented_for_logout(
                &s,
                || {
                    snap_reads += 1;
                    PolicySnapshot::versioned(snap_reads as u64, LIMITS)
                },
                &beyond,
                false
            ),
            LogoutSessions::TooManyCookies
        );
        assert_eq!(
            snap_reads, 0,
            "overflow must be rejected before checking any session or reading policy"
        );
        // Also when the 33rd matching cookie itself is the live session: still TooManyCookies.
        let mut beyond_live_33rd = HeaderMap::new();
        for i in 0..MAX_PRESENTED {
            beyond_live_33rd.append(
                header::COOKIE,
                format!("unrelated{i}=1; {PLAIN_COOKIE}=bogus{i}")
                    .parse()
                    .unwrap(),
            );
        }
        beyond_live_33rd.append(
            header::COOKIE,
            format!("{PLAIN_COOKIE}={tok_last}").parse().unwrap(),
        );
        assert_eq!(
            presented_for_logout(&s, || PolicySnapshot::fixed(LIMITS), &beyond_live_33rd, false),
            LogoutSessions::TooManyCookies
        );
        // Neither session was ended (no partial sign-out), and ordinary auth still works.
        assert_eq!(s.count(), 2);
        assert_eq!(
            authenticate_with(&s, || PolicySnapshot::fixed(LIMITS), &beyond, false, false),
            Auth::Ok(auth_first)
        );
        assert!(matches!(s.check(&tok_last, LIMITS, false), Check::Valid(_)));
    }

    #[test]
    fn create_validates_latest_policy_coherently_across_limits_and_generation_interleavings() {
        let manual = crate::clock::ManualTime::new();
        let clock = Arc::new(Clock::with_time(Some(manual.clone())));
        let s = Sessions::new(clock);
        let five_min = Limits {
            idle: Duration::from_secs(5 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };
        let thirty_min = Limits {
            idle: Duration::from_secs(30 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };

        // 1. Review regression: idle extended 5m -> 30m before/during another login at minute 6.
        //    Creating a new session observes the latest coherent 30m policy under locks so the
        //    healthy unrelated session at minute 6 is NOT pruned and returned limits equal 30m.
        let (unrelated_tok, _) = s.create(admin(), s.generation(), five_min).unwrap();
        manual.advance(Duration::from_secs(6 * 60));
        let Created::Created(new_tok, _, observed_limits) = s.create_with(admin(), s.generation(), || {
            PolicySnapshot::versioned(2, thirty_min)
        }) else {
            panic!("expected coherent creation under extended 30m limits");
        };
        assert_eq!(observed_limits, thirty_min);
        assert!(
            matches!(s.check(&unrelated_tok, thirty_min, false), Check::Valid(_)),
            "healthy unrelated session at minute 6 must survive concurrent 5m -> 30m extension"
        );
        assert!(matches!(s.check(&new_tok, thirty_min, false), Check::Valid(_)));

        // 2. Straddled extension mid-create (before=v1 5m, now=6m, after=v2 30m): attempt 1 holds
        //    both `credentials` and `store`, detects mismatch, releases both locks, retries on
        //    attempt 2 with coherent (6m, 30m), and preserves the unrelated session.
        let (unrelated2_tok, _) = s.create(admin(), s.generation(), five_min).unwrap();
        manual.advance(Duration::from_secs(6 * 60));
        let mut reads = 0usize;
        let res = s.create_with(admin(), s.generation(), || {
            assert!(
                !s.credentials_is_free() && !s.store_is_free(),
                "create_with must hold credentials -> store across (before, now, after)"
            );
            reads += 1;
            if reads == 1 {
                PolicySnapshot::versioned(1, five_min)
            } else {
                PolicySnapshot::versioned(2, thirty_min)
            }
        });
        assert!(matches!(res, Created::Created(_, _, l) if l == thirty_min));
        assert_eq!(reads, 4);
        assert!(
            matches!(s.check(&unrelated2_tok, thirty_min, false), Check::Valid(_)),
            "straddled 5m -> 30m extension must retry and keep unrelated session alive"
        );

        // 3. Value-equal ABA (`5m -> 30m -> 5m` with live `ArcSwap<Settings>`) + clock advancing
        //    past 5m between `before` and `after`: detected by `Arc::ptr_eq`, retried coherently,
        //    and prunes the genuinely expired session.
        let make_settings = |idle_mins: u64| {
            let mut st = crate::settings::Settings::default();
            st.web.session_idle = picket_api::DurationStr::minutes(idle_mins);
            st.web.session_lifetime = picket_api::DurationStr::hours(12);
            Arc::new(st)
        };
        let ms_aba = Sessions::new(Arc::new(Clock::with_time(Some(manual.clone()))));
        let published = arc_swap::ArcSwap::new(make_settings(5));
        let (expiring_tok, _) = ms_aba.create(admin(), ms_aba.generation(), five_min).unwrap();
        manual.advance(Duration::from_secs(299));
        let mut aba_reads = 0usize;
        let res_aba = ms_aba.create_with(admin(), ms_aba.generation(), || {
            aba_reads += 1;
            if aba_reads == 2 {
                published.store(make_settings(30));
                published.store(make_settings(5));
                manual.advance(Duration::from_secs(2));
            }
            PolicySnapshot::from_settings(published.load_full())
        });
        assert!(matches!(res_aba, Created::Created(_, _, l) if l == five_min));
        assert_eq!(aba_reads, 4);
        assert_eq!(
            ms_aba.check(&expiring_tok, five_min, false),
            Check::Ended,
            "ABA retry must prune session genuinely expired at coherent 301s under 5m limits"
        );

        // 4. Deterministic generation + limits interleaving: attempt 1 mismatches policy and
        //    releases BOTH `credentials` and `store`; a concurrent `change_credentials` commits
        //    before attempt 2 re-acquires `credentials`; attempt 2 immediately returns
        //    `StaleGeneration` without reading policy again or creating any session.
        let mut s_gen = Sessions::new(Arc::new(Clock::with_time(Some(manual.clone()))));
        let gen0 = s_gen.generation();
        let (_, replacing_auth) = s_gen.create(admin(), gen0, thirty_min).unwrap();
        let s_gen_clone = s_gen.clone();
        s_gen.on_policy_retry = Some(Arc::new(move || {
            assert!(
                s_gen_clone.credentials_is_free() && s_gen_clone.store_is_free(),
                "both credentials and store locks must be released before mismatch retry"
            );
            let s_other = s_gen_clone.clone();
            std::thread::spawn(move || {
                s_other
                    .change_credentials(|| Ok::<(), std::convert::Infallible>(()))
                    .unwrap();
            })
            .join()
            .unwrap();
        }));
        let mut gen_reads = 0usize;
        assert_eq!(
            s_gen.create_replacing_with(admin(), gen0, Some(&replacing_auth.key), || {
                assert!(!s_gen.credentials_is_free() && !s_gen.store_is_free());
                gen_reads += 1;
                PolicySnapshot::versioned(gen_reads as u64, thirty_min)
            }),
            Created::StaleGeneration
        );
        assert_eq!(
            gen_reads, 2,
            "attempt 2 must observe bumped generation before reading policy again"
        );
        assert_eq!(s_gen.count(), 0);

        // 5. Persistent policy churn -> `Inconclusive`: leaves unrelated sessions, `replacing`,
        //    and `ended` watch completely untouched even when at `MAX_SESSIONS`.
        let s_churn = Sessions::new(Arc::new(Clock::with_time(Some(manual.clone()))));
        let g = s_churn.generation();
        let mut tokens_at_cap = Vec::with_capacity(MAX_SESSIONS);
        let mut replacing_key = None;
        for i in 0..MAX_SESSIONS {
            manual.advance(Duration::from_secs(1));
            let (tok, auth) = s_churn.create(admin(), g, thirty_min).unwrap();
            if i == MAX_SESSIONS - 1 {
                replacing_key = Some(auth.key);
            }
            tokens_at_cap.push(tok);
        }
        let mut ended_rx = s_churn.ended();
        ended_rx.borrow_and_update();
        let mut ver = 0u64;
        assert_eq!(
            s_churn.create_replacing_with(admin(), g, replacing_key.as_ref(), || {
                ver += 1;
                PolicySnapshot::versioned(ver, five_min)
            }),
            Created::Inconclusive
        );
        assert_eq!(ver as usize, MAX_POLICY_OBSERVATION_ATTEMPTS * 2);
        assert_eq!(s_churn.count(), MAX_SESSIONS);
        assert!(!ended_rx.has_changed().unwrap());
        for tok in &tokens_at_cap {
            assert!(matches!(s_churn.check(tok, thirty_min, false), Check::Valid(_)));
        }

        // 6. Coherent `create_replacing_with` at `MAX_SESSIONS` atomically removes `replacing`
        //    without evicting any unrelated healthy session, and signals `ended`.
        let Created::Created(replacement_tok, _, l) =
            s_churn.create_replacing_with(admin(), g, replacing_key.as_ref(), || {
                PolicySnapshot::versioned(999, thirty_min)
            })
        else {
            panic!("expected coherent replacement");
        };
        assert_eq!(l, thirty_min);
        assert_eq!(s_churn.count(), MAX_SESSIONS);
        assert!(ended_rx.has_changed().unwrap());
        assert_eq!(
            s_churn.check(tokens_at_cap.last().unwrap(), thirty_min, false),
            Check::Ended,
            "replaced session must end"
        );
        for tok in &tokens_at_cap[..MAX_SESSIONS - 1] {
            assert!(
                matches!(s_churn.check(tok, thirty_min, false), Check::Valid(_)),
                "no unrelated healthy session may be evicted when replacing makes room"
            );
        }
        assert!(matches!(
            s_churn.check(&replacement_tok, thirty_min, false),
            Check::Valid(_)
        ));
    }

    #[test]
    fn logout_resolution_is_readonly_and_revokes_expired_keys_on_success() {
        let manual = crate::clock::ManualTime::new();
        let s = Sessions::new(Arc::new(Clock::with_time(Some(manual.clone()))));
        let five_min = Limits {
            idle: Duration::from_secs(5 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };
        let thirty_min = Limits {
            idle: Duration::from_secs(30 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };

        let (tok_a, auth_a) = s.create(admin(), s.generation(), thirty_min).unwrap();
        manual.advance(Duration::from_secs(10 * 60));
        let (tok_b, auth_b) = s.create(admin(), s.generation(), thirty_min).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{PLAIN_COOKIE}={tok_a}; {PLAIN_COOKIE}={tok_b}")
                .parse()
                .unwrap(),
        );

        // 1. Cookie A exceeds the 5-min idle limit, while Cookie B hits inconclusive policy churn:
        //    neither `presented_for_logout` nor `presented_for_login` may remove A from the store.
        let mut calls = 0usize;
        assert_eq!(
            presented_for_logout(
                &s,
                || {
                    calls += 1;
                    if calls <= 2 {
                        PolicySnapshot::versioned(1, five_min)
                    } else {
                        PolicySnapshot::versioned(calls as u64, thirty_min)
                    }
                },
                &headers,
                false,
            ),
            LogoutSessions::Inconclusive
        );
        assert_eq!(
            s.count(),
            2,
            "inconclusive logout must not delete expired cookie A"
        );

        let mut login_calls = 0usize;
        assert_eq!(
            presented_for_login(
                &s,
                || {
                    login_calls += 1;
                    if login_calls <= 2 {
                        PolicySnapshot::versioned(1, five_min)
                    } else {
                        PolicySnapshot::versioned(login_calls as u64, thirty_min)
                    }
                },
                &headers,
                false,
            ),
            LoginSession::Inconclusive
        );
        assert_eq!(
            s.count(),
            2,
            "inconclusive login inspection must not delete cookie A"
        );
        // Extending limits to 30 min still finds A live because failed logout never deleted it.
        assert!(matches!(s.check(&tok_a, thirty_min, false), Check::Valid(_)));

        // Re-age A past 5 min (keep B fresh), then resolve logout coherently under 5 min:
        // A is classified expired (not in `live`), B is live, and BOTH keys appear in
        // `revoke_keys` so revoking them prevents a later 30-min extension from resurrecting A.
        manual.advance(Duration::from_secs(10 * 60));
        assert!(matches!(s.check(&tok_b, thirty_min, true), Check::Valid(_)));
        let LogoutSessions::Resolved { live, revoke_keys } =
            presented_for_logout(&s, || PolicySnapshot::fixed(five_min), &headers, false)
        else {
            panic!("expected coherent logout resolution");
        };
        assert_eq!(live, vec![auth_b.clone()]);
        assert_eq!(revoke_keys, vec![auth_a.key, auth_b.key]);
        // Resolution itself stayed read-only until logout commits revocation.
        assert_eq!(s.count(), 2);
        for key in revoke_keys {
            s.end(&key);
        }
        assert_eq!(s.count(), 0);
        assert_eq!(
            s.check(&tok_a, thirty_min, false),
            Check::Ended,
            "a later policy extension must not resurrect an expired cookie after successful logout"
        );
        assert_eq!(s.check(&tok_b, thirty_min, false), Check::Ended);
    }
}
