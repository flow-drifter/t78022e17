//! Who a request is and what it may do (core.md §12, docs/decisions/0009), in three parts:
//!
//! - **Verification** ([`AuthState::verify`], [`AuthState::login`]): credentials in, an
//!   [`Identity`] out. The one verifier is the local administrator: one account, `admin`, its
//!   password stored only as an argon2id hash in `ui_account`. A future provider (an OpenID
//!   Connect login) would produce an identity of its own [`Provider`] and subject and hand it to
//!   the same session store; nothing past this module checks a password.
//! - **Sessions** (`web::session`): how a browser stays signed in as an identity.
//! - **Authorization** ([`authorize`]): what an identity may do. The guard asks it on every API
//!   request after the session check, so being signed in doesn't by itself grant anything.
//!
//! **Failed sign-ins:** from one IP, after 5 failures in 1 min, core answers `429` for 1 min; 10
//! failures from one IP within 10 min raise `ui_auth_failures`. "One IP" is an IPv4 address or
//! an IPv6 /64 ([`crate::net::share_key`]): a host picks privacy addresses from its /64 at will,
//! so per-address counts would give it a fresh limit, and a fresh waiter share, per address. The
//! current password of a password change counts the same way.
//!
//! **argon2 is bounded** (README §2): [`ARGON2_SLOTS`] verifications at once, each IP with at
//! most [`MAX_CHECKS_PER_IP`] checks waiting or running (`429` beyond) and [`MAX_CHECKS`] in all
//! (`503` beyond, or after [`SLOT_WAIT`]). The block is checked again once a check gets its slot,
//! and the slot, the IP's share and the failure count stay with the verification itself, so a
//! cancelled request neither frees a slot early nor escapes the count.
//!
//! **The stored hash is read at each check**, never cached: a password is checked once per
//! sign-in or password change, not per request, so a cache would save nothing and could only
//! hand back a replaced hash. A password change replaces the hash only while it is still the one
//! the current password was verified against, in the same write ([`AuthState::set_password`]):
//! of two changes made with the same current password, the second is refused. An offline
//! `picket-core passwd` runs only while core is stopped (it takes the data directory's lock), so
//! the restart that follows ends every session.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::session::{Authenticated, Created, Limits, PolicySnapshot, Sessions};
use crate::db::Db;
use crate::error::CoreError;
use crate::instance::ADMIN;

/// Maximum password length in bytes.
pub const MAX_PASSWORD: usize = 1024;

/// Saved per-account UI theme override (`None` follows the browser).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UiTheme {
    Light,
    Dark,
}

impl UiTheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn from_db(value: &str) -> Result<Self, CoreError> {
        match value {
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            other => Err(CoreError::Other(anyhow!("invalid stored UI theme {other:?}"))),
        }
    }
}

/// Stored metadata and preferences for a local account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRecord {
    pub changed_at: String,
    pub initial_password: bool,
    pub theme: Option<UiTheme>,
    /// Whether the console shows tables with Compact rows (`false` = normal density).
    pub compact_rows: bool,
}

/// A change to a local account's UI preferences. A field left `None` keeps its stored value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreferenceChange {
    /// `Some(None)` clears the theme override, so the console follows the browser.
    pub theme: Option<Option<UiTheme>>,
    pub compact_rows: Option<bool>,
}

/// Reads an account's stored metadata and preferences, `None` for an unknown name.
fn read_account(c: &rusqlite::Connection, subject: &str) -> Result<Option<AccountRecord>, CoreError> {
    let row: Option<(String, i64, Option<String>, i64)> =
        rusqlite::OptionalExtension::optional(c.query_row(
            "SELECT changed_at, initial_password, theme, compact_rows FROM ui_account WHERE name = ?1",
            [subject],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ))?;
    let Some((changed_at, initial_password, theme, compact_rows)) = row else {
        return Ok(None);
    };
    Ok(Some(AccountRecord {
        changed_at,
        initial_password: initial_password != 0,
        theme: theme.as_deref().map(UiTheme::from_db).transpose()?,
        compact_rows: compact_rows != 0,
    }))
}

/// Hashes a password with argon2id (the `argon2` crate's defaults: m = 19 MiB, t = 2, p = 1).
pub fn hash_password(pw: &str) -> Result<String> {
    Argon2::default()
        .hash_password(pw.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("argon2: {e}"))
}

/// Verifies a password against a stored argon2id hash.
pub fn verify_password(pw: &str, hash: &str) -> bool {
    Argon2::default().verify_password(pw.as_bytes(), hash).is_ok()
}

/// Checks a new password: non-empty, at most [`MAX_PASSWORD`] bytes, no control characters.
pub fn check_new_password(pw: &str) -> Result<(), String> {
    if pw.is_empty() {
        return Err("the password can't be empty".into());
    }
    if pw.len() > MAX_PASSWORD {
        return Err(format!("the password is longer than {MAX_PASSWORD} bytes"));
    }
    if pw.chars().any(char::is_control) {
        return Err("the password can't hold control characters".into());
    }
    Ok(())
}

/// What verified an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// The administrator's password, stored in core.
    Local,
}

impl Provider {
    /// The name `GET session` shows.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
        }
    }
}

/// Who a request is: a subject as its provider names it. A provider's subjects never stand for
/// another's, so the pair is the identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub provider: Provider,
    pub subject: String,
}

impl Identity {
    /// The local administrator.
    pub fn local_admin() -> Self {
        Self {
            provider: Provider::Local,
            subject: ADMIN.to_string(),
        }
    }
}

/// Whether `identity` may use the UI API. One rule today: the local administrator may do
/// everything and no one else anything. An identity from a provider added later is refused here
/// until a rule names it.
pub fn authorize(identity: &Identity) -> bool {
    identity.provider == Provider::Local && identity.subject == ADMIN
}

/// Limiter thresholds (core.md §12).
pub const BLOCK_FAILURES: usize = 5;
pub const BLOCK_WINDOW: Duration = Duration::from_secs(60);
pub const BLOCK_FOR: Duration = Duration::from_secs(60);
pub const ALERT_FAILURES: usize = 10;
pub const ALERT_WINDOW: Duration = Duration::from_secs(600);
/// IPs tracked at once; beyond it the stalest are forgotten.
const MAX_TRACKED: usize = 10_000;

#[derive(Default)]
struct IpRecord {
    failures: VecDeque<Instant>,
    blocked_until: Option<Instant>,
    alerted_at: Option<Instant>,
}

/// What a failure led to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FailOutcome {
    /// The IP is now blocked (answer 429).
    pub blocked: bool,
    /// Raise `ui_auth_failures` for this IP.
    pub alert: bool,
}

/// Failed-login tracking per IP.
#[derive(Default)]
pub struct Limiter {
    ips: HashMap<IpAddr, IpRecord>,
}

impl Limiter {
    /// `Some(retry_after)` while `ip` is blocked.
    pub fn blocked(&mut self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let rec = self.ips.get_mut(&ip)?;
        match rec.blocked_until {
            Some(t) if t > now => Some(t - now),
            Some(_) => {
                rec.blocked_until = None;
                None
            }
            None => None,
        }
    }

    pub fn fail(&mut self, ip: IpAddr, now: Instant) -> FailOutcome {
        if self.ips.len() >= MAX_TRACKED && !self.ips.contains_key(&ip) {
            self.evict(now);
        }
        let rec = self.ips.entry(ip).or_default();
        rec.failures.push_back(now);
        while rec
            .failures
            .front()
            .is_some_and(|t| now.duration_since(*t) > ALERT_WINDOW)
        {
            rec.failures.pop_front();
        }
        while rec.failures.len() > ALERT_FAILURES * 4 {
            rec.failures.pop_front();
        }
        let recent = rec
            .failures
            .iter()
            .filter(|t| now.duration_since(**t) <= BLOCK_WINDOW)
            .count();
        let mut out = FailOutcome::default();
        if recent >= BLOCK_FAILURES {
            rec.blocked_until = Some(now + BLOCK_FOR);
            out.blocked = true;
        }
        if rec.failures.len() >= ALERT_FAILURES
            && rec
                .alerted_at
                .is_none_or(|t| now.duration_since(t) > ALERT_WINDOW)
        {
            rec.alerted_at = Some(now);
            out.alert = true;
        }
        out
    }

    fn evict(&mut self, now: Instant) {
        self.ips.retain(|_, r| {
            r.blocked_until.is_some_and(|t| t > now)
                || r.failures
                    .back()
                    .is_some_and(|t| now.duration_since(*t) <= ALERT_WINDOW)
        });
        if self.ips.len() >= MAX_TRACKED {
            // Still full: forget the stalest half.
            let mut by_age: Vec<(IpAddr, Instant)> = self
                .ips
                .iter()
                .map(|(ip, r)| (*ip, r.failures.back().copied().unwrap_or(now)))
                .collect();
            by_age.sort_by_key(|(_, t)| *t);
            for (ip, _) in by_age.into_iter().take(MAX_TRACKED / 2) {
                self.ips.remove(&ip);
            }
        }
    }
}

/// Why a password check didn't verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Wrong user or password, counted; or, at sign-in, the password changed while it was checked.
    Failed,
    /// Too many failures (429).
    Blocked(Duration),
    /// This IP already has its share of password checks waiting or running (429).
    Throttled,
    /// Every password-check slot is taken, or the stored hash can't be read (503).
    Busy,
}

/// A password verified against the stored hash: who, and the hash it matched, which a password
/// change must still find stored.
#[derive(Clone)]
pub struct Verified {
    identity: Identity,
    hash: String,
}

impl Verified {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
}

/// argon2 verifications running at once: each needs ~19 MiB and tens of ms.
pub const ARGON2_SLOTS: usize = 2;
/// Password checks (waiting for a slot or running) per IP; beyond it `429` (README §2, Bounded:
/// each client gets a capped share). A few sign-ins at once from one host (tabs, a retry) fit.
pub const MAX_CHECKS_PER_IP: usize = 4;
/// Password checks waiting or running in all; beyond it `503`.
pub const MAX_CHECKS: usize = 32;
/// The longest a check waits for an argon2 slot before `503`.
pub const SLOT_WAIT: Duration = Duration::from_secs(10);

/// Password checks waiting or running, in all and per IP.
#[derive(Default)]
struct Waiting {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// One admitted password check; dropping it frees its place (also when the request is
/// cancelled, or when argon2 ends after the request went away).
struct Ticket {
    inner: Arc<Inner>,
    ip: IpAddr,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Ok(mut w) = self.inner.waiting.lock() {
            w.total = w.total.saturating_sub(1);
            if let Some(n) = w.per_ip.get_mut(&self.ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    w.per_ip.remove(&self.ip);
                }
            }
        }
    }
}

struct Inner {
    db: Db,
    limiter: Mutex<Limiter>,
    permits: Arc<Semaphore>,
    waiting: Mutex<Waiting>,
    /// Raises `ui_auth_failures` (None in tests that don't need it).
    alerts: Option<crate::alerts::Alerts>,
    clock: Arc<crate::clock::Clock>,
    #[cfg(test)]
    on_verify: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Shared auth state: the verifier and the session store.
pub struct AuthState {
    inner: Arc<Inner>,
    pub sessions: Sessions,
}

impl Inner {
    fn blocked(&self, ip: IpAddr) -> Option<Duration> {
        let ip = crate::net::share_key(ip);
        self.limiter
            .lock()
            .ok()
            .and_then(|mut l| l.blocked(ip, Instant::now()))
    }

    /// Counts a failure and raises `ui_auth_failures` when it is due (core.md §9, §12). Runs
    /// wherever the failure is decided, so a cancelled request is still counted.
    fn fail(&self, ip: IpAddr, handle: Option<&tokio::runtime::Handle>) -> FailOutcome {
        let out = self
            .limiter
            .lock()
            .map(|mut l| l.fail(ip, Instant::now()))
            .unwrap_or_default();
        if out.alert
            && let (Some(alerts), Some(h)) = (self.alerts.clone(), handle)
        {
            let ip = crate::net::share_label(ip);
            h.spawn(async move {
                let spec = crate::alerts::RaiseSpec::new(
                    "ui_auth_failures",
                    crate::alerts::Severity::Warning,
                    format!("ui_auth_failures:{ip}"),
                    format!("Repeated failed UI sign-ins from {ip}"),
                    serde_json::json!({"ip": ip, "failures": ALERT_FAILURES, "window": "10m"}),
                );
                if let Err(e) = alerts.raise(spec).await {
                    tracing::warn!(error = %e, "cannot raise ui_auth_failures");
                }
            });
        }
        out
    }

    /// Admits one password check for `ip`, within its share and the total.
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Ticket, Refused> {
        let mut w = self.waiting.lock().map_err(|_| Refused::Busy)?;
        let mine = w.per_ip.get(&ip).copied().unwrap_or(0);
        if mine >= MAX_CHECKS_PER_IP {
            return Err(Refused::Throttled);
        }
        if w.total >= MAX_CHECKS {
            return Err(Refused::Busy);
        }
        w.total += 1;
        w.per_ip.insert(ip, mine + 1);
        Ok(Ticket {
            inner: self.clone(),
            ip,
        })
    }

    /// The stored hash, read now.
    async fn stored_hash(&self) -> Result<String, CoreError> {
        self.db
            .read(|c| {
                Ok::<_, CoreError>(c.query_row(
                    "SELECT password_argon2id FROM ui_account WHERE name = ?1",
                    [ADMIN],
                    |r| r.get(0),
                )?)
            })
            .await
    }
}

/// Why [`AuthState::login_with`] did not create a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginRefused {
    Refused(Refused),
    /// Settings policy kept changing across all bounded observation attempts while pruning
    /// existing sessions; no session was created, replaced, pruned, or evicted.
    PolicyUnavailable,
}

impl AuthState {
    /// `clock` measures the sessions' ages (`web::session`) and dates password changes.
    pub fn new(db: Db, alerts: Option<crate::alerts::Alerts>, clock: Arc<crate::clock::Clock>) -> Self {
        Self {
            inner: Arc::new(Inner {
                db,
                limiter: Mutex::new(Limiter::default()),
                permits: Arc::new(Semaphore::new(ARGON2_SLOTS)),
                waiting: Mutex::new(Waiting::default()),
                alerts,
                clock: clock.clone(),
                #[cfg(test)]
                on_verify: Mutex::new(None),
            }),
            sessions: Sessions::new(clock),
        }
    }

    /// Checks `user`/`pw` from `ip` through the limiter (core.md §12): a blocked IP is refused
    /// without a verification, before and again after waiting for an argon2 slot (a burst queued
    /// before the block starts is stopped by it); a wrong password is counted. The stored hash is
    /// read once the slot is held. The argon2 slot and the IP's share are held until the
    /// verification itself ends, and the failure is counted there, so cancelling the request (an
    /// HTTP/2 stream reset) neither frees a slot early nor skips the count.
    pub async fn verify(&self, ip: IpAddr, user: &str, pw: &str) -> Result<Verified, Refused> {
        let ip = crate::net::share_key(ip);
        if let Some(d) = self.inner.blocked(ip) {
            return Err(Refused::Blocked(d));
        }
        let handle = tokio::runtime::Handle::try_current().ok();
        if user != ADMIN || pw.len() > MAX_PASSWORD {
            return Err(self.failed(ip, handle.as_ref()));
        }
        let ticket = self.inner.admit(ip)?;
        // Read before the slot is taken, so nothing is awaited between taking it and handing it to
        // the verification: a cancelled request then frees it only once Argon2 ends. A change
        // committed meanwhile still wins: the password change's write and a new session both
        // check that the credentials didn't change since (`set_password`, `Sessions::create`).
        let hash = self.inner.stored_hash().await.map_err(|_| Refused::Busy)?;
        let permit = match tokio::time::timeout(SLOT_WAIT, self.inner.permits.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => return Err(Refused::Busy),
        };
        // The block may have started while this check waited.
        if let Some(d) = self.inner.blocked(ip) {
            return Err(Refused::Blocked(d));
        }
        let inner = self.inner.clone();
        let pw = pw.to_string();
        let joined = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _ticket = ticket;
            #[cfg(test)]
            let hook = inner
                .on_verify
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            if verify_password(&pw, &hash) {
                Ok(hash)
            } else {
                Err(inner.fail(ip, handle.as_ref()))
            }
        })
        .await;
        match joined {
            Ok(Ok(hash)) => Ok(Verified {
                identity: Identity::local_admin(),
                hash,
            }),
            Ok(Err(out)) if out.blocked => Err(Refused::Blocked(BLOCK_FOR)),
            Ok(Err(_)) => Err(Refused::Failed),
            Err(_) => Err(Refused::Busy),
        }
    }

    fn failed(&self, ip: IpAddr, handle: Option<&tokio::runtime::Handle>) -> Refused {
        if self.inner.fail(ip, handle).blocked {
            Refused::Blocked(BLOCK_FOR)
        } else {
            Refused::Failed
        }
    }

    /// Signs `user` in from `ip`: [`Self::verify`], then a new session (`web::session`). The
    /// session store's generation is read before the hash is, so a sign-in checked against a
    /// password that a change replaced meanwhile makes no session (`Failed`, not counted again).
    /// `replacing`, the session the request presented, ends once the password is accepted and
    /// before the new one is created.
    pub async fn login(
        &self,
        ip: IpAddr,
        user: &str,
        pw: &str,
        limits: Limits,
        replacing: Option<&crate::web::session::Key>,
    ) -> Result<(String, Authenticated), Refused> {
        match self
            .login_with(
                ip,
                user,
                pw,
                || PolicySnapshot::fixed(limits),
                replacing.map_or(&[][..], std::slice::from_ref),
            )
            .await
        {
            Ok((token, auth, _)) => Ok((token, auth)),
            Err(LoginRefused::Refused(r)) => Err(r),
            Err(LoginRefused::PolicyUnavailable) => Err(Refused::Busy),
        }
    }

    /// [`Self::login`], reading the latest coherent session policy under `credentials -> store`
    /// after password verification completes so a concurrent limits extension (e.g. 5 min -> 30
    /// min during Argon2) never prunes healthy unrelated sessions or stamps a stale
    /// [`super::session::SessionView`], and every key in `replacing` is removed only once
    /// generation and policy checks succeed.
    pub async fn login_with(
        &self,
        ip: IpAddr,
        user: &str,
        pw: &str,
        snapshot: impl FnMut() -> PolicySnapshot,
        replacing: &[crate::web::session::Key],
    ) -> Result<(String, Authenticated, Limits), LoginRefused> {
        let generation = self.sessions.generation();
        let v = self.verify(ip, user, pw).await.map_err(LoginRefused::Refused)?;
        match self
            .sessions
            .create_replacing_with(v.identity, generation, replacing, snapshot)
        {
            Created::Created(token, auth, limits) => Ok((token, auth, limits)),
            Created::StaleGeneration => Err(LoginRefused::Refused(Refused::Failed)),
            Created::Inconclusive => Err(LoginRefused::PolicyUnavailable),
        }
    }

    /// Counts a failed sign-in at a given time (tests replay spread-out failures with it).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn record_failure_at(&self, ip: IpAddr, at: Instant) -> FailOutcome {
        self.inner
            .limiter
            .lock()
            .map(|mut l| l.fail(crate::net::share_key(ip), at))
            .unwrap_or_default()
    }

    /// Changes the password to `new` (core.md §12) for the holder of `current`, a password
    /// [`Self::verify`] accepted. The write replaces the stored hash only while it is still
    /// `current`'s, else nothing changes and the change is refused (`409`: another change came
    /// first). With the commit, on the writer itself (so a request dropped after its write was
    /// queued still completes), every session ends, under the lock that creating a session takes
    /// (`Sessions::change_credentials`); then the caller gets a new one (its token and session are
    /// returned), and `initial-password` is deleted.
    pub async fn set_password(
        &self,
        data_dir: &std::path::Path,
        current: Verified,
        new: &str,
        limits: Limits,
        source_ip: Option<String>,
    ) -> Result<(String, Authenticated), CoreError> {
        self.set_password_with(
            data_dir,
            current,
            new,
            move || PolicySnapshot::fixed(limits),
            source_ip,
        )
        .await
    }

    /// [`Self::set_password`], validating the latest coherent policy under `credentials -> store`
    /// when creating the replacement session after commit.
    pub async fn set_password_with(
        &self,
        data_dir: &std::path::Path,
        current: Verified,
        new: &str,
        mut snapshot: impl FnMut() -> PolicySnapshot + Send + 'static,
        source_ip: Option<String>,
    ) -> Result<(String, Authenticated), CoreError> {
        check_new_password(new).map_err(CoreError::Invalid)?;
        let new = new.to_string();
        let hash = tokio::task::spawn_blocking(move || hash_password(&new))
            .await
            .map_err(|e| CoreError::Other(anyhow!("{e}")))??;
        let sessions = self.sessions.clone();
        let clock = self.inner.clock.clone();
        let data_dir = data_dir.to_path_buf();
        self.inner
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let now = clock.now_ts();
                let changed = tx.execute(
                    "UPDATE ui_account SET password_argon2id = ?1, changed_at = ?2, initial_password = 0
                     WHERE name = ?3 AND password_argon2id = ?4",
                    rusqlite::params![hash, now, ADMIN, current.hash],
                )?;
                if changed == 0 {
                    return Err(CoreError::Conflict(
                        "the password was changed since the current password was checked; nothing changed: \
                         sign in with the new password"
                            .into(),
                    ));
                }
                tx.execute(
                    "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json) VALUES (?1, ?2, 'account', ?3, ?4)",
                    rusqlite::params![now, source_ip, ADMIN, r#"{"op":"update","password":"<redacted>","source":"ui"}"#],
                )?;
                // The commit and the end of every session under one lock: a sign-in verified
                // against the old password creates no session after it (`web::session`).
                sessions.change_credentials(move || tx.commit())?;
                remove_initial_password(&data_dir);
                let generation = sessions.generation();
                match sessions.create_with(current.identity.clone(), generation, &mut snapshot) {
                    Created::Created(token, auth, _) => Ok((token, auth)),
                    Created::Inconclusive => sessions
                        .create_without_pruning(current.identity, generation)
                        .ok_or_else(|| CoreError::Other(anyhow!("the session store is unavailable"))),
                    Created::StaleGeneration => {
                        Err(CoreError::Other(anyhow!("the session store is unavailable")))
                    }
                }
            })
            .await
    }

    /// Reads the stored metadata and preferences for a local account.
    pub async fn account(&self, identity: &Identity) -> Result<AccountRecord, CoreError> {
        let Provider::Local = identity.provider;
        let subject = identity.subject.clone();
        self.inner
            .db
            .read(move |c| {
                read_account(c, &subject)?
                    .ok_or_else(|| CoreError::NotFound(format!("unknown account {subject:?}")))
            })
            .await
    }

    /// Saves the preferences `change` names for a local account and keeps the others.
    pub async fn set_preferences(
        &self,
        identity: &Identity,
        change: PreferenceChange,
    ) -> Result<AccountRecord, CoreError> {
        let Provider::Local = identity.provider;
        let subject = identity.subject.clone();
        let set_theme = change.theme.is_some();
        let theme_value = change.theme.flatten().map(UiTheme::as_str);
        let compact_rows = change.compact_rows.map(i64::from);
        self.inner
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let changed = tx.execute(
                    "UPDATE ui_account SET theme = CASE WHEN ?1 THEN ?2 ELSE theme END, \
                     compact_rows = COALESCE(?3, compact_rows) WHERE name = ?4",
                    rusqlite::params![set_theme, theme_value, compact_rows, &subject],
                )?;
                if changed == 0 {
                    return Err(CoreError::NotFound(format!("unknown account {subject:?}")));
                }
                let rec = read_account(&tx, &subject)?
                    .ok_or_else(|| CoreError::NotFound(format!("unknown account {subject:?}")))?;
                tx.commit()?;
                Ok(rec)
            })
            .await
    }
}

/// Deletes `<data_dir>/initial-password` once the password has changed.
pub fn remove_initial_password(data_dir: &std::path::Path) {
    let p = data_dir.join(crate::instance::INITIAL_PASSWORD);
    match std::fs::remove_file(&p) {
        Ok(()) => {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort directory fsync")]
            let _ = crate::util::fsync_dir(data_dir);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "cannot delete initial-password"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::session::Check;

    #[test]
    fn hashing() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn limiter_blocks_and_alerts() {
        let mut l = Limiter::default();
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..4 {
            let o = l.fail(ip, t0 + Duration::from_secs(i));
            assert!(!o.blocked);
        }
        assert!(l.blocked(ip, t0 + Duration::from_secs(4)).is_none());
        let o = l.fail(ip, t0 + Duration::from_secs(5));
        assert!(o.blocked && !o.alert);
        assert!(l.blocked(ip, t0 + Duration::from_secs(30)).is_some());
        assert!(
            l.blocked(ip, t0 + Duration::from_secs(70)).is_none(),
            "blocked for 1 min"
        );
        // Spread failures: 10 within 10 min alert once, without a block.
        let ip2: IpAddr = "10.0.0.9".parse().unwrap();
        let mut alerts = 0;
        for i in 0..12u64 {
            let o = l.fail(ip2, t0 + Duration::from_secs(i * 50));
            assert!(!o.blocked);
            alerts += o.alert as u32;
        }
        assert_eq!(alerts, 1);
        // Another IP is unaffected.
        assert!(l.blocked("10.0.0.10".parse().unwrap(), t0).is_none());
    }

    /// A full table forgets old failures first, and never the addresses blocked last.
    #[test]
    fn a_full_limiter_keeps_the_latest_blocks() {
        let mut l = Limiter::default();
        let t0 = Instant::now();
        let ip = |n: usize| IpAddr::from((n as u32 + 1).to_be_bytes());
        for n in 0..MAX_TRACKED {
            l.fail(ip(n), t0 + Duration::from_millis(n as u64));
        }
        let blocked = ip(MAX_TRACKED - 1);
        let now = t0 + Duration::from_secs(20);
        for _ in 1..BLOCK_FAILURES {
            l.fail(blocked, now);
        }
        l.fail(ip(MAX_TRACKED), now + Duration::from_millis(1));
        assert_eq!(l.ips.len(), MAX_TRACKED / 2 + 1, "the stalest half is gone");
        assert!(!l.ips.contains_key(&ip(0)));
        assert!(l.blocked(blocked, now).is_some());

        // Once the old ones are past the alert window, they alone make room.
        let later = now + ALERT_WINDOW + Duration::from_secs(1);
        for n in 0..MAX_TRACKED {
            l.fail(ip(n), later);
        }
        assert!((0..MAX_TRACKED).all(|n| l.ips.contains_key(&ip(n))));
        assert!(!l.ips.contains_key(&ip(MAX_TRACKED)));
    }

    async fn auth_state(pw: &str) -> (tempfile::TempDir, AuthState) {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        let hash = hash_password(pw).unwrap();
        db.write(move |c| {
            c.execute(
                "INSERT INTO ui_account(name, password_argon2id, changed_at) VALUES ('admin', ?1, '')",
                [hash],
            )?;
            Ok::<_, CoreError>(())
        })
        .await
        .unwrap();
        (d, AuthState::new(db, None, Arc::default()))
    }

    impl AuthState {
        fn failures(&self, ip: IpAddr) -> usize {
            let l = self.inner.limiter.lock().unwrap();
            l.ips.get(&ip).map_or(0, |r| r.failures.len())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_check_keeps_its_slot_until_argon2_ends_and_is_counted() {
        // core.md §12, README §2 Bounded: an HTTP/2 stream reset must neither free an argon2
        // slot while the verification still runs nor skip the failure count.
        let (_d, auth) = auth_state("the right password").await;
        let auth = Arc::new(auth);
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let a = auth.clone();
        let task = tokio::spawn(async move { a.verify(ip, ADMIN, "a wrong guess").await.err() });
        while auth.inner.permits.available_permits() == ARGON2_SLOTS {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            auth.inner.permits.available_permits(),
            ARGON2_SLOTS - 1,
            "the verification still holds its slot"
        );
        for _ in 0..1000 {
            if auth.inner.permits.available_permits() == ARGON2_SLOTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(auth.inner.permits.available_permits(), ARGON2_SLOTS);
        assert_eq!(auth.failures(ip), 1, "the cancelled guess was counted");
        assert_eq!(auth.inner.waiting.lock().unwrap().total, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn checks_queued_before_the_block_are_stopped_by_it() {
        // core.md §12: checks waiting for an argon2 slot when the IP gets blocked are answered
        // 429 without a verification, the right password included.
        let (_d, auth) = auth_state("the right password").await;
        let auth = Arc::new(auth);
        let ip: IpAddr = "192.0.2.3".parse().unwrap();
        let held = auth
            .inner
            .permits
            .clone()
            .acquire_many_owned(ARGON2_SLOTS as u32)
            .await
            .unwrap();
        let mut queued = Vec::new();
        for pw in ["wrong 1", "wrong 2", "wrong 3", "the right password"] {
            let a = auth.clone();
            queued.push(tokio::spawn(async move { a.verify(ip, ADMIN, pw).await.err() }));
        }
        while auth.inner.waiting.lock().unwrap().total < 4 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Failures elsewhere (other requests from the IP) block it meanwhile.
        let now = Instant::now();
        for _ in 0..BLOCK_FAILURES {
            auth.record_failure_at(ip, now);
        }
        drop(held);
        for t in queued {
            assert!(matches!(t.await.unwrap(), Some(Refused::Blocked(_))));
        }
        assert_eq!(auth.failures(ip), BLOCK_FAILURES, "nothing more was verified");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ipv6_privacy_addresses_share_one_limit() {
        // README §2 Bounded (CC10), core.md §12: failures and waiting checks from one /64 count
        // together, so rotating SLAAC privacy addresses neither escapes the block nor takes
        // more than one share of the argon2 waiters.
        let (_d, auth) = auth_state("the right password").await;
        let auth = Arc::new(auth);
        let addr = |i: u16| IpAddr::from([0x2001, 0xdb8, 7, 7, i, 1, 2, 3]);
        let now = Instant::now();
        for i in 0..BLOCK_FAILURES as u16 {
            auth.record_failure_at(addr(i), now);
        }
        assert!(matches!(
            auth.verify(addr(99), ADMIN, "the right password").await.err(),
            Some(Refused::Blocked(_))
        ));
        assert!(auth.inner.blocked("2001:db8:7:8::1".parse().unwrap()).is_none());
        let held = auth
            .inner
            .permits
            .clone()
            .acquire_many_owned(ARGON2_SLOTS as u32)
            .await
            .unwrap();
        let mut waiting = Vec::new();
        for i in 0..MAX_CHECKS_PER_IP as u16 {
            let a = auth.clone();
            let ip = IpAddr::from([0x2001, 0xdb8, 9, 9, i, 0, 0, 1]);
            waiting.push(tokio::spawn(
                async move { a.verify(ip, ADMIN, "guess").await.err() },
            ));
        }
        while auth.inner.waiting.lock().unwrap().total < MAX_CHECKS_PER_IP {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let r = auth
            .verify("2001:db8:9:9:ffff::1".parse().unwrap(), ADMIN, "guess")
            .await
            .err();
        assert_eq!(r, Some(Refused::Throttled));
        drop(held);
        for t in waiting {
            t.await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn password_checks_are_capped_per_ip_and_in_total() {
        let (_d, auth) = auth_state("the right password").await;
        let auth = Arc::new(auth);
        // Both argon2 slots busy: every check waits.
        let held = auth
            .inner
            .permits
            .clone()
            .acquire_many_owned(ARGON2_SLOTS as u32)
            .await
            .unwrap();
        let spawn = |ip: IpAddr| {
            let a = auth.clone();
            tokio::spawn(async move { a.verify(ip, ADMIN, "a wrong guess").await.err() })
        };
        let wait_total = |n: usize| {
            let a = auth.clone();
            async move {
                for _ in 0..1000 {
                    if a.inner.waiting.lock().unwrap().total == n {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                panic!("never {n} waiting");
            }
        };
        let one: IpAddr = "192.0.2.1".parse().unwrap();
        let mut waiting = Vec::new();
        for _ in 0..MAX_CHECKS_PER_IP {
            waiting.push(spawn(one));
        }
        wait_total(MAX_CHECKS_PER_IP).await;
        // One host has its share: 429 at once, without waiting or a count.
        assert_eq!(spawn(one).await.unwrap(), Some(Refused::Throttled));
        assert_eq!(auth.failures(one), 0);
        // Other hosts fill the rest; then 503.
        for i in 0..(MAX_CHECKS - MAX_CHECKS_PER_IP) {
            waiting.push(spawn(IpAddr::from([10, 0, (i / 200) as u8, (i % 200) as u8])));
        }
        wait_total(MAX_CHECKS).await;
        assert_eq!(
            spawn("192.0.2.99".parse().unwrap()).await.unwrap(),
            Some(Refused::Busy)
        );
        drop(held);
        for t in waiting {
            let r = t.await.unwrap();
            assert!(matches!(r, Some(Refused::Failed | Refused::Blocked(_))), "{r:?}");
        }
        assert_eq!(auth.inner.waiting.lock().unwrap().total, 0);
    }

    const LIMITS: Limits = Limits {
        idle: Duration::from_secs(3600),
        lifetime: Duration::from_secs(12 * 3600),
    };

    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_dropped_after_its_write_was_queued_still_completes() {
        // core.md §12: initial-password goes when the password is first changed, and sessions
        // end with the commit, even when the request went away.
        let (d, auth) = auth_state("the first password").await;
        let auth = Arc::new(auth);
        let file = d.path().join(crate::instance::INITIAL_PASSWORD);
        std::fs::write(&file, "the first password\n").unwrap();
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let (before, _) = auth
            .login(ip, ADMIN, "the first password", LIMITS, None)
            .await
            .unwrap();
        let current = auth.verify(ip, ADMIN, "the first password").await.unwrap();
        // Hold the writer so the change waits in its queue.
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let (started_tx, started) = std::sync::mpsc::channel::<()>();
        let db = auth.inner.db.clone();
        let blocker = tokio::spawn(async move {
            db.write(move |_| {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = started_tx.send(());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = hold.recv();
                Ok::<_, CoreError>(())
            })
            .await
        });
        while started.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let (a, dir) = (auth.clone(), d.path().to_path_buf());
        let task = tokio::spawn(async move {
            a.set_password(&dir, current, "a brand new password", LIMITS, None)
                .await
        });
        for _ in 0..2000 {
            if auth.inner.db.pending_writes() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(auth.inner.db.pending_writes(), 1, "the change is queued");
        task.abort();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort test task teardown after abort"
        )]
        let _ = task.await;
        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        assert!(auth.inner.db.ping(Duration::from_secs(5)).await);
        assert!(!file.exists(), "initial-password deleted");
        assert_eq!(auth.sessions.check(&before, LIMITS, true), Check::Ended);
        assert!(auth.verify(ip, ADMIN, "a brand new password").await.is_ok());
        assert_eq!(
            auth.verify(ip, ADMIN, "the first password").await.err(),
            Some(Refused::Failed)
        );
    }

    /// The new session is made even when the settings change at each look at them, so a password
    /// that was changed never answers with an error.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_gives_a_session_while_the_settings_keep_changing() {
        let (d, auth) = auth_state("the first password").await;
        let ip: IpAddr = "192.0.2.11".parse().unwrap();
        let (before, _) = auth
            .login(ip, ADMIN, "the first password", LIMITS, None)
            .await
            .unwrap();
        let current = auth.verify(ip, ADMIN, "the first password").await.unwrap();
        let mut version = 0;
        let policy = move || {
            version += 1;
            PolicySnapshot::versioned(version, LIMITS)
        };
        let (token, _) = auth
            .set_password_with(d.path(), current, "the second password", policy, None)
            .await
            .unwrap();
        assert!(matches!(
            auth.sessions.check(&token, LIMITS, true),
            Check::Valid(_)
        ));
        assert_eq!(auth.sessions.check(&before, LIMITS, true), Check::Ended);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn of_two_changes_from_one_current_password_only_the_first_applies() {
        // #142: the current password's check and the replacement were separate steps, so two
        // changes made with the same current password both succeeded. The write now replaces
        // only the hash the current password matched: the second is refused and changes nothing,
        // and the old password stops working with the first commit (no hash is cached).
        let (d, auth) = auth_state("the first password").await;
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let (other, _) = auth
            .login(ip, ADMIN, "the first password", LIMITS, None)
            .await
            .unwrap();
        let first = auth.verify(ip, ADMIN, "the first password").await.unwrap();
        let second = auth.verify(ip, ADMIN, "the first password").await.unwrap();
        let (mine, s) = auth
            .set_password(d.path(), first, "the second password", LIMITS, None)
            .await
            .unwrap();
        assert_eq!(s.identity, Identity::local_admin());
        assert_eq!(
            auth.sessions.check(&other, LIMITS, true),
            Check::Ended,
            "other sessions end"
        );
        assert!(
            matches!(auth.sessions.check(&mine, LIMITS, true), Check::Valid(_)),
            "the caller's new one is current"
        );
        assert_eq!(
            auth.verify(ip, ADMIN, "the first password").await.err(),
            Some(Refused::Failed)
        );
        let e = auth
            .set_password(d.path(), second, "the third password", LIMITS, None)
            .await
            .unwrap_err();
        assert!(matches!(e, CoreError::Conflict(_)), "{e}");
        assert!(auth.verify(ip, ADMIN, "the second password").await.is_ok());
        assert_eq!(
            auth.verify(ip, ADMIN, "the third password").await.err(),
            Some(Refused::Failed)
        );
        assert!(
            matches!(auth.sessions.check(&mine, LIMITS, true), Check::Valid(_)),
            "a refused change ends nothing"
        );
        // A new password that breaks the rules is refused before anything is written.
        let current = auth.verify(ip, ADMIN, "the second password").await.unwrap();
        let e = auth
            .set_password(d.path(), current, "", LIMITS, None)
            .await
            .unwrap_err();
        assert!(matches!(e, CoreError::Invalid(_)), "{e}");
        assert!(matches!(
            auth.sessions.check(&mine, LIMITS, true),
            Check::Valid(_)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sign_in_verifies_then_starts_a_session() {
        let (_d, auth) = auth_state("the right password").await;
        let ip: IpAddr = "192.0.2.11".parse().unwrap();
        assert_eq!(
            auth.login(ip, ADMIN, "a wrong password", LIMITS, None)
                .await
                .err(),
            Some(Refused::Failed)
        );
        assert_eq!(
            auth.login(ip, "root", "the right password", LIMITS, None)
                .await
                .err(),
            Some(Refused::Failed),
            "only admin"
        );
        assert_eq!(auth.failures(ip), 2);
        assert_eq!(auth.sessions.count(), 0);
        let (token, s) = auth
            .login(ip, ADMIN, "the right password", LIMITS, None)
            .await
            .unwrap();
        assert_eq!(s.identity, Identity::local_admin());
        assert_eq!(auth.sessions.check(&token, LIMITS, true), Check::Valid(s));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn login_with_uses_latest_policy_after_verification_and_surfaces_inconclusive() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let db = Db::open(opts).unwrap();
        let hash = hash_password("the right password").unwrap();
        db.write(move |c| {
            c.execute(
                "INSERT INTO ui_account(name, password_argon2id, changed_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![ADMIN, hash, "2026-01-01T00:00:00Z"],
            )
            .map(|_| ())
            .map_err(CoreError::from)
        })
        .await
        .unwrap();

        let manual = crate::clock::ManualTime::new();
        let clock = Arc::new(crate::clock::Clock::with_time(Some(manual.clone())));
        let auth = Arc::new(AuthState::new(db, None, clock));
        let ip: IpAddr = "192.0.2.21".parse().unwrap();

        let make_settings = |idle_mins: u64| {
            let mut st = crate::settings::Snapshot::default();
            st.web.session_idle = picket_api::DurationStr::minutes(idle_mins);
            st.web.session_lifetime = picket_api::DurationStr::hours(12);
            Arc::new(st)
        };
        let five_min = Limits {
            idle: Duration::from_secs(5 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };
        let thirty_min = Limits {
            idle: Duration::from_secs(30 * 60),
            lifetime: Duration::from_secs(12 * 3600),
        };
        let published = Arc::new(arc_swap::ArcSwap::new(make_settings(5)));

        // Unrelated session created under 5m idle.
        let (unrelated_tok, _) = auth
            .sessions
            .create(Identity::local_admin(), auth.sessions.generation(), five_min)
            .unwrap();
        // Also a session the second login will attempt to replace.
        let (replacing_tok, replacing_auth) = auth
            .sessions
            .create(Identity::local_admin(), auth.sessions.generation(), five_min)
            .unwrap();

        // Pause password verification at a deterministic gate while policy is still 5m; publish
        // the 30m extension during verification, then release the gate.
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let entered_tx = Mutex::new(Some(entered_tx));
        let release_rx = Mutex::new(release_rx);
        *auth
            .inner
            .on_verify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(move || {
            if let Some(tx) = entered_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                tx.send(()).unwrap();
            }
            release_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv()
                .unwrap();
        }));

        let policy_extended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let auth_ref = Arc::clone(&auth);
        let snap_ref = Arc::clone(&published);
        let extended_ref = Arc::clone(&policy_extended);
        let login_task = tokio::spawn(async move {
            auth_ref
                .login_with(
                    ip,
                    ADMIN,
                    "the right password",
                    move || {
                        assert!(
                            extended_ref.load(std::sync::atomic::Ordering::Acquire),
                            "login_with must read policy only after password verification finishes"
                        );
                        PolicySnapshot::from_settings(snap_ref.load_full())
                    },
                    &[],
                )
                .await
        });

        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("password verification did not reach deterministic gate")
            .unwrap();
        assert_eq!(Limits::of(&published.load_full()), five_min);
        manual.advance(Duration::from_secs(6 * 60));
        published.store(make_settings(30));
        policy_extended.store(true, std::sync::atomic::Ordering::Release);
        release_tx.send(()).unwrap();

        let (new_tok, _, used_limits) = login_task.await.unwrap().unwrap();
        *auth
            .inner
            .on_verify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        assert_eq!(used_limits, thirty_min);
        assert!(
            matches!(
                auth.sessions.check(&unrelated_tok, thirty_min, false),
                Check::Valid(_)
            ),
            "healthy unrelated session at minute 6 must not be pruned after 5m -> 30m extension"
        );
        assert!(matches!(
            auth.sessions.check(&new_tok, thirty_min, false),
            Check::Valid(_)
        ));

        // Persistent policy churn during login_with returns PolicyUnavailable without ending
        // `replacing` or pruning unrelated sessions.
        let mut ver = 0u64;
        assert_eq!(
            auth.login_with(
                ip,
                ADMIN,
                "the right password",
                || {
                    ver += 1;
                    PolicySnapshot::versioned(ver, five_min)
                },
                std::slice::from_ref(&replacing_auth.key),
            )
            .await
            .err(),
            Some(LoginRefused::PolicyUnavailable)
        );
        assert!(matches!(
            auth.sessions.check(&replacing_tok, thirty_min, false),
            Check::Valid(_)
        ));
        assert!(matches!(
            auth.sessions.check(&unrelated_tok, thirty_min, false),
            Check::Valid(_)
        ));
    }

    #[test]
    fn only_the_local_admin_is_authorized() {
        assert!(authorize(&Identity::local_admin()));
        assert!(!authorize(&Identity {
            provider: Provider::Local,
            subject: "someone".into(),
        }));
    }

    #[test]
    fn password_rules() {
        assert!(check_new_password("").is_err(), "empty password must be rejected");
        assert!(
            check_new_password("a").is_ok(),
            "single-character password is allowed"
        );
        assert!(
            check_new_password("short").is_ok(),
            "short non-empty password is allowed"
        );
        assert!(check_new_password("long enough password").is_ok());
        assert!(check_new_password(&"x".repeat(MAX_PASSWORD)).is_ok());
        assert!(check_new_password(&"x".repeat(MAX_PASSWORD + 1)).is_err());
        // Multibyte UTF-8 exceeding 1,024 bytes is rejected even with fewer than 1,024 chars.
        assert!(check_new_password(&"é".repeat(512)).is_ok());
        assert!(check_new_password(&"é".repeat(513)).is_err());
        for bad in [
            "with\ncontrol chars",
            "tab\there",
            "null\0byte",
            "del\u{007f}char",
            "nel\u{0085}char",
        ] {
            assert!(check_new_password(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn account_preferences_and_initial_password_state_persist() {
        let (d, auth) = auth_state("firstpw").await;
        let admin = Identity::local_admin();
        auth.inner
            .db
            .write(|c| {
                c.execute(
                    "UPDATE ui_account SET initial_password = 1 WHERE name = 'admin'",
                    [],
                )?;
                Ok::<_, CoreError>(())
            })
            .await
            .unwrap();
        let rec = auth.account(&admin).await.unwrap();
        assert!(rec.initial_password);
        assert_eq!(rec.theme, None);

        assert!(!rec.compact_rows);
        let theme = |t| PreferenceChange {
            theme: Some(t),
            compact_rows: None,
        };
        let compact = |on| PreferenceChange {
            theme: None,
            compact_rows: Some(on),
        };

        let updated = auth
            .set_preferences(&admin, theme(Some(UiTheme::Dark)))
            .await
            .unwrap();
        assert_eq!(updated.theme, Some(UiTheme::Dark));
        assert_eq!(auth.account(&admin).await.unwrap().theme, Some(UiTheme::Dark));

        let updated = auth
            .set_preferences(&admin, theme(Some(UiTheme::Light)))
            .await
            .unwrap();
        assert_eq!(updated.theme, Some(UiTheme::Light));

        // Each preference is saved on its own: density keeps the theme, and the theme keeps density.
        let updated = auth.set_preferences(&admin, compact(true)).await.unwrap();
        assert!(updated.compact_rows);
        assert_eq!(updated.theme, Some(UiTheme::Light));
        let cleared = auth.set_preferences(&admin, theme(None)).await.unwrap();
        assert_eq!(cleared.theme, None);
        assert!(cleared.compact_rows);
        let unchanged = auth
            .set_preferences(&admin, PreferenceChange::default())
            .await
            .unwrap();
        assert_eq!(unchanged, cleared);

        // Changing password clears initial_password while preserving saved preferences.
        auth.set_preferences(&admin, theme(Some(UiTheme::Dark)))
            .await
            .unwrap();
        let ip: IpAddr = "192.0.2.15".parse().unwrap();
        let verified = auth.verify(ip, ADMIN, "firstpw").await.unwrap();
        auth.set_password(d.path(), verified, "ok", LIMITS, None)
            .await
            .unwrap();
        let after = auth.account(&admin).await.unwrap();
        assert!(!after.initial_password);
        assert_eq!(after.theme, Some(UiTheme::Dark));
        assert!(after.compact_rows);
        assert!(auth.verify(ip, ADMIN, "ok").await.is_ok());
    }
}
