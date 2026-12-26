//! A feed provider's own secrets and maintenance tasks (`picket_provider_sdk::download::store`,
//! #1041): the `provider_secrets` and `provider_tasks` rows, and [`DbStore`], the store a check or
//! a task of the provider gets ([`crate::modules::download::Ctx::store`]).
//!
//! - **Scope.** Rows are keyed by provider id, and a [`DbStore`] is bound to the provider's
//!   source generation its check or task started at (`feed_provider_state.source_gen`, new at
//!   each edit of the provider's module, config or route, and for a provider created again under
//!   the same id). A check or task that started before such an edit, or before the provider was
//!   deleted, reads and writes nothing ([`StoreError::Gone`]), as such a check stores nothing it
//!   observed, with one exception: a compare-and-swap write of a secret it read
//!   ([`Expect::Version`]) still lands while the provider is the same incarnation and nothing
//!   newer was written, so a token the upstream rotated mid-edit isn't lost. Only an enabled
//!   provider schedules tasks. The administrator's `secrets` table is out of reach.
//! - **Secrets** are sealed with `secrets.key`, bound to the provider and name
//!   ([`secrets::seal_provider`]), and versioned: each write gets a new random version and may
//!   expect the one it read, in the writer's transaction, so a rotation is atomic and a check
//!   holding an older token can't overwrite a newer one. The values a check or task read or wrote
//!   are redacted from its errors ([`DbStore::redactor`]) and from `Debug` output
//!   ([`picket_lookup::secrets::remember_values`]), so they never reach a log or a check record.
//!   They are never in the API or a configuration export. They outlive edits of the provider and
//!   go with its deletion.
//! - **Tasks** go when the provider is disabled, or its module, config or route changes
//!   (`config::change::feed_provider`); [`super::upkeep`] runs them.
//!
//! The row functions take a connection and leave the scope check to the caller, so
//! `picket-provider-run` keeps the same rows in its own SQLite file.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use picket_download::store::{
    Expect, Lease, MAX_SECRETS, MAX_TASKS, Schedule, Secret, Store, StoreError, Task, check_name,
    check_secret, check_task,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::config::SecretsKey;
use crate::config::secrets;
use crate::state::SharedState;

/// The tables' SQL, in `core.db`'s schema and in `picket-provider-run`'s file ([`TABLES`]).
macro_rules! tables_sql {
    () => {
        "CREATE TABLE provider_secrets (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value_enc BLOB NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (provider_id, name)
) STRICT;
CREATE TABLE provider_tasks (
    provider_id TEXT NOT NULL,
    name TEXT NOT NULL,
    next_at TEXT NOT NULL,
    every_s INTEGER,
    failures INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    PRIMARY KEY (provider_id, name)
) STRICT;
CREATE INDEX provider_tasks_next ON provider_tasks(next_at);
"
    };
}
pub(crate) use tables_sql;

/// The tables, for `picket-provider-run`'s own file.
pub const TABLES: &str = tables_sql!();

/// A new version or revision: random, positive, compared for equality only, so one deleted and
/// written again never comes back under a version a writer still holds.
fn fresh() -> i64 {
    i64::from_le_bytes(crate::util::random_bytes::<8>()) & i64::MAX
}

fn version_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or_default()
}

/// What the redactor replaces a provider secret's value with: `${secret:provider:<name>}`.
fn remember(name: &str, value: &str) {
    picket_lookup::secrets::remember_values(&std::collections::BTreeMap::from([(
        format!("provider:{name}"),
        value.to_owned(),
    )]));
}

/// The secret `name` of `provider`.
pub fn secret(
    c: &Connection,
    key: Option<&SecretsKey>,
    provider: &str,
    name: &str,
) -> Result<Option<Secret>> {
    let row: Option<(Vec<u8>, i64)> = c
        .query_row(
            "SELECT value_enc, version FROM provider_secrets WHERE provider_id = ?1 AND name = ?2",
            params![provider, name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((sealed, version)) = row else {
        return Ok(None);
    };
    let value = secrets::open_provider(key, provider, name, &sealed)?;
    remember(name, &value);
    Ok(Some(Secret {
        value,
        version: version_of(version),
    }))
}

pub fn secret_names(c: &Connection, provider: &str) -> rusqlite::Result<Vec<String>> {
    let mut st = c.prepare("SELECT name FROM provider_secrets WHERE provider_id = ?1 ORDER BY name")?;
    st.query_map([provider], |r| r.get(0))?.collect()
}

fn found_version(c: &Connection, provider: &str, name: &str) -> rusqlite::Result<Option<u64>> {
    Ok(c.query_row(
        "SELECT version FROM provider_secrets WHERE provider_id = ?1 AND name = ?2",
        params![provider, name],
        |r| r.get::<_, i64>(0),
    )
    .optional()?
    .map(version_of))
}

/// Writes the secret if `expect` holds, in the caller's transaction; returns its new version.
pub fn put_secret(
    c: &Connection,
    key: Option<&SecretsKey>,
    provider: &str,
    name: &str,
    value: &str,
    expect: Expect,
    now: Timestamp,
) -> Result<Result<u64, StoreError>> {
    if let Err(e) = check_secret(name, value) {
        return Ok(Err(e));
    }
    remember(name, value);
    let found = found_version(c, provider, name)?;
    if let Err(e) = expect.holds(found) {
        return Ok(Err(e));
    }
    if found.is_none() {
        let n: i64 = c.query_row(
            "SELECT count(*) FROM provider_secrets WHERE provider_id = ?1",
            [provider],
            |r| r.get(0),
        )?;
        if usize::try_from(n).unwrap_or(usize::MAX) >= MAX_SECRETS {
            return Ok(Err(StoreError::Invalid(format!(
                "a provider keeps at most {MAX_SECRETS} secrets"
            ))));
        }
    }
    let sealed = secrets::seal_provider(key, provider, name, value)?;
    let mut version = fresh();
    while found == Some(version_of(version)) {
        version = fresh();
    }
    c.execute(
        "INSERT INTO provider_secrets(provider_id, name, value_enc, version, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(provider_id, name) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version,
             updated_at = excluded.updated_at",
        params![provider, name, sealed, version, crate::util::ts(&now)],
    )?;
    Ok(Ok(version_of(version)))
}

/// Deletes the secret if `expect` holds, in the caller's transaction.
pub fn delete_secret(
    c: &Connection,
    provider: &str,
    name: &str,
    expect: Expect,
) -> Result<Result<bool, StoreError>> {
    if let Err(e) = expect.holds(found_version(c, provider, name)?) {
        return Ok(Err(e));
    }
    Ok(Ok(c.execute(
        "DELETE FROM provider_secrets WHERE provider_id = ?1 AND name = ?2",
        params![provider, name],
    )? > 0))
}

fn every_of(every_s: Option<i64>) -> Option<Duration> {
    every_s.map(|s| Duration::from_secs(u64::try_from(s).unwrap_or_default()))
}

fn task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(Task, i64)> {
    let at: String = r.get(1)?;
    let failures: i64 = r.get(3)?;
    Ok((
        Task {
            name: r.get(0)?,
            schedule: Schedule {
                at: crate::util::parse_ts(&at).unwrap_or(Timestamp::UNIX_EPOCH),
                every: every_of(r.get(2)?),
            },
            failures: u32::try_from(failures).unwrap_or(u32::MAX),
        },
        r.get(4)?,
    ))
}

pub fn tasks(c: &Connection, provider: &str) -> rusqlite::Result<Vec<Task>> {
    let mut st = c.prepare(
        "SELECT name, next_at, every_s, failures, rev FROM provider_tasks WHERE provider_id = ?1 ORDER BY name",
    )?;
    st.query_map([provider], task_row)?
        .map(|r| r.map(|(t, _)| t))
        .collect()
}

/// Creates or reschedules the task, in the caller's transaction.
pub fn schedule(
    c: &Connection,
    provider: &str,
    name: &str,
    schedule: &Schedule,
) -> Result<Result<(), StoreError>> {
    if let Err(e) = check_task(name, schedule) {
        return Ok(Err(e));
    }
    let exists: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM provider_tasks WHERE provider_id = ?1 AND name = ?2)",
        params![provider, name],
        |r| r.get(0),
    )?;
    if !exists {
        let n: i64 = c.query_row(
            "SELECT count(*) FROM provider_tasks WHERE provider_id = ?1",
            [provider],
            |r| r.get(0),
        )?;
        if usize::try_from(n).unwrap_or(usize::MAX) >= MAX_TASKS {
            return Ok(Err(StoreError::Invalid(format!(
                "a provider has at most {MAX_TASKS} tasks"
            ))));
        }
    }
    let every = schedule.every.map(|e| crate::util::sat_i64(e.as_secs()));
    c.execute(
        "INSERT INTO provider_tasks(provider_id, name, next_at, every_s, failures, rev) VALUES (?1, ?2, ?3, ?4, 0, ?5)
         ON CONFLICT(provider_id, name) DO UPDATE SET next_at = excluded.next_at, every_s = excluded.every_s,
             failures = 0, rev = excluded.rev",
        params![provider, name, crate::util::ts(&schedule.at), every, fresh()],
    )?;
    Ok(Ok(()))
}

pub fn cancel(c: &Connection, provider: &str, name: &str) -> rusqlite::Result<bool> {
    Ok(c.execute(
        "DELETE FROM provider_tasks WHERE provider_id = ?1 AND name = ?2",
        params![provider, name],
    )? > 0)
}

/// Tasks due, as (provider, name), and when the next of the others is due.
pub type Due = (Vec<(String, String)>, Option<Timestamp>);

/// The tasks due at `now`, the earliest first, and when the next of the others is due.
pub fn due(c: &Connection, now: Timestamp) -> rusqlite::Result<Due> {
    let at = crate::util::ts(&now);
    let mut st = c.prepare(
        "SELECT provider_id, name FROM provider_tasks WHERE next_at <= ?1 ORDER BY next_at, provider_id, name",
    )?;
    let due = st
        .query_map([&at], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let next: Option<String> = c.query_row(
        "SELECT min(next_at) FROM provider_tasks WHERE next_at > ?1",
        [&at],
        |r| r.get(0),
    )?;
    Ok((due, next.as_deref().and_then(crate::util::parse_ts)))
}

/// Starts a run of the task when it is due at `now`, in the caller's transaction: stores the
/// lease ([`Lease`]: its retry, its failures counted) and returns it with the task's new
/// revision.
pub fn lease(
    c: &Connection,
    provider: &str,
    name: &str,
    now: Timestamp,
) -> rusqlite::Result<Option<(Lease, i64)>> {
    let row = c
        .query_row(
            "SELECT name, next_at, every_s, failures, rev FROM provider_tasks WHERE provider_id = ?1 AND name = ?2",
            params![provider, name],
            task_row,
        )
        .optional()?;
    let Some((task, _)) = row.filter(|(t, _)| t.schedule.at <= now) else {
        return Ok(None);
    };
    let lease = Lease::start(&task, now);
    let rev = fresh();
    c.execute(
        "UPDATE provider_tasks SET next_at = ?3, failures = ?4, rev = ?5 WHERE provider_id = ?1 AND name = ?2",
        params![provider, name, crate::util::ts(&lease.retry_at), lease.failures, rev],
    )?;
    Ok(Some((lease, rev)))
}

/// A run that started with `lease` (revision `rev`) succeeded: a repeating task is due `every`
/// after the run started, a one-time task is done. A task rescheduled or cancelled meanwhile
/// keeps what it was given.
pub fn succeeded(
    c: &Connection,
    provider: &str,
    name: &str,
    rev: i64,
    lease: &Lease,
) -> rusqlite::Result<()> {
    match lease.after_success() {
        Some(at) => c.execute(
            "UPDATE provider_tasks SET next_at = ?4, failures = 0, rev = ?5
             WHERE provider_id = ?1 AND name = ?2 AND rev = ?3",
            params![provider, name, rev, crate::util::ts(&at), fresh()],
        )?,
        None => c.execute(
            "DELETE FROM provider_tasks WHERE provider_id = ?1 AND name = ?2 AND rev = ?3",
            params![provider, name, rev],
        )?,
    };
    Ok(())
}

/// The provider and the source generation a check or task started at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bound {
    pub provider: String,
    /// The provider's incarnation (`feed_provider_state.creation_gen`, new for a provider created
    /// again under the same id).
    pub creation_gen: Option<i64>,
    pub source_gen: Option<i64>,
}

/// What a store call needs of the provider bound.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// The same incarnation: a compare-and-swap write, which a newer write refuses anyway. A
    /// rotation under way when the provider was edited saves the token the upstream already
    /// replaced the old one with, unless a check of the new source wrote one meanwhile.
    Incarnation,
    /// The same source generation: reads and every other write.
    Source,
    /// The same source generation, enabled: task changes.
    Enabled,
}

impl Bound {
    fn holds(&self, c: &Connection, guard: Guard) -> rusqlite::Result<bool> {
        c.query_row(
            "SELECT EXISTS (SELECT 1 FROM feed_providers WHERE id = ?1 AND (enabled = 1 OR NOT ?4))
                AND (SELECT creation_gen FROM feed_provider_state WHERE provider_id = ?1) IS ?2
                AND (?5 OR (SELECT source_gen FROM feed_provider_state WHERE provider_id = ?1) IS ?3)",
            params![
                self.provider,
                self.creation_gen,
                self.source_gen,
                guard == Guard::Enabled,
                guard == Guard::Incarnation
            ],
            |r| r.get(0),
        )
    }
}

/// The store a check or a task of one provider gets.
pub(crate) struct DbStore {
    state: SharedState,
    bound: Bound,
    /// The secret values read or written through it, for [`DbStore::redactor`].
    used: Mutex<Vec<(String, String)>>,
}

impl DbStore {
    pub(crate) fn bound(state: &SharedState, bound: Bound) -> Arc<Self> {
        Arc::new(Self {
            state: state.clone(),
            bound,
            used: Mutex::default(),
        })
    }

    /// Redacts the secret values read or written through this store so far, as
    /// `${secret:provider:<name>}`: for the errors of its check or task.
    pub(crate) fn redactor(&self) -> picket_lookup::secrets::Redactor {
        picket_lookup::secrets::Redactor::new(
            self.used.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        )
    }

    fn used(&self, name: &str, value: &str) {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((format!("provider:{name}"), value.to_owned()));
    }

    /// Runs `f` in a write transaction once the provider is still the one bound, as `guard`
    /// says, and commits.
    async fn write<T: Send + 'static>(
        &self,
        guard: Guard,
        f: impl FnOnce(&Connection, &Bound, Timestamp) -> Result<Result<T, StoreError>> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (b, now) = (self.bound.clone(), self.state.clock.now());
        let r = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if !b.holds(&tx, guard)? {
                    return Ok(Err(StoreError::Gone));
                }
                let out = f(&tx, &b, now)?;
                if out.is_ok() {
                    tx.commit()?;
                }
                Ok::<_, anyhow::Error>(out)
            })
            .await;
        unavailable(r)
    }

    /// Runs `f` once the provider is still the one bound, in one snapshot.
    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection, &Bound) -> Result<T> + Send + 'static,
    ) -> Result<T, StoreError> {
        let b = self.bound.clone();
        let r = self
            .state
            .db
            .read(move |c| {
                let tx = c.unchecked_transaction()?;
                if !b.holds(&tx, Guard::Source)? {
                    return Ok(Err(StoreError::Gone));
                }
                Ok::<_, anyhow::Error>(Ok(f(&tx, &b)?))
            })
            .await;
        unavailable(r)
    }

    fn key(&self) -> Option<Arc<SecretsKey>> {
        self.state.config.secrets_key()
    }
}

/// A storage failure as the module sees it: its message names no value (they are bound as
/// parameters, never formatted).
fn unavailable<T>(r: Result<Result<T, StoreError>>) -> Result<T, StoreError> {
    r.unwrap_or_else(|e| Err(StoreError::Unavailable(format!("{e:#}"))))
}

#[async_trait::async_trait]
impl Store for DbStore {
    async fn secret(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        check_name(name)?;
        let (key, n) = (self.key(), name.to_owned());
        let found = self
            .read(move |c, b| secret(c, key.as_deref(), &b.provider, &n))
            .await?;
        if let Some(s) = &found {
            self.used(name, &s.value);
        }
        Ok(found)
    }

    async fn secret_names(&self) -> Result<Vec<String>, StoreError> {
        self.read(|c, b| Ok(secret_names(c, &b.provider)?)).await
    }

    async fn put_secret(&self, name: &str, value: &str, expect: Expect) -> Result<u64, StoreError> {
        check_secret(name, value)?;
        self.used(name, value);
        let (key, name, value) = (self.key(), name.to_owned(), value.to_owned());
        let guard = match expect {
            Expect::Version(_) => Guard::Incarnation,
            Expect::Any | Expect::Absent => Guard::Source,
        };
        self.write(guard, move |c, b, now| {
            put_secret(c, key.as_deref(), &b.provider, &name, &value, expect, now)
        })
        .await
    }

    async fn delete_secret(&self, name: &str, expect: Expect) -> Result<bool, StoreError> {
        check_name(name)?;
        let name = name.to_owned();
        self.write(Guard::Source, move |c, b, _| {
            delete_secret(c, &b.provider, &name, expect)
        })
        .await
    }

    async fn tasks(&self) -> Result<Vec<Task>, StoreError> {
        self.read(|c, b| Ok(tasks(c, &b.provider)?)).await
    }

    async fn schedule(&self, name: &str, s: Schedule) -> Result<(), StoreError> {
        check_task(name, &s)?;
        let name = name.to_owned();
        self.write(Guard::Enabled, move |c, b, _| schedule(c, &b.provider, &name, &s))
            .await?;
        // The maintenance queue sleeps until its earliest task: this one may be earlier.
        self.state.feeds.upkeep.wake.notify_one();
        Ok(())
    }

    async fn cancel(&self, name: &str) -> Result<bool, StoreError> {
        check_name(name)?;
        let name = name.to_owned();
        self.write(Guard::Enabled, move |c, b, _| {
            Ok(Ok(cancel(c, &b.provider, &name)?))
        })
        .await
    }
}

/// The rows a provider's deletion takes, in its transaction.
pub(crate) fn delete_provider(c: &Connection, provider: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM provider_secrets WHERE provider_id = ?1", [provider])?;
    delete_tasks(c, provider)
}

/// The tasks an edit of the provider's source or route, or its disabling, cancels, in its
/// transaction.
pub(crate) fn delete_tasks(c: &Connection, provider: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM provider_tasks WHERE provider_id = ?1", [provider])?;
    Ok(())
}

/// The source generation of `provider` while it is enabled: what a maintenance run binds to.
pub(crate) fn enabled_source_gen(c: &Connection, provider: &str) -> Result<Option<Option<i64>>> {
    c.query_row(
        "SELECT s.source_gen FROM feed_provider_state s JOIN feed_providers p ON p.id = s.provider_id
         WHERE s.provider_id = ?1 AND p.enabled = 1",
        [provider],
        |r| r.get(0),
    )
    .optional()
    .context("read the provider's source generation")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A module's own secret never shows in a log or a check record, once it was stored or read.
    #[test]
    fn a_providers_own_secrets_are_masked() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(TABLES).unwrap();
        let masked = |name: &str, value: &str| {
            picket_lookup::secrets::redact_resolved(&format!("got {value} back"))
                == format!("got ${{secret:provider:{name}}} back")
        };
        put_secret(
            &c,
            None,
            "p",
            "stored",
            "provider-store-value-1",
            Expect::Any,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap()
        .unwrap();
        assert!(masked("stored", "provider-store-value-1"));
        // Read after a restart: stored by another process.
        let sealed = secrets::seal_provider(None, "p", "read", "provider-store-value-2").unwrap();
        c.execute(
            "INSERT INTO provider_secrets SELECT provider_id, 'read', ?1, version, updated_at FROM provider_secrets",
            [sealed],
        )
        .unwrap();
        assert!(!masked("read", "provider-store-value-2"));
        assert!(secret(&c, None, "p", "read").unwrap().is_some());
        assert!(masked("read", "provider-store-value-2"));
    }
}
