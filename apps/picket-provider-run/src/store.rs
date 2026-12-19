//! The provider's own secrets and maintenance tasks (`picket_provider_sdk::download::store`) in
//! the `collect` database: core's rows and rules (`picket_core::feeds::provider_store`), the
//! values sealed with `secrets.key` beside the database (created on first use, 0600), as core
//! seals them with its own. A restart finds them as they were.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use jiff::Timestamp;
use picket_core::clock::Clock;
use picket_core::config::SecretsKey;
use picket_core::feeds::provider_store as rows;
use picket_download::store::{Expect, Lease, Schedule, Secret, Store, StoreError, Task, check_name};
use rusqlite::Connection;

/// One provider's store in the database at a path.
pub struct RunStore {
    conn: Mutex<Connection>,
    key: SecretsKey,
    provider: String,
    clock: Arc<Clock>,
}

impl RunStore {
    /// The store of `provider` in the database at `db_path` (already created by `db::open`).
    pub fn open(db_path: &Path, provider: &str, clock: Arc<Clock>) -> Result<Arc<Self>> {
        let dir = db_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let key = match SecretsKey::load(dir)? {
            Some(k) => k,
            None => SecretsKey::create(dir).context("cannot create the provider secrets key")?,
        };
        let conn = crate::db::open(db_path)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            key,
            provider: provider.to_owned(),
            clock,
        }))
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The provider's tasks due at `now`.
    pub fn due(&self, now: Timestamp) -> Result<Vec<String>> {
        Ok(rows::tasks(&self.conn(), &self.provider)?
            .into_iter()
            .filter(|t| t.schedule.at <= now)
            .map(|t| t.name)
            .collect())
    }

    /// When the provider's next task is due.
    pub fn next(&self) -> Result<Option<Timestamp>> {
        Ok(rows::tasks(&self.conn(), &self.provider)?
            .into_iter()
            .map(|t| t.schedule.at)
            .min())
    }

    /// Starts a run of `task` ([`Lease`]); none when it isn't due any more.
    pub fn lease(&self, task: &str, now: Timestamp) -> Result<Option<(Lease, i64)>> {
        let mut c = self.conn();
        let tx = crate::db::write_tx(&mut c)?;
        let l = rows::lease(&tx, &self.provider, task, now)?;
        tx.commit()?;
        Ok(l)
    }

    /// The run that started with `lease` succeeded.
    pub fn succeeded(&self, task: &str, rev: i64, lease: &Lease) -> Result<()> {
        Ok(rows::succeeded(&self.conn(), &self.provider, task, rev, lease)?)
    }

    fn write<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        let mut c = self.conn();
        let r = (|| {
            let tx = crate::db::write_tx(&mut c)?;
            let out = f(&tx)?;
            if out.is_ok() {
                tx.commit()?;
            }
            Ok::<_, anyhow::Error>(out)
        })();
        r.unwrap_or_else(|e| Err(StoreError::Unavailable(format!("{e:#}"))))
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T, StoreError> {
        f(&self.conn()).map_err(|e| StoreError::Unavailable(format!("{e:#}")))
    }
}

#[async_trait::async_trait]
impl Store for RunStore {
    async fn secret(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        check_name(name)?;
        self.read(|c| rows::secret(c, Some(&self.key), &self.provider, name))
    }

    async fn secret_names(&self) -> Result<Vec<String>, StoreError> {
        self.read(|c| Ok(rows::secret_names(c, &self.provider)?))
    }

    async fn put_secret(&self, name: &str, value: &str, expect: Expect) -> Result<u64, StoreError> {
        let now = self.clock.now();
        self.write(|c| rows::put_secret(c, Some(&self.key), &self.provider, name, value, expect, now))
    }

    async fn delete_secret(&self, name: &str, expect: Expect) -> Result<bool, StoreError> {
        check_name(name)?;
        self.write(|c| rows::delete_secret(c, &self.provider, name, expect))
    }

    async fn tasks(&self) -> Result<Vec<Task>, StoreError> {
        self.read(|c| Ok(rows::tasks(c, &self.provider)?))
    }

    async fn schedule(&self, name: &str, schedule: Schedule) -> Result<(), StoreError> {
        self.write(|c| rows::schedule(c, &self.provider, name, &schedule))
    }

    async fn cancel(&self, name: &str) -> Result<bool, StoreError> {
        check_name(name)?;
        self.write(|c| Ok(Ok(rows::cancel(c, &self.provider, name)?)))
    }
}
