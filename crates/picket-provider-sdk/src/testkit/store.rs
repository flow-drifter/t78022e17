//! [`MemoryStore`]: the provider store ([`crate::download::store`]) as the host keeps it, in
//! memory, for a module's tests of its secrets and maintenance tasks.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::Value;

use super::lock;
use crate::download::store::{
    Expect, Lease, MAX_SECRETS, MAX_TASKS, Schedule, Secret, Store, StoreError, Task, check_name,
    check_secret, check_task,
};
use crate::download::{Ctx, DownloadModule};

/// Every provider's secrets and tasks, shared by its clones. It outlives the module and the
/// contexts a test makes, so a test stands for a restart by building new ones on the same store.
/// The secrets aren't encrypted: it's a test double.
#[derive(Clone, Default)]
pub struct MemoryStore(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    secrets: BTreeMap<(String, String), Secret>,
    /// Each task with its revision, which changes at each schedule (a run's lease included).
    tasks: BTreeMap<(String, String), (Task, u64)>,
    /// The last version or revision handed out.
    last: u64,
}

impl Inner {
    fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The store the provider `id` sees, for [`Ctx::with_store`].
    pub fn provider(&self, id: &str) -> Arc<dyn Store> {
        Arc::new(View {
            store: self.clone(),
            provider: id.to_owned(),
        })
    }

    /// Removes the provider's secrets and tasks, as the host does when it is deleted.
    pub fn delete_provider(&self, id: &str) {
        let mut g = lock(&self.0);
        g.secrets.retain(|(p, _), _| p != id);
        g.tasks.retain(|(p, _), _| p != id);
    }

    /// Removes the provider's tasks, as the host does when it is disabled or reconfigured.
    pub fn cancel_tasks(&self, id: &str) {
        lock(&self.0).tasks.retain(|(p, _), _| p != id);
    }

    /// Runs, as the host does, each task of `ctx`'s provider (`ctx.provider_id`) due at `now`,
    /// in name order, and returns each one's outcome. `ctx` should hold this store's view of the
    /// provider ([`MemoryStore::provider`]).
    pub async fn run_due(
        &self,
        module: &dyn DownloadModule,
        ctx: &Ctx,
        cfg: &Value,
        now: Timestamp,
    ) -> Vec<(String, Result<(), String>)> {
        let provider = ctx.provider_id.clone();
        let names: Vec<String> = lock(&self.0)
            .tasks
            .iter()
            .filter(|((p, _), (t, _))| *p == provider && t.schedule.at <= now)
            .map(|((_, n), _)| n.clone())
            .collect();
        let mut out = Vec::new();
        for name in names {
            // Leased as it starts: an earlier task may have cancelled or rescheduled it.
            let leased = {
                let mut g = lock(&self.0);
                let rev = g.next();
                g.tasks
                    .get_mut(&(provider.clone(), name.clone()))
                    .filter(|(t, _)| t.schedule.at <= now)
                    .map(|(task, r)| {
                        let lease = Lease::start(task, now);
                        task.schedule.at = lease.retry_at;
                        task.failures = lease.failures;
                        *r = rev;
                        (lease, rev)
                    })
            };
            let Some((lease, rev)) = leased else { continue };
            let r = module.maintain(ctx, cfg, &name).await;
            if r.is_ok() {
                let mut g = lock(&self.0);
                let key = (provider.clone(), name.clone());
                // A task rescheduled or cancelled while it ran keeps what it was given.
                if g.tasks.get(&key).is_some_and(|(_, r)| *r == rev) {
                    match lease.after_success() {
                        Some(at) => {
                            let rev = g.next();
                            if let Some((task, r)) = g.tasks.get_mut(&key) {
                                task.schedule.at = at;
                                task.failures = 0;
                                *r = rev;
                            }
                        }
                        None => {
                            g.tasks.remove(&key);
                        }
                    }
                }
            }
            out.push((name, r.map_err(|e| format!("{e:#}"))));
        }
        out
    }
}

/// One provider's view of a [`MemoryStore`].
struct View {
    store: MemoryStore,
    provider: String,
}

impl View {
    fn key(&self, name: &str) -> (String, String) {
        (self.provider.clone(), name.to_owned())
    }
}

#[async_trait::async_trait]
impl Store for View {
    async fn secret(&self, name: &str) -> Result<Option<Secret>, StoreError> {
        check_name(name)?;
        Ok(lock(&self.store.0).secrets.get(&self.key(name)).cloned())
    }

    async fn secret_names(&self) -> Result<Vec<String>, StoreError> {
        Ok(lock(&self.store.0)
            .secrets
            .keys()
            .filter(|(p, _)| *p == self.provider)
            .map(|(_, n)| n.clone())
            .collect())
    }

    async fn put_secret(&self, name: &str, value: &str, expect: Expect) -> Result<u64, StoreError> {
        check_secret(name, value)?;
        let mut g = lock(&self.store.0);
        let key = self.key(name);
        let found = g.secrets.get(&key).map(|s| s.version);
        expect.holds(found)?;
        if found.is_none() && g.secrets.keys().filter(|(p, _)| *p == self.provider).count() >= MAX_SECRETS {
            return Err(StoreError::Invalid(format!(
                "a provider keeps at most {MAX_SECRETS} secrets"
            )));
        }
        let version = g.next();
        g.secrets.insert(
            key,
            Secret {
                value: value.to_owned(),
                version,
            },
        );
        Ok(version)
    }

    async fn delete_secret(&self, name: &str, expect: Expect) -> Result<bool, StoreError> {
        check_name(name)?;
        let mut g = lock(&self.store.0);
        let key = self.key(name);
        expect.holds(g.secrets.get(&key).map(|s| s.version))?;
        Ok(g.secrets.remove(&key).is_some())
    }

    async fn tasks(&self) -> Result<Vec<Task>, StoreError> {
        Ok(lock(&self.store.0)
            .tasks
            .iter()
            .filter(|((p, _), _)| *p == self.provider)
            .map(|(_, (t, _))| t.clone())
            .collect())
    }

    async fn schedule(&self, name: &str, schedule: Schedule) -> Result<(), StoreError> {
        check_task(name, &schedule)?;
        let mut g = lock(&self.store.0);
        let key = self.key(name);
        if !g.tasks.contains_key(&key)
            && g.tasks.keys().filter(|(p, _)| *p == self.provider).count() >= MAX_TASKS
        {
            return Err(StoreError::Invalid(format!(
                "a provider has at most {MAX_TASKS} tasks"
            )));
        }
        let rev = g.next();
        let task = Task {
            name: name.to_owned(),
            schedule,
            failures: 0,
        };
        g.tasks.insert(key, (task, rev));
        Ok(())
    }

    async fn cancel(&self, name: &str) -> Result<bool, StoreError> {
        check_name(name)?;
        Ok(lock(&self.store.0).tasks.remove(&self.key(name)).is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::download::store::retry_delay;
    use crate::download::{CheckError, FileCheck, Normalized, ProviderCheck};
    use crate::testkit::{Staging, TestServer};

    /// Renews an access token with a refresh token the upstream rotates at each use, hourly;
    /// `report` fails until `fail` is cleared.
    struct Renewing {
        issued: AtomicU32,
        fail: std::sync::atomic::AtomicBool,
    }

    impl Renewing {
        fn new() -> Self {
            Self {
                issued: AtomicU32::new(0),
                fail: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    #[async_trait::async_trait]
    impl DownloadModule for Renewing {
        fn id(&self) -> &'static str {
            "renewing"
        }
        fn config_schema(&self) -> schemars::Schema {
            schemars::schema_for!(Value)
        }
        fn location(&self, _: &Value) -> String {
            "fixture".into()
        }
        fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
            Ok(Normalized {
                config: cfg.clone(),
                notice: None,
            })
        }
        async fn check(
            &self,
            ctx: &Ctx,
            cfg: &Value,
            _: Option<&Value>,
            _: &[FileCheck],
            _: &[String],
        ) -> Result<ProviderCheck, CheckError> {
            let store = ctx.store();
            let seed = cfg["refresh_token"].as_str().unwrap_or_default();
            match store.put_secret("refresh", seed, Expect::Absent).await {
                Ok(_) | Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(CheckError::Failed(e.into())),
            }
            store
                .schedule("renew", Schedule::repeating(ctx.now, Duration::from_secs(3600)))
                .await
                .map_err(|e| CheckError::Failed(e.into()))?;
            Ok(ProviderCheck {
                state: json!({}),
                files: vec![],
                listing: None,
            })
        }
        async fn maintain(&self, ctx: &Ctx, _: &Value, task: &str) -> anyhow::Result<()> {
            let store = ctx.store();
            match task {
                "renew" => {
                    let old = store
                        .secret("refresh")
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("no token"))?;
                    let n = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
                    store
                        .put_secret("refresh", &format!("refresh-{n}"), Expect::Version(old.version))
                        .await?;
                    store
                        .put_secret("access", &format!("access-{n}"), Expect::Any)
                        .await?;
                    Ok(())
                }
                "report" if self.fail.load(Ordering::SeqCst) => Err(anyhow::anyhow!("upstream down")),
                "report" => Ok(()),
                other => Err(anyhow::anyhow!("no task {other:?}")),
            }
        }
    }

    fn at(s: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + s).unwrap()
    }

    async fn ctx(store: &MemoryStore, provider: &str, staging: &Staging, now: Timestamp) -> Ctx {
        let srv = TestServer::start(&["unused.example"], |_| crate::testkit::Reply::ok("")).await;
        Ctx::new(
            srv.client(),
            provider,
            staging.path(),
            1 << 20,
            Default::default(),
        )
        .with_now(now, None)
        .with_store(store.provider(provider))
    }

    async fn value(store: &dyn Store, name: &str) -> Option<String> {
        store.secret(name).await.unwrap().map(|s| s.value)
    }

    #[tokio::test]
    async fn schedules_isolation_rotation_and_a_restart() {
        let store = MemoryStore::new();
        let staging = Staging::new();
        let m = Renewing::new();
        let (a, b) = (store.provider("a"), store.provider("b"));
        let ctx_a = ctx(&store, "a", &staging, at(0)).await;
        let ctx_b = ctx(&store, "b", &staging, at(0)).await;
        m.check(&ctx_a, &json!({"refresh_token": "seed-a"}), None, &[], &[])
            .await
            .unwrap();
        m.check(&ctx_b, &json!({"refresh_token": "seed-b"}), None, &[], &[])
            .await
            .unwrap();
        // Two providers of one module use the same names apart.
        assert_eq!(value(a.as_ref(), "refresh").await.as_deref(), Some("seed-a"));
        assert_eq!(value(b.as_ref(), "refresh").await.as_deref(), Some("seed-b"));

        // Independent schedules: `report` once in half an hour, beside the hourly `renew`.
        a.schedule("report", Schedule::once(at(1800))).await.unwrap();
        let ran = store.run_due(&m, &ctx_a, &Value::Null, at(0)).await;
        assert_eq!(ran, [("renew".to_string(), Ok(()))]);
        assert_eq!(value(a.as_ref(), "refresh").await.as_deref(), Some("refresh-1"));
        assert_eq!(value(b.as_ref(), "refresh").await.as_deref(), Some("seed-b"));
        let ran = store.run_due(&m, &ctx_a, &Value::Null, at(1800)).await;
        assert_eq!(ran, [("report".to_string(), Ok(()))]);
        let names = |ts: Vec<Task>| {
            ts.into_iter()
                .map(|t| (t.name, t.schedule.at))
                .collect::<Vec<_>>()
        };
        // The one-time task is done; `renew` is due an hour after its run started.
        assert_eq!(names(a.tasks().await.unwrap()), [("renew".to_string(), at(3600))]);
        // Rescheduled and cancelled one by one.
        a.schedule("renew", Schedule::once(at(600))).await.unwrap();
        a.schedule("report", Schedule::once(at(600))).await.unwrap();
        assert!(a.cancel("report").await.unwrap());
        assert_eq!(names(a.tasks().await.unwrap()), [("renew".to_string(), at(600))]);
        assert_eq!(names(b.tasks().await.unwrap()), [("renew".to_string(), at(0))]);

        // A rotation is a compare-and-swap: a writer holding the older version can't overwrite
        // the newer token.
        let held = a.secret("refresh").await.unwrap().unwrap();
        let v2 = a
            .put_secret("refresh", "from-task", Expect::Version(held.version))
            .await
            .unwrap();
        assert_eq!(
            a.put_secret("refresh", "from-check", Expect::Version(held.version))
                .await,
            Err(StoreError::Conflict { found: Some(v2) })
        );
        assert_eq!(value(a.as_ref(), "refresh").await.as_deref(), Some("from-task"));

        // A failing task runs again after the retry delay, its failures counted.
        m.fail.store(true, Ordering::SeqCst);
        a.schedule("report", Schedule::once(at(700))).await.unwrap();
        // `renew`, rescheduled to run once, runs too, and rotates the token again.
        let ran = store.run_due(&m, &ctx_a, &Value::Null, at(700)).await;
        assert_eq!(
            ran,
            [
                ("renew".to_string(), Ok(())),
                ("report".to_string(), Err("upstream down".to_string()))
            ]
        );
        let report = a
            .tasks()
            .await
            .unwrap()
            .into_iter()
            .find(|t| t.name == "report")
            .unwrap();
        assert_eq!(report.failures, 1);
        assert_eq!(
            report.schedule.at,
            at(700) + jiff::SignedDuration::try_from(retry_delay(1)).unwrap()
        );

        // A restart: a new module and context on the same store keep the secrets and tasks.
        drop((m, ctx_a));
        let m = Renewing::new();
        let ctx_a = ctx(&store, "a", &staging, at(800)).await;
        assert_eq!(
            value(ctx_a.store(), "refresh").await.as_deref(),
            Some("refresh-2")
        );
        assert!(store.run_due(&m, &ctx_a, &Value::Null, at(759)).await.is_empty());
        let ran = store.run_due(&m, &ctx_a, &Value::Null, at(760)).await;
        assert_eq!(ran, [("report".to_string(), Ok(()))]);

        // Deleting a provider takes its secrets and tasks, and only its own.
        store.delete_provider("a");
        assert!(a.secret_names().await.unwrap().is_empty());
        assert!(a.tasks().await.unwrap().is_empty());
        assert_eq!(b.secret_names().await.unwrap(), ["refresh"]);
        store.cancel_tasks("b");
        assert!(b.tasks().await.unwrap().is_empty());
        assert_eq!(b.secret_names().await.unwrap(), ["refresh"]);
    }

    /// A task that reschedules itself while it runs keeps the schedule it gave itself.
    #[tokio::test]
    async fn a_task_rescheduling_itself_keeps_its_new_schedule() {
        struct Itself;
        #[async_trait::async_trait]
        impl DownloadModule for Itself {
            fn id(&self) -> &'static str {
                "itself"
            }
            fn config_schema(&self) -> schemars::Schema {
                schemars::schema_for!(Value)
            }
            fn location(&self, _: &Value) -> String {
                String::new()
            }
            fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
                Ok(Normalized {
                    config: cfg.clone(),
                    notice: None,
                })
            }
            async fn check(
                &self,
                _: &Ctx,
                _: &Value,
                _: Option<&Value>,
                _: &[FileCheck],
                _: &[String],
            ) -> Result<ProviderCheck, CheckError> {
                unreachable!()
            }
            async fn maintain(&self, ctx: &Ctx, _: &Value, _: &str) -> anyhow::Result<()> {
                // The token expires in 50 minutes: renew 5 minutes before.
                let at = ctx.now + jiff::SignedDuration::from_mins(45);
                Ok(ctx.store().schedule("renew", Schedule::once(at)).await?)
            }
        }
        let store = MemoryStore::new();
        let staging = Staging::new();
        let c = ctx(&store, "p", &staging, at(0)).await;
        c.store().schedule("renew", Schedule::once(at(0))).await.unwrap();
        assert_eq!(store.run_due(&Itself, &c, &Value::Null, at(0)).await.len(), 1);
        let tasks = c.store().tasks().await.unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].schedule.at, at(45 * 60));
        assert_eq!(tasks[0].failures, 0);
    }
}
