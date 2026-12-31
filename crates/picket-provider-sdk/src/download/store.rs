//! What a download provider keeps for itself between checks: named secrets it obtains at run time
//! (a rotated refresh token, a short-lived access token) and named maintenance tasks the host
//! runs between checks ([`super::DownloadModule::maintain`]). A check or a task reaches them
//! through [`super::Ctx::store`].
//!
//! The host binds a [`Store`] to one provider: names are that provider's own, so two providers of
//! one module can use the same name without meeting, neither can read the other's, and none
//! reaches the administrator's `${secret:…}` secrets. Values are encrypted at rest and outlive a
//! restart. Every write of a secret is a compare-and-swap on its version ([`Expect`]), so a check
//! or a task holding an older token can't overwrite the newer one another saved meanwhile.
//!
//! The host removes a provider's tasks when it is disabled, reconfigured (its module, config or
//! route) or deleted, and its secrets when it is deleted. Tasks never touch feed history or when
//! checks run.
//!
//! The rules here ([`check_name`], [`retry_delay`], [`Lease`], …) are the ones every host applies,
//! so core, `picket-provider-run` and the testkit agree.

use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// The longest name of a secret or a task.
pub const MAX_NAME: usize = 64;
/// The longest secret value, in bytes (as for the administrator's secrets).
pub const MAX_VALUE: usize = 16 * 1024;
/// The most secrets a provider keeps.
pub const MAX_SECRETS: usize = 64;
/// The most tasks a provider has scheduled.
pub const MAX_TASKS: usize = 64;
/// The shortest interval of a repeating task.
pub const MIN_EVERY: Duration = Duration::from_secs(60);
/// The longest wait before a failed run is tried again ([`retry_delay`]).
pub const MAX_RETRY: Duration = Duration::from_secs(3600);

/// A secret's value and its version. The version changes at each write; compare it for equality
/// only. `Debug` leaves the value out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    pub value: String,
    pub version: u64,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// What a write expects to find: a write whose expectation fails changes nothing and returns
/// [`StoreError::Conflict`] with the version found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expect {
    /// Whatever is there.
    Any,
    /// No secret of that name.
    Absent,
    /// The secret at this version (from [`Store::secret`] or the last write).
    Version(u64),
}

impl Expect {
    /// Whether the secret found (its version, `None` when there is none) meets the expectation.
    pub fn holds(self, found: Option<u64>) -> Result<(), StoreError> {
        let ok = match self {
            Self::Any => true,
            Self::Absent => found.is_none(),
            Self::Version(v) => found == Some(v),
        };
        if ok {
            Ok(())
        } else {
            Err(StoreError::Conflict { found })
        }
    }
}

/// When a task runs: at `at` (at once when it is past), then, for a repeating task, `every`
/// after each run that succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    #[serde(with = "crate::time::autosi")]
    pub at: Timestamp,
    pub every: Option<Duration>,
}

impl Schedule {
    /// One run at `at`.
    pub fn once(at: Timestamp) -> Self {
        Self { at, every: None }
    }

    /// A run at `at`, then one `every` after each run that succeeds.
    pub fn repeating(at: Timestamp, every: Duration) -> Self {
        Self {
            at,
            every: Some(every),
        }
    }
}

/// A scheduled task. `failures` counts the runs that failed in a row (the one under way among
/// them): a module can give a task up by cancelling it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub name: String,
    pub schedule: Schedule,
    pub failures: u32,
}

/// Why a store call failed. Never holds a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum StoreError {
    /// The secret changed since it was read: `found` is its version now (`None`: deleted).
    #[error("the secret changed (now at version {found:?})")]
    Conflict { found: Option<u64> },
    /// A name, value or schedule the store refuses, or a limit reached.
    #[error("{0}")]
    Invalid(String),
    /// The provider was deleted, or reconfigured since this check or task started: nothing is
    /// read or written.
    #[error("the provider was deleted or reconfigured")]
    Gone,
    /// The host keeps no store, or couldn't reach it.
    #[error("the provider store is unavailable: {0}")]
    Unavailable(String),
}

/// A provider's secrets and tasks (see the module documentation).
#[async_trait::async_trait]
pub trait Store: Send + Sync {
    /// The secret `name`, if the provider keeps one.
    async fn secret(&self, name: &str) -> Result<Option<Secret>, StoreError>;
    /// The names of the provider's secrets, sorted.
    async fn secret_names(&self) -> Result<Vec<String>, StoreError>;
    /// Writes `value` as the secret `name` if `expect` holds; returns its new version.
    async fn put_secret(&self, name: &str, value: &str, expect: Expect) -> Result<u64, StoreError>;
    /// Deletes the secret `name` if `expect` holds; returns whether there was one.
    async fn delete_secret(&self, name: &str, expect: Expect) -> Result<bool, StoreError>;
    /// The provider's tasks, by name.
    async fn tasks(&self) -> Result<Vec<Task>, StoreError>;
    /// Creates the task `name`, or gives it a new schedule (its failures start again). A task may
    /// reschedule itself while it runs: its run's outcome then leaves the new schedule alone.
    async fn schedule(&self, name: &str, schedule: Schedule) -> Result<(), StoreError>;
    /// Cancels the task `name`; returns whether there was one. A run under way finishes, but
    /// leaves nothing scheduled.
    async fn cancel(&self, name: &str) -> Result<bool, StoreError>;
}

/// The store of a context without one ([`super::Ctx::new`] before `with_store`).
pub(crate) struct NoStore;

#[async_trait::async_trait]
impl Store for NoStore {
    async fn secret(&self, _: &str) -> Result<Option<Secret>, StoreError> {
        Err(none())
    }
    async fn secret_names(&self) -> Result<Vec<String>, StoreError> {
        Err(none())
    }
    async fn put_secret(&self, _: &str, _: &str, _: Expect) -> Result<u64, StoreError> {
        Err(none())
    }
    async fn delete_secret(&self, _: &str, _: Expect) -> Result<bool, StoreError> {
        Err(none())
    }
    async fn tasks(&self) -> Result<Vec<Task>, StoreError> {
        Err(none())
    }
    async fn schedule(&self, _: &str, _: Schedule) -> Result<(), StoreError> {
        Err(none())
    }
    async fn cancel(&self, _: &str) -> Result<bool, StoreError> {
        Err(none())
    }
}

fn none() -> StoreError {
    StoreError::Unavailable("this host keeps no provider store".into())
}

/// A secret or task name: 1 to [`MAX_NAME`] characters of `a-z`, `0-9`, `_`, `-` and `.`.
pub fn check_name(name: &str) -> Result<(), StoreError> {
    if (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        Ok(())
    } else {
        Err(StoreError::Invalid(format!(
            "a name is 1 to {MAX_NAME} characters of a-z, 0-9, _, - and ."
        )))
    }
}

/// A secret's name and value as a store takes them.
pub fn check_secret(name: &str, value: &str) -> Result<(), StoreError> {
    check_name(name)?;
    if value.len() > MAX_VALUE {
        return Err(StoreError::Invalid(format!(
            "a secret value is at most {MAX_VALUE} bytes"
        )));
    }
    Ok(())
}

/// A task's name and schedule as a store takes them.
pub fn check_task(name: &str, schedule: &Schedule) -> Result<(), StoreError> {
    check_name(name)?;
    if schedule.every.is_some_and(|e| e < MIN_EVERY) {
        return Err(StoreError::Invalid(format!(
            "a repeating task runs at most once every {} s",
            MIN_EVERY.as_secs()
        )));
    }
    Ok(())
}

/// The wait before a task whose run failed `failures` times in a row runs again: a minute after
/// the first, doubling up to [`MAX_RETRY`].
pub fn retry_delay(failures: u32) -> Duration {
    let minutes = 1u64 << failures.saturating_sub(1).min(6);
    Duration::from_secs(minutes.saturating_mul(60)).min(MAX_RETRY)
}

/// A task's run, from its start: the host stores [`Lease::retry_at`] and [`Lease::failures`]
/// before calling the module, so a run that fails, panics or never ends because the host
/// stopped is tried again after [`retry_delay`]. A run that succeeds then stores
/// [`Lease::after_success`], unless the task was rescheduled or cancelled meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub started: Timestamp,
    pub retry_at: Timestamp,
    pub failures: u32,
    every: Option<Duration>,
}

impl Lease {
    pub fn start(task: &Task, now: Timestamp) -> Self {
        let failures = task.failures.saturating_add(1);
        Self {
            started: now,
            retry_at: now.checked_add(retry_delay(failures)).unwrap_or(Timestamp::MAX),
            failures,
            every: task.schedule.every,
        }
    }

    /// The task's next run after this one succeeded: `every` after its start for a repeating
    /// task, none (the task is done) for a one-time task.
    pub fn after_success(&self) -> Option<Timestamp> {
        self.every
            .map(|e| self.started.checked_add(e).unwrap_or(Timestamp::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for bad in ["", "Upper", "sp ace", "a/b", "a:b", "${x}", "ü"] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_name(&"a".repeat(MAX_NAME + 1)).is_err());
        for good in ["refresh_token", "access-token.v2", "0"] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
        assert!(check_secret("t", &"x".repeat(MAX_VALUE)).is_ok());
        assert!(check_secret("t", &"x".repeat(MAX_VALUE + 1)).is_err());
        let at = Timestamp::UNIX_EPOCH;
        assert!(check_task("t", &Schedule::repeating(at, Duration::from_secs(59))).is_err());
        assert!(check_task("t", &Schedule::repeating(at, MIN_EVERY)).is_ok());
    }

    #[test]
    fn expectations() {
        assert!(Expect::Any.holds(None).is_ok());
        assert!(Expect::Any.holds(Some(3)).is_ok());
        assert!(Expect::Absent.holds(None).is_ok());
        assert_eq!(
            Expect::Absent.holds(Some(3)),
            Err(StoreError::Conflict { found: Some(3) })
        );
        assert!(Expect::Version(3).holds(Some(3)).is_ok());
        assert_eq!(
            Expect::Version(3).holds(Some(4)),
            Err(StoreError::Conflict { found: Some(4) })
        );
        assert_eq!(
            Expect::Version(3).holds(None),
            Err(StoreError::Conflict { found: None })
        );
    }

    #[test]
    fn retries_and_leases() {
        let mins: Vec<u64> = (1..=9).map(|n| retry_delay(n).as_secs() / 60).collect();
        assert_eq!(mins, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(retry_delay(u32::MAX), MAX_RETRY);
        let now = Timestamp::from_second(1_000_000).unwrap();
        let task = |every| Task {
            name: "t".into(),
            schedule: Schedule { at: now, every },
            failures: 2,
        };
        let once = Lease::start(&task(None), now);
        assert_eq!(once.failures, 3);
        assert_eq!(once.retry_at, now + jiff::SignedDuration::from_mins(4));
        assert_eq!(once.after_success(), None);
        let hourly = Lease::start(&task(Some(Duration::from_secs(3600))), now);
        assert_eq!(
            hourly.after_success(),
            Some(now + jiff::SignedDuration::from_hours(1))
        );
        assert_eq!(
            format!(
                "{:?}",
                Secret {
                    value: "hunter2".into(),
                    version: 1
                }
            ),
            "Secret { version: 1, .. }"
        );
    }
}
