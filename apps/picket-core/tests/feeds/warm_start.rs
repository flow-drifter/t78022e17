//! A warm start's synthetic `bootstrap` checks record the history the learner reads, but are no
//! checks of the feed: its health in `feed_state` (`last_check_at`, `last_ok_at`, `failures`,
//! `failing_since`) is left to its real checks (#1496).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use picket_provider_sdk::download::{
    ChangeTime, CheckError, Ctx, DownloadModule, FileCheck, Normalized, ProviderCheck,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use crate::common;

use common::Core;
use common::feeds::{ui, wait_until};

const MODULE: &str = "warm_test";
const FEED: &str = "w-list";
/// The changes a history read finds, once [`Control::history`] is on.
const CHANGES: i64 = 5;

/// What the module answers.
#[derive(Default)]
struct Control {
    /// `history()` finds [`CHANGES`] changes, a day apart; none when off.
    history: AtomicBool,
    /// `check()` is skipped (no route to the provider); it fails when off.
    route_skip: AtomicBool,
    checks: AtomicUsize,
}

/// A download module whose checks always fail (or are skipped) and whose history is set by the
/// test.
struct WarmTestModule(Arc<Control>);

#[async_trait::async_trait]
impl DownloadModule for WarmTestModule {
    fn id(&self) -> &'static str {
        MODULE
    }

    fn config_schema(&self) -> schemars::Schema {
        schemars::json_schema!({"type": "object"})
    }

    fn location(&self, cfg: &Value) -> String {
        cfg.get("location")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }

    async fn check(
        &self,
        _ctx: &Ctx,
        _cfg: &Value,
        _state: Option<&Value>,
        _feeds: &[FileCheck],
        _select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        self.0.checks.fetch_add(1, Ordering::SeqCst);
        if self.0.route_skip.load(Ordering::SeqCst) {
            return Err(CheckError::RouteUnavailable(
                "no route to the test provider".into(),
            ));
        }
        Err(CheckError::Failed(anyhow::anyhow!("simulated failure")))
    }

    async fn history(&self, ctx: &Ctx, _cfg: &Value, _file: &str) -> anyhow::Result<Vec<ChangeTime>> {
        if !self.0.history.load(Ordering::SeqCst) {
            return Ok(vec![]);
        }
        let ago = |i: i64| ctx.now - jiff::SignedDuration::from_hours(1 + 24 * i);
        Ok((0..CHANGES).map(|i| ChangeTime::Exact(ago(i))).collect())
    }
}

async fn core_with(control: &Arc<Control>) -> Core {
    let mut opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(WarmTestModule(Arc::clone(control))))
        .unwrap();
    common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await
}

fn provider(location: &str) -> Value {
    json!({"id": "w", "name": "W", "module": MODULE, "config": {"location": location},
           "files": [{"match": "list.txt", "feed": {"format": "plain"}}]})
}

/// Waits until the module ran `n` checks and the check that ran last has been stored.
async fn checked(c: &Core, control: &Control, n: usize) {
    wait_until("the check", || async {
        control.checks.load(Ordering::SeqCst) >= n
            && !c.state.feeds.is_checking("w")
            && !c.state.feeds.is_busy(FEED)
    })
    .await;
}

/// The feed's health: `(last_check_at, last_ok_at, failures, failing_since)`.
type Health = (Option<String>, Option<String>, i64, Option<String>);

async fn health(c: &Core) -> Health {
    c.state
        .db
        .read(|db| {
            Ok::<Health, anyhow::Error>(db.query_row(
                "SELECT last_check_at, last_ok_at, failures, failing_since
                 FROM feed_state WHERE feed_id = ?1",
                [FEED],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap()
}

async fn q_i64(c: &Core, sql: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [FEED], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn bootstrap_checks(c: &Core) -> i64 {
    q_i64(
        c,
        "SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND method = 'bootstrap'",
    )
    .await
}

async fn history_changes(c: &Core) -> i64 {
    q_i64(
        c,
        "SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND origin = 'history'",
    )
    .await
}

/// A feed whose first check failed, after a warm start without history; then the provider points
/// elsewhere: a new model epoch, whose warm start reads the history at the check the edit starts
/// (skipped for want of a route with `route_skip`). Returns the feed's health before that check.
async fn failing_feed_in_new_epoch(c: &Core, control: &Control, route_skip: bool) -> Health {
    let r = ui(c, Method::POST, "/feed-providers")
        .json(&provider("https://lists.example/a"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    checked(c, control, 1).await;
    let failed = health(c).await;
    assert_eq!(failed.2, 1, "the first check failed: {failed:?}");
    assert!(failed.1.is_none(), "{failed:?}");
    assert!(failed.3.is_some(), "{failed:?}");
    assert_eq!(bootstrap_checks(c).await, 0, "no history: no bootstrap checks");

    control.history.store(true, Ordering::SeqCst);
    control.route_skip.store(route_skip, Ordering::SeqCst);
    let r = ui(c, Method::PUT, "/feed-providers/w")
        .json(&provider("https://lists.example/b"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    failed
}

/// A new feed whose history reads but whose first check fails: the warm start's `bootstrap`
/// checks are stored, yet the feed never had a successful check.
#[tokio::test(flavor = "multi_thread")]
async fn a_warm_start_is_no_successful_check() {
    let control = Arc::new(Control::default());
    control.history.store(true, Ordering::SeqCst);
    let c = core_with(&control).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("https://lists.example/a"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    checked(&c, &control, 1).await;
    assert_eq!(bootstrap_checks(&c).await, 2);
    assert_eq!(history_changes(&c).await, CHANGES);
    let (last_check, last_ok, failures, failing_since) = health(&c).await;
    assert_eq!(last_ok, None, "the feed never had a successful check");
    assert_eq!(failures, 1);
    assert!(failing_since.is_some());
    assert_eq!(
        last_check, failing_since,
        "the failed check is the feed's last check"
    );
}

/// A check skipped for want of a route after the history was read: the warm start is stored and
/// trains the learner, and the feed's health stays as its last real check left it.
#[tokio::test(flavor = "multi_thread")]
async fn a_route_skip_after_a_warm_start_keeps_the_feeds_health() {
    let control = Arc::new(Control::default());
    let c = core_with(&control).await;
    let failed = failing_feed_in_new_epoch(&c, &control, true).await;
    checked(&c, &control, 2).await;
    assert_eq!(bootstrap_checks(&c).await, 2);
    assert_eq!(history_changes(&c).await, CHANGES);
    assert_eq!(health(&c).await, failed, "the skipped check changed no health");
    let learner = c.state.feeds.learner(FEED).expect("the warm start's learner");
    assert!(
        !learner.changes.is_empty(),
        "the learner has the history: {:?}",
        learner.changes
    );
}

/// A failed check right after a warm start continues the feed's failure streak: the count goes
/// on from where it was and the streak keeps its start.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_check_after_a_warm_start_continues_the_streak() {
    let control = Arc::new(Control::default());
    let c = core_with(&control).await;
    let (_, _, failures, failing_since) = failing_feed_in_new_epoch(&c, &control, false).await;
    checked(&c, &control, 2).await;
    wait_until("the second check's record", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks WHERE feed_id = ?1 AND method <> 'bootstrap'",
        )
        .await
            == 2
    })
    .await;
    assert_eq!(bootstrap_checks(&c).await, 2);
    let (_, last_ok, now_failures, now_since) = health(&c).await;
    assert_eq!(last_ok, None);
    assert_eq!(now_failures, failures + 1);
    assert_eq!(now_since, failing_since, "the streak keeps its start");
}
