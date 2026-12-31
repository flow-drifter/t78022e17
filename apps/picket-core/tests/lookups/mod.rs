//! Async lookups and verdict sets end to end on a real core (core.md §7, §9, §10, §12;
//! providers.md §4; bundles.md §4–§5; storage.md §3–§4; build-and-test.md §5 rows "Lookup
//! providers", "Verdict caches", "Lookup sharing", "Re-checks and retro-match" (re-checks), "Block
//! alerts" (providers), "Lookup self-tests"), with a scripted lookup module standing in for
//! `http_json` (the provider configs are real `http_json` configs, so validation is the real one).

use crate::common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use common::edge::FakeEdge;
use common::{Core, start_core};
use jiff::Timestamp;
use picket_bundle::verdict::{VerdictKind, VerdictRecord};
use picket_core::config::model::EntityKind;
use picket_core::config::{Actor, Op};
use picket_lookup::testkit::ScriptedModule;
use picket_lookup::{Answer, Expect, LookupError, SelfTest, Verdict};
use reqwest::Method;
use serde_json::{Value, json};

fn now_ts() -> String {
    picket_api::time::format_micros(&Timestamp::now())
}

fn ts_at(t: Timestamp) -> String {
    picket_api::time::format_micros(&t)
}

async fn wait_for<F, Fut>(what: &str, secs: u64, f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    // Generous on purpose (returns as soon as the condition holds): CI's shared runner and a
    // loaded build machine have both missed the nominal deadlines.
    assert!(
        common::wait::poll_within(Duration::from_secs(secs * 3), f).await,
        "timed out waiting for {what}"
    );
}

/// Stops the core's background workers (the Block checker, the queue dispatcher, the evidence
/// backfills, ...) and waits until they have ended: every task that held the core's state has
/// dropped it, so only the test's handle is left. A test then runs a worker's passes itself.
async fn stop_workers(c: &Core) {
    c.stop.cancel();
    common::wait::poll("every core task to end after the stop", || async {
        Arc::strong_count(&c.state) == 1
    })
    .await;
}

/// Waits until the Block checker has checked every Block in core.db (`answers_checked` 2): a
/// Block an ingest stored before its ack has then been scanned, and whatever its scan raises is
/// committed.
async fn blocks_checked(c: &Core) {
    common::wait::poll("every Block checked", || async {
        q::<i64>(c, "SELECT count(*) FROM lookup_blocks WHERE answers_checked <> 2").await == 0
    })
    .await;
}

/// Waits until provider `id`'s self-test has run to its end: its result is in core.db.
async fn self_test_recorded(c: &Core, id: &str) {
    let sql = format!(
        "SELECT count(*) FROM lookup_providers WHERE id = '{id}' AND last_self_test_json IS NOT NULL"
    );
    common::wait::poll("the self-test's result recorded", || async {
        q::<i64>(c, &sql).await == 1
    })
    .await;
}

async fn q<T: rusqlite::types::FromSql + Send + 'static>(c: &Core, sql: &str) -> T {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get(0))?))
        .await
        .unwrap()
}

/// A core counter's total for a series with these labels.
fn counter(c: &Core, name: &str, labels: &[(&str, &str)]) -> f64 {
    c.state
        .metrics
        .counters
        .totals()
        .into_iter()
        .filter(|((n, l), _)| {
            n == name
                && labels
                    .iter()
                    .all(|(k, v)| l.get(*k).map(String::as_str) == Some(*v))
        })
        .map(|(_, v)| v)
        .sum()
}

fn http_json(extra: Value) -> Value {
    let mut v = json!({"id": "q9", "name": "Q9", "module": "http_json",
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "recheck": {"enabled": false}});
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

/// Answers Block for names starting with `bad` or `evil`, Clean otherwise.
fn by_name() -> Arc<ScriptedModule> {
    ScriptedModule::new("http_json", |_cfg, name, _n| {
        Box::pin(async move {
            let verdict = if name.starts_with("bad") || name.starts_with("evil") {
                Verdict::Block {
                    score: Some(9.0),
                    reason: "risk >= 7".into(),
                }
            } else {
                Verdict::Clean
            };
            Ok(Answer {
                verdict,
                detail: None,
            })
        })
    })
}

struct Setup {
    c: Core,
    edge: FakeEdge,
    module: Arc<ScriptedModule>,
    seq: std::sync::atomic::AtomicU64,
}

/// Core notices that the clock stepped, and that it then ran for an hour without a step.
fn steady(c: &Core, time: &picket_core::clock::ManualTime) {
    c.state.clock.wrong_after();
    time.advance(Duration::from_secs(3600));
}

impl Setup {
    async fn new(provider: Value, profile: Value, module: Arc<ScriptedModule>) -> Setup {
        Self::with(vec![provider], profile, module).await
    }

    async fn with(providers: Vec<Value>, profile: Value, module: Arc<ScriptedModule>) -> Setup {
        Self::with_time(providers, profile, module, None, true).await
    }

    /// [`Setup::with`] on the manual clock `time`, when given: the queue dispatcher's timer then
    /// fires only when the test advances it.
    async fn with_time(
        providers: Vec<Value>,
        profile: Value,
        module: Arc<ScriptedModule>,
        time: Option<&picket_core::clock::ManualTime>,
        synced: bool,
    ) -> Setup {
        let patch = Some(json!({"web": {"tls": "off"}}));
        let c = match time {
            Some(t) => common::start_core_at(patch, t).await,
            None => start_core(patch).await,
        };
        // Expiry, age drops and verdict sets need a synchronised clock (README §2 Clocks).
        c.state.clock.pin(synced);
        let mut r = picket_core::modules::lookup::builtin();
        r.insert(module.clone());
        c.state.lookups.set_registry(&c.state, r).await;
        let pid = providers[0]["id"].as_str().unwrap().to_string();
        for provider in providers {
            c.state
                .config
                .apply(
                    EntityKind::LookupProvider,
                    Op::Create(provider),
                    Actor::cli(),
                    None,
                )
                .await
                .unwrap();
        }
        c.state
            .config
            .apply(EntityKind::Profile, Op::Create(profile), Actor::cli(), None)
            .await
            .unwrap();
        wait_for("the lookups runtime to see the config", 10, || async {
            let m = c.state.lookups.model();
            m.lookup_providers.contains_key(&pid) && m.profiles.contains_key("kids")
        })
        .await;
        let edge = FakeEdge::registered(&c, "e1").await;
        edge.report_modules(&c).await;
        // Registering the edge publishes another configuration generation. Drain that
        // reload before a test deliberately changes rows behind the runtime's snapshot.
        assert!(
            c.state.lookups.reloaded(&c.state, Duration::from_secs(10)).await,
            "the lookups runtime saw the edge registration"
        );
        Setup {
            c,
            edge,
            module,
            seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Saves provider q9 with `change` and waits until the lookups runtime uses it.
    async fn update_q9(&self, change: impl FnOnce(&mut picket_core::config::model::LookupProviderDef)) {
        let mut p = self.c.state.config.model().await.unwrap().lookup_providers["q9"].clone();
        change(&mut p);
        self.c
            .state
            .config
            .apply(
                EntityKind::LookupProvider,
                Op::Update("q9".into(), serde_json::to_value(&p).unwrap()),
                Actor::cli(),
                Some(false),
            )
            .await
            .unwrap();
        wait_for("the lookups runtime to use the saved q9", 10, || async {
            self.c.state.lookups.model().lookup_providers["q9"].settings == p.settings
        })
        .await;
    }

    fn generation(&self, p: &str) -> String {
        self.c.state.lookups.model().lookup_providers[p]
            .cache_generation
            .clone()
    }

    fn next(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::SeqCst)
    }

    async fn observe(&self, query: Value) -> Vec<picket_core::lookups::receipts::Receipt> {
        use picket_core::lookups::ingest::{QueryInfo, apply_observed};
        let record = serde_json::from_value(query).unwrap();
        apply_observed(
            &self.c.state,
            &self.edge.id,
            &self.edge.fingerprint,
            vec![QueryInfo::of(&record, false)],
            Vec::new(),
        )
        .await
        .unwrap()
        .expect("the edge key holds")
        .1
    }

    async fn post(&self, lines: Vec<Value>) {
        let r = self.edge.post_logs(&lines).await;
        assert_eq!(r.status(), 200, "{:?}", r.text().await);
    }

    /// The key of provider q9's `category_answered` alert for the device of [`Setup::query`]'s
    /// answers under `domain`.
    fn ans_key(&self, domain: &str) -> String {
        format!(
            "category_answered:provider:q9:{}:emma-tablet:{domain}",
            self.edge.id
        )
    }

    fn query(&self, qname: &str) -> Value {
        common::edge::query("b1", self.next(), &now_ts(), qname, None)
    }

    fn late(&self, provider: &str, qname: &str, verdict: &str, obtained_at: &str) -> Value {
        json!({"t": "lookup", "ts": now_ts(), "boot": "b1", "seq": self.next(), "profile": "kids",
               "qname": qname, "provider": provider, "verdict": verdict, "reason": "blocked",
               "obtained_at": obtained_at, "gen": self.generation(provider), "ms": 171})
    }
}

/// What a recording module was asked: (the provider's URL, name), in call order.
type CallLog = Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// Like [`by_name`], recording which provider (by its config's URL) was asked for which name.
fn recording() -> (Arc<ScriptedModule>, CallLog) {
    let log: CallLog = Arc::default();
    let l2 = log.clone();
    let m = ScriptedModule::new("http_json", move |cfg, name, _n| {
        l2.lock()
            .unwrap()
            .push((cfg["url"].as_str().unwrap_or_default().to_string(), name.clone()));
        Box::pin(async move {
            let verdict = if name.starts_with("bad") || name.starts_with("evil") {
                Verdict::Block {
                    score: Some(9.0),
                    reason: "risk >= 7".into(),
                }
            } else {
                Verdict::Clean
            };
            Ok(Answer {
                verdict,
                detail: None,
            })
        })
    });
    (m, log)
}

/// An `http_json` provider `id` whose config URL names it.
fn named_provider(id: &str, extra: Value) -> Value {
    let mut v = http_json(json!({"id": id, "name": id.to_uppercase(),
        "config": {"url": format!("https://{id}.example/{{domain}}"), "verdict": {"path": "$.risk", "block_if": ">= 7"}}}));
    if let (Value::Object(m), Value::Object(e)) = (&mut v, extra) {
        m.extend(e);
    }
    v
}

/// Hold the first provider call after claim and release it after concurrent admissions commit.
async fn held_lookup(recheck: bool) -> (Setup, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    held_lookup_at(recheck, None).await
}

/// [`held_lookup`] on the manual clock `time`, when given.
async fn held_lookup_at(
    recheck: bool,
    time: Option<&picket_core::clock::ManualTime>,
) -> (Setup, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (start, finish) = (entered.clone(), release.clone());
    let module = ScriptedModule::new("http_json", move |_, _, n| {
        let (start, finish) = (start.clone(), finish.clone());
        Box::pin(async move {
            if n == 0 {
                start.notify_one();
                finish.notified().await;
            }
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mode = if recheck { "before_answer" } else { "after_answer" };
    let s = Setup::with_time(
        vec![http_json(
            json!({"limits":{"max_inflight":1},"recheck":{"enabled":recheck,"after":["1h"],"jitter":"0s"}}),
        )],
        json!({"id":"kids","name":"Kids","lookup_providers":[{"provider":"q9","timing":mode}]}),
        module,
        time,
        true,
    )
    .await;
    (s, entered, release)
}

/// The count of the alert with this dedupe key (0 when there is none).
async fn alert_count(c: &Core, key: &str) -> i64 {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .map(|a| a.count)
        .unwrap_or(0)
}

/// Inserts a Block row as core's store would (provider q9).
async fn insert_block(c: &Core, name: &str, generation: &str) {
    let (n, g) = (name.to_string(), generation.to_string());
    c.state
        .db
        .write(move |db| {
            db.execute(
                "INSERT INTO lookup_blocks(provider_id, name, obtained_at, source, generation)
                 VALUES ('q9', ?1, ?2, 'core', ?3)",
                rusqlite::params![n, now_ts(), g],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

mod answers;
mod clocks;
mod e2e;
mod flushes;
mod http_clients;
mod provider_status;
mod providers;
mod queue;
mod rechecks;
mod verdict_sets;
