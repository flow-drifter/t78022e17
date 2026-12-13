//! Transition replay check in core (#260 / #153 §4):
//!
//! - Scripted windows over `activation_started`, `activation_completed`, `activation_reverted`,
//!   `activation_failed`, and `activation_unstaged` (`reason = "start_from_disk"`).
//! - False-block (ladder-stop) and false-allow (allow + bad rewrite) detection with one-shot
//!   evidence snapshots in `alert_evidence` and zero rows in `alert_evidence_rules`.
//! - Clean windows (including per-endpoint verdict-set heads) and indeterminate-only windows
//!   (all 6 categories, counted separately).
//! - Held queries matched by snapshot `attempt_id` rather than sequence range.
//! - Reverted windows, failed reverts keeping windows open, `after_degraded` mixed-state
//!   leftover classification, and retention pinning of leftover manifests, configs, bundle heads,
//!   and verdict-set heads across `EdgesRetention`, `BundleRetention`, and `SetRetention`.
//! - Retries, `resume`, new `boot` (via `hello` and via newer-boot log batches), `start_from_disk`,
//!   spooled/late logs after restart, missing revisions (`unavailable`).
//! - Records the query log doesn't keep (`transition_only`, decision record 0043): replayed from
//!   their own partition table under `none` and `blocked_and_problems`, never in `events` or the
//!   query log, dropped once their window is final and checked (except the blocked records of a
//!   window with false blocks), and bounded per window.

use crate::common;

use common::bundles::{build, get, manual_feed, network, put_entity, save, wait};
use common::edge::hello;
use common::logs::{Setup, short, ts};
use jiff::Timestamp;
use picket_core::compiler::retention::BundleRetention;
use picket_core::edges::EdgesRetention;
use picket_core::lookups::{store as lookup_store, verdict_sets};
use picket_core::retention::RetentionHook;
use picket_core::scheduler::Step;
use rusqlite::{OptionalExtension as _, params};
use serde_json::{Value, json};

/// Published edge manifest snapshot: `(manifest_object_id, config_id)`.
async fn publish_now(s: &Setup) -> (String, String) {
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let cur =
        s.c.state
            .edges
            .publisher
            .current(&s.edge.id)
            .expect("published manifest");
    (cur.id.clone(), cur.config_id.clone())
}

/// Re-renders after config/bundle/verdict-set updates and waits until the published manifest id
/// differs from `prev_obj`.
async fn publish_next(s: &Setup, prev_obj: &str) -> (String, String) {
    s.c.state.edges.publisher.render(&s.c.state, None).await.unwrap();
    let mut out = (String::new(), String::new());
    wait("a new published manifest", || {
        let cur = s.c.state.edges.publisher.current(&s.edge.id);
        let ok = cur.as_ref().is_some_and(|p| p.id != prev_obj);
        if let Some(p) = &cur {
            out = (p.id.clone(), p.config_id.clone());
        }
        async move { ok }
    })
    .await;
    out
}

fn ev(boot: &str, seq: u64, at: Timestamp, kind: &str, mut fields: Value) -> Value {
    let m = fields.as_object_mut().expect("object fields");
    m.insert("t".into(), json!("event"));
    m.insert("ts".into(), json!(ts(at)));
    m.insert("boot".into(), json!(boot));
    m.insert("seq".into(), json!(seq));
    m.insert("kind".into(), json!(kind));
    fields
}

#[expect(clippy::too_many_arguments, reason = "test query record builder")]
fn q_with(
    s: &Setup,
    boot: &str,
    seq: u64,
    at: Timestamp,
    profile: &str,
    qname: &str,
    decision: &str,
    reason: Value,
    attempt_id: Option<&str>,
) -> Value {
    let mut r = s.q(boot, seq, at, qname, decision, reason);
    r["profile"] = json!(profile);
    r["selected"] = json!("listener_endpoint");
    if let Some(aid) = attempt_id {
        r["attempt_id"] = json!(aid);
    }
    r["publication_id"] = json!(seq);
    r
}

async fn alerts_of_kind(s: &Setup, kind: &str) -> Vec<(i64, String, Value)> {
    let k = kind.to_string();
    s.c.state
        .db
        .read(move |c| {
            let mut st =
                c.prepare("SELECT id, title, details_json FROM alerts WHERE kind = ?1 ORDER BY id")?;
            let rows = st
                .query_map([k], |r| {
                    let id: i64 = r.get(0)?;
                    let title: String = r.get(1)?;
                    let details: String = r.get(2)?;
                    Ok((id, title, serde_json::from_str::<Value>(&details).unwrap()))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .unwrap()
}

async fn window_row(s: &Setup, attempt_id: &str) -> Value {
    let aid = attempt_id.to_string();
    let edge = s.edge.id.clone();
    s.c.state
        .db
        .read(move |c| {
            let v = c.query_row(
                "SELECT status, close_reason, checked_count, determined_count, indeterminate_count,
                        false_block_count, false_allow_count, transition_only_count,
                        leftover_objects_json, kind, transition_only_not_kept
                 FROM activation_windows
                 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge, aid],
                |r| {
                    Ok(json!({
                        "status": r.get::<_, String>(0)?,
                        "close_reason": r.get::<_, Option<String>>(1)?,
                        "checked_count": r.get::<_, i64>(2)?,
                        "determined_count": r.get::<_, i64>(3)?,
                        "indeterminate_count": r.get::<_, i64>(4)?,
                        "false_blocks": r.get::<_, i64>(5)?,
                        "false_allows": r.get::<_, i64>(6)?,
                        "transition_only": r.get::<_, i64>(7)?,
                        "leftover_objects": serde_json::from_str::<Value>(&r.get::<_, String>(8)?).unwrap(),
                        "kind": r.get::<_, String>(9)?,
                        "not_kept": r.get::<_, i64>(10)?,
                    }))
                },
            )?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap()
}

async fn evidence_rules_count(s: &Setup) -> i64 {
    s.scalar_core("SELECT count(*) FROM alert_evidence_rules").await
}

async fn evidence_of(s: &Setup, alert_id: i64) -> Value {
    let (st, v) = get(&s.c, &format!("/alerts/{alert_id}/evidence")).await;
    assert_eq!(st, 200, "{v}");
    v
}

async fn run_hook<H: RetentionHook>(s: &Setup, hook: &H) {
    while hook
        .step(&picket_core::retention::RetentionCx::of(&s.c.state))
        .await
        .unwrap()
        == Step::More
    {}
}

/// Inserts a live lookup verdict for `provider` and publishes a new verdict-set head, returning
/// the published `head_id`.
///
/// Core publishes the set on its own too, in the heavy lane: a base for a provider new to
/// `before_answer`, and deltas. A delta commits only over the head it was built on, but a base
/// replaces whatever was published since it read the rows, so this never builds a base itself: it
/// waits for core's (which may already hold the rows) and then publishes what is left as a delta.
async fn publish_verdict_set(s: &Setup, provider: &str, entries: &[(&str, Option<&str>)]) -> String {
    // A set is published only for a provider the lookups runtime's model attaches `before_answer`,
    // and the runtime reloads that model after each configuration commit on its own.
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, std::time::Duration::from_secs(10))
            .await,
        "the lookups runtime saw the provider and its profile"
    );
    let cache_gen: String = s
        .scalar_core(&format!(
            "SELECT cache_generation FROM lookup_providers WHERE id = '{provider}'"
        ))
        .await;
    let now_s = picket_core::clock::host_now_ts();
    let prov = provider.to_string();
    let owned: Vec<(String, Option<String>)> = entries
        .iter()
        .map(|(n, v)| ((*n).to_string(), v.map(str::to_string)))
        .collect();
    let gen2 = cache_gen.clone();
    let last_seq: i64 = s
        .c
        .state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let mut last = 0;
            for (name, verdict) in owned {
                last = lookup_store::next_seq(&tx, &prov)?;
                tx.execute(
                    "INSERT INTO lookup_verdicts(provider_id, name, verdict, obtained_at, generation, source, changed_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'core', ?6)
                     ON CONFLICT(provider_id, name) DO UPDATE SET
                         verdict = excluded.verdict,
                         obtained_at = excluded.obtained_at,
                         generation = excluded.generation,
                         changed_seq = excluded.changed_seq",
                    params![prov, name, verdict, now_s, gen2, last],
                )?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(last)
        })
        .await
        .unwrap();
    let published_seq = || async {
        let (p, g) = (provider.to_string(), cache_gen.clone());
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(
                    c.query_row(
                        "SELECT published_seq FROM verdict_set_state WHERE provider_id = ?1 AND generation = ?2",
                        params![p, g],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?,
                )
            })
            .await
            .unwrap()
    };
    wait("core's base of the set, and no other base on its way", || async {
        let heavy = s.c.state.scheduler.heavy.queue_view(Some("verdict_base"));
        let building = heavy
            .running
            .iter()
            .chain(&heavy.waiting)
            .any(|j| j.target == provider);
        !building && published_seq().await.is_some()
    })
    .await;
    // What core's base doesn't hold goes out as a delta (core's own may beat this one to it).
    wait("the set to hold the rows", || async {
        if published_seq().await.is_some_and(|seq| seq >= last_seq) {
            return true;
        }
        verdict_sets::publish_delta(&s.c.state, provider).await.unwrap();
        published_seq().await.is_some_and(|seq| seq >= last_seq)
    })
    .await;
    s.scalar_core(&format!(
        "SELECT head_id FROM verdict_set_state WHERE provider_id = '{provider}'"
    ))
    .await
}

mod bounds;
mod integrated;
mod ordering;
mod unlogged_records;
mod verdicts;
mod windows;
