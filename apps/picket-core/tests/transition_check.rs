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
//!   query log, dropped once their window is checked, and bounded per window.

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
    let cur = s
        .c
        .state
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
    while hook.step(&picket_core::retention::RetentionCx::of(&s.c.state)).await.unwrap() == Step::More {}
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
    let now_s = picket_core::util::now_ts();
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

/// 1. Degraded window raises `transition_false_block` for the ladder-stop case (step 2 allow in
/// both `O` and `T` with `skip_after_allow`, edge blocked at step 3 query stage), captures a
/// one-shot evidence snapshot in `alert_evidence` with zero rows in `alert_evidence_rules`, and
/// reports checked/determined/indeterminate counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn degraded_window_raises_false_block_with_oneshot_evidence() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.expect("allow head");
    put_entity(
        &s.c,
        "profiles",
        "p-tr",
        json!({"id": "p-tr", "name": "p-tr", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Publish T: adds another blocked domain while keeping allow-b allowing ok.ads.example.
    save(&s.c, "f-sec", "||ads.example^\n||extra.example^\n").await;
    build(&s.c, "b1").await.expect("b1 head T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "1111111111111111";
    let lines = vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 10,
            }),
        ),
        q_with(
            &s,
            "boot-1",
            11,
            t0 + jiff::SignedDuration::from_millis(5),
            "p-tr",
            "ok.ads.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
            Some(aid),
        ),
        ev(
            "boot-1",
            12,
            t0 + jiff::SignedDuration::from_millis(10),
            "activation_completed",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 10,
                "seq_end": 12,
            }),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["close_reason"], "completed", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert!(fa.is_empty(), "{fa:?}");
    let (alert_id, _, details) = &fb[0];
    assert_eq!(details["attempt_id"], aid);
    assert_eq!(details["checked"], 1);
    assert_eq!(details["determined"], 1);
    assert_eq!(details["indeterminate"], 0);
    assert_eq!(details["false_blocks"], 1);
    assert_eq!(details["mixed_state"], false);

    // One-shot snapshot only: alert_evidence holds the record, alert_evidence_rules has 0 rows.
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{ev_view}");
    assert_eq!(items[0]["qname"], "ok.ads.example");
    assert_eq!(items[0]["attempt_id"], aid);
}

/// 2. False allow (both `O` and `T` block) and bad rewrite (rewrite neither `O` nor `T` produces)
/// both raise `transition_false_allow` with one-shot evidence and zero `alert_evidence_rules` rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn false_allow_and_bad_rewrite_raise_transition_false_allow() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||rew.example^$dnsrewrite=192.0.2.1\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 O");
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||rew.example^$dnsrewrite=192.0.2.2\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "2222222222222222";
    let mut bad_rew = q_with(
        &s,
        "boot-1",
        22,
        t0 + jiff::SignedDuration::from_millis(6),
        "p1",
        "rew.example",
        "rewrite",
        json!({"step": 3, "bundle": "b1", "key": "rew.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    bad_rew["answers"] = json!(["192.0.2.99"]);

    let mut good_rew = q_with(
        &s,
        "boot-1",
        23,
        t0 + jiff::SignedDuration::from_millis(8),
        "p1",
        "rew.example",
        "rewrite",
        json!({"step": 3, "bundle": "b1", "key": "rew.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    good_rew["answers"] = json!(["192.0.2.2"]);

    let lines = vec![
        ev(
            "boot-1",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20,
            }),
        ),
        q_with(
            &s,
            "boot-1",
            21,
            t0 + jiff::SignedDuration::from_millis(4),
            "p1",
            "ads.example",
            "allow",
            Value::Null,
            Some(aid),
        ),
        bad_rew,
        good_rew,
        ev(
            "boot-1",
            24,
            t0 + jiff::SignedDuration::from_millis(12),
            "activation_completed",
            json!({
                "attempt_id": aid,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20,
                "seq_end": 24,
            }),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 3, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 2, "{w}");

    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let (alert_id, _, details) = &fa[0];
    assert_eq!(details["false_allows"], 2);
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    let mut names: Vec<&str> = items.iter().map(|i| i["qname"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["ads.example", "rew.example"]);
    let mut seqs: Vec<i64> = items.iter().map(|i| i["seq"].as_i64().unwrap()).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, vec![21, 22], "{ev_view}");
}

/// 3. Clean window (blocks and allows matching `O` or `T`, including per-endpoint verdict-set
/// heads) raises nothing; a verdict-set false allow where both `O` and `T` block raises
/// `transition_false_allow`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_window_including_verdict_set_heads_raises_nothing() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-vs",
        json!({
            "id": "p-vs",
            "name": "p-vs",
            "block": ["b1"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    // Revision O: b1 blocks old.example + shared.example; q9 verdict set blocks vs-old.example + vs-both.example.
    save(&s.c, "f-sec", "||old.example^\n||shared.example^\n").await;
    build(&s.c, "b1").await.expect("b1 O");
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-old.example", Some("block")),
            ("vs-new.example", Some("clean")),
            ("vs-both.example", Some("block")),
            ("ok.example", Some("clean")),
            ("old.example", Some("clean")),
            ("new.example", Some("clean")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Revision T: b1 blocks new.example + shared.example; q9 verdict set blocks vs-new.example + vs-both.example.
    save(&s.c, "f-sec", "||new.example^\n||shared.example^\n").await;
    build(&s.c, "b1").await.expect("b1 T");
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-old.example", Some("clean")),
            ("vs-new.example", Some("block")),
            ("vs-both.example", Some("block")),
        ],
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_clean = "3333333333333331";
    let vs_reason = json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"});
    let b_reason = |k: &str| json!({"step": 3, "bundle": "b1", "key": k, "kind": "subs", "stage": "query"});

    let lines = vec![
        ev(
            "boot-1",
            100,
            t0,
            "activation_started",
            json!({"attempt_id": aid_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100}),
        ),
        q_with(&s, "boot-1", 101, t0, "p-vs", "old.example", "block", b_reason("old.example"), Some(aid_clean)),
        q_with(&s, "boot-1", 102, t0, "p-vs", "old.example", "allow", Value::Null, Some(aid_clean)),
        q_with(&s, "boot-1", 103, t0, "p-vs", "new.example", "block", b_reason("new.example"), Some(aid_clean)),
        q_with(&s, "boot-1", 104, t0, "p-vs", "new.example", "allow", Value::Null, Some(aid_clean)),
        q_with(&s, "boot-1", 105, t0, "p-vs", "shared.example", "block", b_reason("shared.example"), Some(aid_clean)),
        q_with(&s, "boot-1", 106, t0, "p-vs", "ok.example", "allow", Value::Null, Some(aid_clean)),
        q_with(&s, "boot-1", 107, t0, "p-vs", "vs-old.example", "block", vs_reason.clone(), Some(aid_clean)),
        q_with(&s, "boot-1", 108, t0, "p-vs", "vs-old.example", "allow", Value::Null, Some(aid_clean)),
        q_with(&s, "boot-1", 109, t0, "p-vs", "vs-new.example", "block", vs_reason, Some(aid_clean)),
        ev(
            "boot-1",
            110,
            t0,
            "activation_completed",
            json!({"attempt_id": aid_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 110}),
        ),
        // Second window: vs-both.example is blocked in BOTH verdict sets, yet allowed.
        ev(
            "boot-1",
            120,
            t0,
            "activation_started",
            json!({"attempt_id": "3333333333333332", "previous_object": obj_o, "target_object": obj_t, "seq_start": 120}),
        ),
        q_with(&s, "boot-1", 121, t0, "p-vs", "vs-both.example", "allow", Value::Null, Some("3333333333333332")),
        ev(
            "boot-1",
            122,
            t0,
            "activation_completed",
            json!({"attempt_id": "3333333333333332", "previous_object": obj_o, "target_object": obj_t, "seq_start": 120, "seq_end": 122}),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let wc = window_row(&s, aid_clean).await;
    assert_eq!(wc["status"], "checked", "{wc}");
    assert_eq!(wc["checked_count"], 9, "{wc}");
    assert_eq!(wc["determined_count"], 9, "{wc}");
    assert_eq!(wc["indeterminate_count"], 0, "{wc}");
    assert_eq!(wc["false_blocks"], 0, "{wc}");
    assert_eq!(wc["false_allows"], 0, "{wc}");

    let wm = window_row(&s, "3333333333333332").await;
    assert_eq!(wm["false_allows"], 1, "{wm}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    assert_eq!(fa[0].2["attempt_id"], "3333333333333332");
}

/// 4. Window containing only indeterminate records (covering all 6 categories) raises no alerts
/// and counts every record under `indeterminate_count`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn indeterminate_only_window_raises_nothing_and_counts_separately() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    manual_feed(&s.c, "f-cold", json!({"category": "security"})).await;
    save(&s.c, "f-cold", "||coldblock.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "b-cold",
        json!({"id": "b-cold", "name": "b-cold", "feeds": [{"feed": "f-cold", "tier": "cold"}]}),
    )
    .await;
    build(&s.c, "b-cold").await.expect("b-cold head");
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-ind",
        json!({
            "id": "p-ind",
            "name": "p-ind",
            "block": ["b1", "b-cold"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    publish_verdict_set(&s, "q9", &[("known.example", Some("clean"))]).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||extra.example^\n").await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "4444444444444444";

    // (1) Query-stage block where neither O nor T stops the ladder at step 2 (no upstream answer).
    let r_qblock = q_with(
        &s,
        "boot-1",
        201,
        t0,
        "p1",
        "unlisted.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "unlisted.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    );
    // (2) Unlogged live before_answer provider verdict (name not in verdict set and not in lookups).
    let r_live_lookup = q_with(&s, "boot-1", 202, t0, "p-ind", "uncached-live.example", "allow", Value::Null, Some(aid));
    // (3) temp_allowed: true on an allow for a name blocked in both O and T.
    let mut r_temp_allowed = q_with(&s, "boot-1", 203, t0, "p1", "ads.example", "allow", Value::Null, Some(aid));
    r_temp_allowed["temp_allowed"] = json!(true);
    // (4) cold_unchecked hitting a cold key in b-cold.
    let mut r_cold = q_with(&s, "boot-1", 204, t0, "p-ind", "coldblock.example", "allow", Value::Null, Some(aid));
    r_cold["cold_unchecked"] = json!(["b-cold"]);
    // (5) Non-bundle outcomes: forward, local, temp_allow, servfail, refused, ANY.
    let r_fwd = q_with(&s, "boot-1", 205, t0, "p1", "ads.example", "allow", json!({"step": 0, "kind": "forward"}), Some(aid));
    let r_local = q_with(&s, "boot-1", 206, t0, "p1", "ads.example", "allow", json!({"step": 0, "kind": "local"}), Some(aid));
    let r_ta = q_with(&s, "boot-1", 207, t0, "p1", "ads.example", "allow", json!({"step": 1, "kind": "temp_allow"}), Some(aid));
    let r_sf = q_with(&s, "boot-1", 208, t0, "p1", "ads.example", "servfail", Value::Null, Some(aid));
    let r_ref = q_with(&s, "boot-1", 209, t0, "p1", "ads.example", "refused", Value::Null, Some(aid));
    let mut r_any = q_with(&s, "boot-1", 210, t0, "p1", "ads.example", "allow", Value::Null, Some(aid));
    r_any["qtype"] = json!("ANY");
    // (6) truncated: true and answer_missing (via missing `answer` record reference).
    let mut r_trunc = q_with(&s, "boot-1", 211, t0, "p1", "ads.example", "allow", Value::Null, Some(aid));
    r_trunc["truncated"] = json!(true);
    let mut r_ans_miss = q_with(&s, "boot-1", 212, t0, "p1", "ads.example", "allow", Value::Null, Some(aid));
    r_ans_miss["answer_id"] = json!("aaaaaaaaaaaaaaaa");

    let lines = vec![
        ev(
            "boot-1",
            200,
            t0,
            "activation_started",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200}),
        ),
        r_qblock,
        r_live_lookup,
        r_temp_allowed,
        r_cold,
        r_fwd,
        r_local,
        r_ta,
        r_sf,
        r_ref,
        r_any,
        r_trunc,
        r_ans_miss,
        ev(
            "boot-1",
            213,
            t0,
            "activation_completed",
            json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200, "seq_end": 213}),
        ),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 12, "{w}");
    assert_eq!(w["determined_count"], 0, "{w}");
    assert_eq!(w["indeterminate_count"], 12, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 5. A held query carrying attempt 1's snapshot `attempt_id` that is logged inside attempt 2's
/// sequence range is judged against attempt 1's `(O1, T1)`, not attempt 2's `(T1, T2)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_query_is_judged_by_its_snapshot_attempt_id_not_seq_range() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-h",
        json!({"id": "p-h", "name": "p-h", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    // O1: only-o1.example blocked; ok-t2.example allowed at step 2.
    save(&s.c, "f-allow", "||ok-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-o1.example^\n||ok-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o1, _) = publish_now(&s).await;

    // T1: both only-o1.example and ok-t2.example allowed at step 2.
    save(&s.c, "f-allow", "||only-o1.example^\n||ok-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o1).await;

    // T2: only-o1.example still allowed at step 2; ok-t2.example now blocked (allow removed).
    save(&s.c, "f-allow", "||only-o1.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid1 = "5555555555555551";
    let aid2 = "5555555555555552";
    let lines = vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid1, "previous_object": obj_o1, "target_object": obj_t1, "seq_start": 10})),
        ev("boot-1", 20, t0, "activation_completed", json!({"attempt_id": aid1, "previous_object": obj_o1, "target_object": obj_t1, "seq_start": 10, "seq_end": 20})),
        ev("boot-1", 21, t0, "activation_started", json!({"attempt_id": aid2, "previous_object": obj_t1, "target_object": obj_t2, "seq_start": 21})),
        // Logged at seq 25 (inside aid2's seq range!) with attempt_id = aid1:
        // only-o1.example blocked -> valid under O1 (so clean under aid1; would be false block under aid2!).
        q_with(&s, "boot-1", 25, t0, "p-h", "only-o1.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-o1.example", "kind": "subs", "stage": "query"}), Some(aid1)),
        // Logged at seq 26 (inside aid2's seq range!) with attempt_id = aid1:
        // ok-t2.example blocked -> false block under aid1 (allowed in both O1 and T1; would be valid under aid2!).
        q_with(&s, "boot-1", 26, t0, "p-h", "ok-t2.example", "block", json!({"step": 3, "bundle": "b1", "key": "ok-t2.example", "kind": "subs", "stage": "query"}), Some(aid1)),
        ev("boot-1", 30, t0, "activation_completed", json!({"attempt_id": aid2, "previous_object": obj_t1, "target_object": obj_t2, "seq_start": 21, "seq_end": 30})),
    ];
    s.post(lines).await;
    s.drain().await;

    let w1 = window_row(&s, aid1).await;
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w2["checked_count"], 0, "aid2 should see neither held query: {w2}");
    assert_eq!(w1["checked_count"], 2, "aid1 should judge both held queries: {w1}");
    assert_eq!(w1["determined_count"], 2, "{w1}");
    assert_eq!(w1["false_blocks"], 1, "{w1}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["attempt_id"], aid1);
    let ev_view = evidence_of(&s, fb[0].0).await;
    assert_eq!(ev_view["items"].as_array().unwrap().len(), 1);
    assert_eq!(ev_view["items"][0]["qname"], "ok-t2.example");
}

/// 6. Reverted attempt (`activation_reverted`) judges queries under `attempt_id` against `(O, T)`
/// so a block only `T` gives raises nothing; queries after `activation_reverted` without
/// `attempt_id` belong to no window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverted_attempt_judges_against_o_and_t_and_post_revert_belongs_to_no_window() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-rev",
        json!({"id": "p-rev", "name": "p-rev", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    save(&s.c, "f-allow", "||only-t.example^\n||always-ok.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t.example^\n||always-ok.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T blocks only-t.example (removes it from allow-b).
    save(&s.c, "f-allow", "||always-ok.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "6666666666666666";
    let lines = vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        // Logged during revert with attempt_id: only T blocks it -> clean.
        q_with(&s, "boot-1", 11, t0, "p-rev", "only-t.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}), Some(aid)),
        ev("boot-1", 12, t0, "activation_reverted", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12})),
        // After revert, no attempt_id -> belongs to no window.
        q_with(&s, "boot-1", 13, t0, "p-rev", "always-ok.example", "block", json!({"step": 3, "bundle": "b1", "key": "always-ok.example", "kind": "subs", "stage": "query"}), None),
    ];
    s.post(lines).await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["close_reason"], "reverted", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 7. Failed revert (`activation_failed` with `published: true`) keeps the window open until the
/// next `activation_started`; `T1`'s manifest, config, bundle head, and verdict-set head stay
/// pinned through `EdgesRetention`, `BundleRetention`, and `SetRetention`; an `after_degraded`
/// attempt `(O, T2)` classifies a block only `T1` gives as `mixed_state: true` naming `T1`; once
/// checked, the pin is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_revert_keeps_open_after_degraded_classifies_mixed_state_and_pins_t1_through_retention() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-mix",
        json!({
            "id": "p-mix",
            "name": "p-mix",
            "allow": ["allow-b"],
            "block": ["b1"],
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    // O: only-t1.example allowed at step 2.
    save(&s.c, "f-allow", "||only-t1.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(&s, "q9", &[("v0.example", Some("clean"))]).await;
    let (obj_o, _) = publish_now(&s).await;

    // T1: only-t1.example NOT in allow-b (so T1 blocks it!), unique b1 head & unique q9 head.
    save(&s.c, "f-allow", "||unrelated-t1.example^\n").await;
    let allow_t1 = build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||marker-t1.example^\n").await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let vs_t1 = publish_verdict_set(&s, "q9", &[("vt1.example", Some("block"))]).await;
    let (obj_t1, cfg_t1) = publish_next(&s, &obj_o).await;

    // T2: only-t1.example allowed again at step 2 (so neither O nor T2 blocks it!), new heads.
    save(&s.c, "f-allow", "||only-t1.example^\n||unrelated-t2.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||marker-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(&s, "q9", &[("vt2.example", Some("block"))]).await;
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid1 = "7777777777777771";
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10})),
        ev("boot-1", 11, t0, "activation_failed", json!({
            "attempt_id": aid1,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10,
            "seq_end": 11,
            "published": true,
            "bundle": "b1",
            "head": short(&b1_t1),
            "stage": "fetch",
            "reason": "simulated revert failure",
        })),
    ])
    .await;
    s.drain().await;

    // Failed revert with published == true keeps aid1 open!
    let w1 = window_row(&s, aid1).await;
    assert_eq!(w1["status"], "open", "{w1}");

    // Age T1's manifest, config, bundle versions, and verdict sets well past every retention window.
    let ancient = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30)));
    let a2 = ancient.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("UPDATE edge_manifests SET published_at = ?1", [&a2])?;
            c.execute("UPDATE edge_configs SET published_at = ?1, last_used_at = ?1", [&a2])?;
            c.execute("UPDATE bundle_versions SET published_at = ?1, superseded_at = ?1, last_used_at = NULL", [&a2])?;
            c.execute("UPDATE verdict_sets SET published_at = ?1, superseded_at = ?1, last_used_at = NULL", [&a2])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // Run all three retention hooks while aid1 is still open (pinning T1).
    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    run_hook(&s, &BundleRetention::of(&s.c.state)).await;
    run_hook(&s, &verdict_sets::SetRetention::of(&s.c.state)).await;

    let t1_present: (i64, i64, i64, i64, i64) = {
        let (mo, co, bh, ah, vh) = (
            obj_t1.clone(),
            cfg_t1.clone(),
            b1_t1.clone(),
            allow_t1.clone(),
            vs_t1.clone(),
        );
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("SELECT count(*) FROM edge_manifests WHERE manifest_id = ?1", [mo], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM edge_configs WHERE config_id = ?1", [co], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM bundle_versions WHERE head_id = ?1", [bh], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM bundle_versions WHERE head_id = ?1", [ah], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM verdict_sets WHERE head_id = ?1", [vh], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        t1_present,
        (1, 1, 1, 1, 1),
        "T1's manifest, config, bundle heads, and verdict-set head must stay pinned through retention"
    );

    // Now start an after_degraded attempt (O -> T2): it closes aid1 and carries T1 as leftover!
    let aid2 = "7777777777777772";
    s.post(vec![
        ev("boot-1", 20, t0, "activation_started", json!({
            "attempt_id": aid2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "mode": "after_degraded",
        })),
        q_with(&s, "boot-1", 21, t0, "p-mix", "only-t1.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t1.example", "kind": "subs", "stage": "query"}), Some(aid2)),
        ev("boot-1", 22, t0, "activation_completed", json!({
            "attempt_id": aid2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "seq_end": 22,
        })),
    ])
    .await;
    s.drain().await;

    let w1 = window_row(&s, aid1).await;
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w1["status"], "checked", "{w1}");
    assert_eq!(w1["close_reason"], "superseded_start", "{w1}");
    assert_eq!(w2["status"], "checked", "{w2}");
    assert_eq!(w2["kind"], "after_degraded", "{w2}");
    assert_eq!(w2["false_blocks"], 1, "{w2}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let (_, title, details) = &fb[0];
    assert!(title.contains("mixed-state"), "{title}");
    assert_eq!(details["mixed_state"], true, "{details}");
    let leftovers: Vec<&str> = details["leftover_revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(leftovers, vec![obj_t1.as_str()], "{details}");

    // Once checked, T1 is no longer pinned by any open/pending activation window.
    let cutoff = picket_core::util::ts(&(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 90)));
    let pinned = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(picket_core::logs::transition_check::pinned_revisions(c, &cutoff)?)
        })
        .await
        .unwrap();
    assert!(!pinned.manifests.contains(&obj_t1), "pin released after check");
    assert!(!pinned.bundles.contains(&("b1".into(), b1_t1)));
    assert!(!pinned.verdict_sets.contains(&("q9".into(), vs_t1)));
}

/// 8. Retries open their own window (`failed_before_publish` closes unpublished failures), `resume`
/// is judged against `(O, T)` without mixed-state classification, a new `boot` (both via `hello`
/// and via a newer-boot log batch) closes earlier boots' open windows (`new_boot`), and
/// `start_from_disk` (`activation_unstaged`) is judged against `O` alone with mixed-state
/// classification for leftover revisions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_resume_new_boot_and_start_from_disk() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-rr",
        json!({"id": "p-rr", "name": "p-rr", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    // O: only-t.example allowed at step 2.
    save(&s.c, "f-allow", "||only-t.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T: only-t.example blocked (removed from allow-b).
    save(&s.c, "f-allow", "||other.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);

    // (a) Retry after failed_before_publish + resume mode.
    let aid_fail = "8888888888888881";
    let aid_resume = "8888888888888882";
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid_fail, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        ev("boot-1", 11, t0, "activation_failed", json!({"attempt_id": aid_fail, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 11, "published": false, "stage": "fetch", "reason": "503"})),
        ev("boot-1", 12, t0, "activation_started", json!({"attempt_id": aid_resume, "previous_object": obj_o, "target_object": obj_t, "seq_start": 12, "mode": "resume"})),
        q_with(&s, "boot-1", 13, t0, "p-rr", "only-t.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}), Some(aid_resume)),
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid_resume, "previous_object": obj_o, "target_object": obj_t, "seq_start": 12, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let wf = window_row(&s, aid_fail).await;
    assert_eq!(wf["status"], "checked", "{wf}");
    assert_eq!(wf["close_reason"], "failed_before_publish", "{wf}");
    let wr = window_row(&s, aid_resume).await;
    assert_eq!(wr["status"], "checked", "{wr}");
    assert_eq!(wr["kind"], "resume", "{wr}");
    assert_eq!(wr["false_blocks"], 0, "{wr}");

    // (b) Open window on boot-1 closed by a newer boot arriving via a log batch.
    let aid_b1_open = "8888888888888883";
    s.post(vec![
        ev("boot-1", 20, t0, "activation_started", json!({"attempt_id": aid_b1_open, "previous_object": obj_o, "target_object": obj_t, "seq_start": 20})),
    ])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_b1_open).await["status"], "open");

    let t1 = t0 + jiff::SignedDuration::from_secs(10);
    s.post(vec![
        q_with(&s, "boot-2", 1, t1, "p-rr", "only-t.example", "allow", Value::Null, None),
    ])
    .await;
    s.drain().await;
    let wb1 = window_row(&s, aid_b1_open).await;
    assert_eq!(wb1["status"], "checked", "{wb1}");
    assert_eq!(wb1["close_reason"], "new_boot", "{wb1}");

    // (c) Open window on boot-2 closed by a new boot arriving via WebSocket `hello`.
    let aid_b2_open = "8888888888888884";
    s.post(vec![
        ev("boot-2", 10, t1, "activation_started", json!({"attempt_id": aid_b2_open, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
    ])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_b2_open).await["status"], "open");

    let (_ws, _welcome) = s.edge.session(hello("boot-3")).await;
    s.drain().await;
    let wb2 = window_row(&s, aid_b2_open).await;
    assert_eq!(wb2["status"], "checked", "{wb2}");
    assert_eq!(wb2["close_reason"], "new_boot", "{wb2}");

    // (d) start_from_disk (`activation_unstaged`) judged against O alone with leftover T.
    let t2 = t1 + jiff::SignedDuration::from_secs(10);
    let aid_disk = "8888888888888885";
    s.post(vec![
        ev("boot-3", 5, t2, "activation_unstaged", json!({
            "reason": "start_from_disk",
            "attempt_id": aid_disk,
            "previous_object": obj_o,
            "leftover_objects": [obj_t],
            "seq_start": 5,
        })),
        // Blocked by leftover T, while O allows it at step 2 -> transition_false_block with mixed_state.
        q_with(&s, "boot-3", 6, t2, "p-rr", "only-t.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t.example", "kind": "subs", "stage": "query"}), Some(aid_disk)),
        ev("boot-3", 7, t2, "activation_completed", json!({"attempt_id": aid_disk, "previous_object": obj_o, "seq_start": 5, "seq_end": 7})),
    ])
    .await;
    s.drain().await;

    let wd = window_row(&s, aid_disk).await;
    assert_eq!(wd["status"], "checked", "{wd}");
    assert_eq!(wd["kind"], "start_from_disk", "{wd}");
    assert_eq!(wd["false_blocks"], 1, "{wd}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["window_kind"], "start_from_disk");
    assert_eq!(fb[0].2["mixed_state"], true);
    assert_eq!(fb[0].2["leftover_revisions"], json!([obj_t]));
}

/// 9. Spooled and late logs arriving after a window was already checked (and persisted across a
/// simulated restart) re-mark the persisted window dirty and trigger a fresh check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_and_spooled_logs_after_restart_match_persisted_window() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-late",
        json!({"id": "p-late", "name": "p-late", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||late2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "9999999999999999";

    // First batch: only boundary events (the query log is still spooled on the edge).
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        ev("boot-1", 20, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 20})),
    ])
    .await;
    s.drain().await;

    let w_before = window_row(&s, aid).await;
    assert_eq!(w_before["status"], "checked", "{w_before}");
    assert_eq!(w_before["checked_count"], 0, "{w_before}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());

    // Simulate a core restart by clearing in-memory replay caches before the spooled batch arrives.
    s.c.state.analysis.caches.clear();

    // Second batch: spooled query arrives late carrying `attempt_id`.
    s.post(vec![q_with(
        &s,
        "boot-1",
        15,
        t0,
        "p-late",
        "ok.ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    )])
    .await;
    s.drain().await;

    let w_after = window_row(&s, aid).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(w_after["checked_count"], 1, "{w_after}");
    assert_eq!(w_after["false_blocks"], 1, "{w_after}");
    assert_eq!(alerts_of_kind(&s, "transition_false_block").await.len(), 1);
}

/// 10. A missing revision (manifest or bundle head absent from storage) marks the window
/// `unavailable` and raises no false transition alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_revision_marks_window_unavailable_without_false_alert() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    let missing_t = "a".repeat(64);
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "aaaaaaaaaaaaaaaa";

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": missing_t, "seq_start": 10})),
        q_with(&s, "boot-1", 11, t0, "p1", "ads.example", "allow", Value::Null, Some(aid)),
        ev("boot-1", 12, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": missing_t, "seq_start": 10, "seq_end": 12})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "unavailable", "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// A second into a recent partition hour: the few milliseconds of records a test posts from it
/// stay in that hour's partition, which `part_rows` reads.
fn in_one_hour() -> Timestamp {
    let back = Timestamp::now() - jiff::SignedDuration::from_secs(120);
    picket_core::logs::partition::hour_start(&back) + jiff::SignedDuration::from_secs(1)
}

/// A `transition` record: a query only the transition replay takes (decision record 0043).
#[expect(clippy::too_many_arguments, reason = "test query record builder")]
fn t_only(
    s: &Setup,
    boot: &str,
    seq: u64,
    at: Timestamp,
    profile: &str,
    qname: &str,
    decision: &str,
    reason: Value,
    attempt_id: &str,
) -> Value {
    let mut r = q_with(s, boot, seq, at, profile, qname, decision, reason, Some(attempt_id));
    r["t"] = json!("transition");
    r
}

/// Rows of `table` in the partition of `at` for `attempt_id`.
fn part_rows(s: &Setup, at: Timestamp, table: &str, attempt_id: &str) -> i64 {
    s.part(
        at,
        &format!("SELECT count(*) FROM {table} WHERE attempt_id = '{attempt_id}'"),
    )
}

/// Two published revisions that both block `ads.example` and differ elsewhere, with profile `pid`
/// blocking through b1 and keeping `query_log`.
async fn two_revisions(s: &Setup, pid: &str, query_log: &str) -> (String, String) {
    put_entity(
        &s.c,
        "profiles",
        pid,
        json!({"id": pid, "name": pid, "block": ["b1"], "query_log": query_log}),
    )
    .await;
    let (obj_o, _) = publish_now(s).await;
    save(&s.c, "f-sec", "||ads.example^\n||tracker.example^\n||extra.example^\n").await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(s, &obj_o).await;
    (obj_o, obj_t)
}

fn window_events(boot: &str, start: u64, end: u64, t0: Timestamp, aid: &str, o: &str, t: &str) -> [Value; 2] {
    [
        ev(boot, start, t0, "activation_started", json!({"attempt_id": aid, "previous_object": o, "target_object": t, "seq_start": start})),
        ev(boot, end, t0 + jiff::SignedDuration::from_millis(50), "activation_completed", json!({"attempt_id": aid, "previous_object": o, "target_object": t, "seq_start": start, "seq_end": end})),
    ]
}

/// #32 (decision record 0043): with `query_log: none` the edge sends a window's queries as
/// `transition` records. Core replays them, so a false allow raises `transition_false_allow`
/// (its evidence copies the record), but keeps them only in the partition's `transition_only`
/// table: never `events`, so never the query log, and the rows go once the window is checked. A
/// late record re-opens the window, is checked under a fresh rowid, and goes in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn none_profile_is_replayed_from_records_the_log_never_keeps() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let aid = "3333333333333333";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 30, 33, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 31, ms(4), "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 32, ms(6), "p-none", "fine.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 2);
    assert_eq!(part_rows(&s, t0, "events", aid), 0, "the query log keeps none");
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["determined_count"], 2, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
    assert_eq!(w["transition_only"], 2, "{w}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let (alert_id, _, details) = &fa[0];
    assert_eq!(details["false_allows"], 1, "{details}");
    assert_eq!(details["not_kept"], 0, "{details}");
    for gone in ["allow_coverage_zero", "allow_coverage_zero_profiles", "logging_off_profiles"] {
        assert!(details.get(gone).is_none(), "{gone}: {details}");
    }
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{ev_view}");
    assert_eq!(items[0]["qname"], "ads.example");
    assert_eq!(items[0]["seq"], 31);

    // Checked: the rows go; nothing reached the query log.
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0, "dropped once checked");
    let (st, logs) = get(&s.c, "/logs?profile=p-none").await;
    assert_eq!(st, 200, "{logs}");
    assert_eq!(logs["items"].as_array().map(Vec::len), Some(0), "{logs}");
    let (st, devices) = get(&s.c, "/devices?profile=p-none").await;
    assert_eq!(st, 200, "{devices}");
    assert_eq!(devices["items"].as_array().map(Vec::len), Some(0), "{devices}");

    // A late record: the window is checked again, the new row (a fresh rowid past the cursor,
    // though the rows before it were deleted) is replayed and then dropped.
    s.post(vec![t_only(&s, "boot-1", 34, ms(8), "p-none", "ads.example", "allow", Value::Null, aid)])
        .await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1);
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["false_allows"], 2, "{w}");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0);
    // The same batch sent again (its ack lost) after the rows went is still a duplicate: nothing
    // is stored or replayed twice.
    s.post(vec![t_only(&s, "boot-1", 34, ms(8), "p-none", "ads.example", "allow", Value::Null, aid)])
        .await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0);
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 3, "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["false_allows"], 2, "{w}");
}

/// #32: under `blocked_and_problems` a block is a kept record and an allowed answer a
/// transition-only one; the replay checks both, so the allow side is covered too, and the alert
/// carries no coverage flags.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_and_problems_profile_replays_its_unlogged_allows() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-bap", "blocked_and_problems").await;
    let t0 = in_one_hour();
    let aid = "bbbbbbbbbbbbbbbb";
    let [start, end] = window_events("boot-1", 10, 13, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        q_with(&s, "boot-1", 11, t0, "p-bap", "x.tracker.example", "block", json!({"step": 3, "bundle": "b1", "key": "tracker.example", "kind": "subs", "stage": "query"}), Some(aid)),
        t_only(&s, "boot-1", 12, t0, "p-bap", "ads.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    assert_eq!(part_rows(&s, t0, "events", aid), 1);
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1);
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    assert!(fa[0].2.get("allow_coverage_zero").is_none(), "{}", fa[0].2);
    assert_eq!(part_rows(&s, t0, "events", aid), 1, "the kept record stays");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0);
}

/// #32: a window keeps at most the bound of transition-only records; past it only their keys are
/// kept, and they are reported apart from what was checked (`not_kept`). A batch sent again (its
/// ack lost) is recognised before it takes any room, and a record not kept counts once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transition_only_records_past_the_bound_are_counted_once_as_not_kept() {
    let s = Setup::new(None).await;
    s.c.state.logs.set_transition_only_cap(2);
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let aid = "4444444444444444";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 40, 45, t0, aid, &obj_o, &obj_t);
    let first_two = vec![
        t_only(&s, "boot-1", 41, ms(1), "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 42, ms(2), "p-none", "fine.example", "allow", Value::Null, aid),
    ];
    // Before the window exists (its start in a later batch): counted on its query bounds.
    s.post(first_two.clone()).await;
    // The same batch again takes no room.
    s.post(first_two).await;
    let third = t_only(&s, "boot-1", 43, ms(3), "p-none", "more.example", "allow", Value::Null, aid);
    s.post(vec![third.clone()]).await;
    s.post(vec![third]).await;
    s.post(vec![
        start,
        t_only(&s, "boot-1", 44, ms(4), "p-none", "last.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 2);
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["transition_only"], 2, "{w}");
    assert_eq!(w["not_kept"], 2, "seqs 43 and 44, each once: {w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let (_, title, d) = &fa[0];
    assert_eq!(d["not_kept"], 2, "{d}");
    assert_eq!(d["checked"], 2, "only what was replayed: {d}");
    assert_eq!(d["indeterminate"], 0, "{d}");
    assert!(title.contains("2 checked, 2 not kept"), "{title}");
}

/// #32: a window whose start hasn't arrived can still be reset by it, and replayed from the start
/// against the previous revision it names; its transition-only records stay until it is final.
/// Here the completion came first, without `previous_object`: replayed against (nothing, T), the
/// allowed `ads.example` is no false allow. The late start names `O`, which blocks it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_whose_start_is_late_keeps_its_records_until_final() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let aid = "5555555555555555";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    s.post(vec![
        t_only(&s, "boot-1", 51, ms(4), "p-none", "ads.example", "allow", Value::Null, aid),
        ev("boot-1", 52, ms(8), "activation_completed", json!({"attempt_id": aid, "target_object": obj_t, "seq_start": 50, "seq_end": 52})),
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1, "not final: kept");

    s.post(vec![ev("boot-1", 50, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 50}))])
        .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["false_allows"], 1, "replayed again against O and T: {w}");
    assert_eq!(alerts_of_kind(&s, "transition_false_allow").await.len(), 1);
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0, "final: dropped");
}

/// #32: what a checked window has to delete is recorded with its check, so a delete a stop
/// interrupted is done on a later turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_drop_is_retried_on_a_later_turn() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let aid = "6666666666666666";
    let [start, end] = window_events("boot-1", 60, 62, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 61, t0, "p-none", "fine.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    s.drain().await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0);
    let pending: Option<String> = s
        .scalar_core(&format!(
            "SELECT transition_drop_json FROM activation_windows WHERE attempt_id = '{aid}'"
        ))
        .await;
    assert_eq!(pending, None, "cleared once done");

    // As if core stopped between the check's commit and the delete: the row is back and the
    // deletion still recorded.
    let path = s
        .c
        .dir
        .path()
        .join("logs")
        .join(picket_core::logs::partition::partition_file_name(&t0));
    let hour = picket_core::logs::partition::hour_key(&picket_core::logs::partition::hour_start(&t0));
    let rowid: i64 = {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO transition_only (edge_id, boot, seq, ts, attempt_id, qname)
             VALUES (?1, 'boot-1', 999, ?2, ?3, 'fine.example')",
            params![s.edge.id, ts(t0), aid],
        )
        .unwrap();
        conn.last_insert_rowid()
    };
    let json = json!({ format!("{hour}+t"): rowid }).to_string();
    let edge = s.edge.id.clone();
    let aid_s = aid.to_string();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "UPDATE activation_windows SET transition_drop_json = ?3 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge, aid_s, json],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1);
    picket_core::logs::transition_check::run_pending(&s.c.state).await.unwrap();
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0, "dropped on the next turn");
    let pending: Option<String> = s
        .scalar_core(&format!(
            "SELECT transition_drop_json FROM activation_windows WHERE attempt_id = '{aid}'"
        ))
        .await;
    assert_eq!(pending, None);
}

/// #32: when a batch's other records are stored one by one (one of them fails), the batch's
/// transition-only counts still reach its window once, not once per record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_stored_record_by_record_counts_its_transition_only_records_once() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    s.c.state
        .db
        .write(|c| {
            c.execute_batch(
                "CREATE TRIGGER fail_one BEFORE INSERT ON edge_events WHEN NEW.seq = 79
                 BEGIN SELECT RAISE(ABORT, 'a record of its own that fails'); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let t0 = in_one_hour();
    let aid = "7777777777777777";
    let [start, end] = window_events("boot-1", 70, 78, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 71, t0, "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 72, t0, "p-none", "fine.example", "allow", Value::Null, aid),
        ev("boot-1", 79, t0, "page_file_refetched", json!({})),
        end,
    ])
    .await;
    let n: i64 = s.scalar_core("SELECT count(*) FROM edge_events WHERE seq IN (70, 78)").await;
    assert_eq!(n, 2, "the other records are stored one by one");
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 2, "{w}");
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
}

/// #32: a window's transition-only counts are the partitions' own totals, so counts core.db
/// failed to record (the partition write done, the batch acked or sent again) come back with the
/// next write for the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transition_only_counts_recover_after_core_db_failed_to_record_them() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let t_prev = t0 - jiff::SignedDuration::from_hours(1);
    let aid = "8888888888888888";
    let ms_prev = |n: i64| t_prev + jiff::SignedDuration::from_millis(n);
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let refuse = |on: bool| {
        let sql = if on {
            format!(
                "CREATE TRIGGER refuse_bounds BEFORE INSERT ON activation_query_bounds WHEN NEW.attempt_id = '{aid}'
                 BEGIN SELECT RAISE(ABORT, 'core.db refuses the counts'); END;"
            )
        } else {
            "DROP TRIGGER refuse_bounds".to_string()
        };
        let db = s.c.state.db.clone();
        async move {
            db.write(move |c| {
                c.execute_batch(&sql)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap()
        }
    };
    refuse(true).await;
    s.post(vec![
        t_only(&s, "boot-1", 81, ms_prev(1), "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 82, ms_prev(2), "p-none", "fine.example", "allow", Value::Null, aid),
    ])
    .await;
    assert_eq!(part_rows(&s, t_prev, "transition_only", aid), 2);
    let bounds: i64 = s
        .scalar_core(&format!("SELECT count(*) FROM activation_query_bounds WHERE attempt_id = '{aid}'"))
        .await;
    assert_eq!(bounds, 0, "core.db recorded nothing");
    refuse(false).await;
    // Cap at 3 so the 2 uncounted rows in `t_prev` leave only 1 slot; send the follow-up batch into
    // a DIFFERENT hour (`t0`) with 2 new keys so admission can only enforce the cap if ingest
    // reconciles `t_prev`'s totals before admitting into `t0`.
    s.c.state.logs.set_transition_only_cap(3);
    let [start, end] = window_events("boot-1", 80, 85, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 83, ms(3), "p-none", "more.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 84, ms(4), "p-none", "over.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        1,
        "reconciled t_prev count (2) must leave only 1 slot in t0 at cap = 3"
    );
    let w_before = window_row(&s, aid).await;
    assert_eq!(
        w_before["transition_only"], 3,
        "subsequent transition-only ingest reconciles missed core.db counts immediately: {w_before}"
    );
    assert_eq!(
        w_before["not_kept"], 1,
        "2nd key in t0 must be dropped past reconciled cap = 3: {w_before}"
    );
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 3, "the partitions' totals: {w}");
    assert_eq!(w["not_kept"], 1, "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
}

/// #130/#144: When an unreadable historical partition makes startup/recovery reconciliation
/// incomplete, ingest holds transition-only admission at 0 room (never exceeding the per-window cap
/// and never stalling edge delivery with 503), keeps reconciliation dirty, and restores exact
/// remaining room on the first batch after the partition becomes readable again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incomplete_reconciliation_on_unreadable_partition_holds_cap_and_recovers() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let t_prev = t0 - jiff::SignedDuration::from_hours(1);
    let aid = "8888888888888889";
    let ms_prev = |n: i64| t_prev + jiff::SignedDuration::from_millis(n);
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);

    // 1. Commit 2 transition-only rows into `t_prev` while `core.db` refuses bounds updates.
    s.c.state
        .db
        .write({
            let sql = format!(
                "CREATE TRIGGER refuse_bounds_unreadable BEFORE INSERT ON activation_query_bounds
                 WHEN NEW.attempt_id = '{aid}'
                 BEGIN SELECT RAISE(ABORT, 'core.db refuses the counts'); END;"
            );
            move |c| {
                c.execute_batch(&sql)?;
                Ok::<_, anyhow::Error>(())
            }
        })
        .await
        .unwrap();
    s.post(vec![
        t_only(&s, "boot-1", 81, ms_prev(1), "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 82, ms_prev(2), "p-none", "fine.example", "allow", Value::Null, aid),
    ])
    .await;
    assert_eq!(part_rows(&s, t_prev, "transition_only", aid), 2);
    s.c.state
        .db
        .write(|c| {
            c.execute_batch("DROP TRIGGER refuse_bounds_unreadable")?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // 2. Make `t_prev`'s partition file temporarily unreadable while setting cap = 3.
    let store = s.c.state.logs.writer().store().clone();
    let h_prev = picket_core::logs::partition::hour_start(&t_prev);
    let db_path = store.path_for(&h_prev);
    let bak_dir = tempfile::tempdir().unwrap();
    let suffixes = ["", "-wal", "-shm"];
    for suf in suffixes {
        let src = std::path::PathBuf::from(format!("{}{suf}", db_path.display()));
        if src.exists() {
            let dst = bak_dir.path().join(format!("prev.db{suf}"));
            std::fs::rename(&src, &dst).unwrap();
        }
    }
    std::fs::write(&db_path, b"not-a-sqlite-database").unwrap();

    // Post a batch to `t0`: delivery must succeed (no 503 stall), but 0 transition-only rows may
    // be admitted for `aid` while `t_prev` is unreadable (`not_kept == 1`, `transition_only == 0`
    // in `t0`). Meanwhile an unrelated healthy attempt (`aid_other`) whose own partitions and
    // core.db counts are healthy must NOT be blocked from admitting transition-only evidence.
    s.c.state.logs.set_transition_only_cap(3);
    let aid_other = "8888888888888890";
    let [start_other, end_other] = window_events("boot-1", 180, 182, t0, aid_other, &obj_o, &obj_t);
    s.post(vec![
        start_other,
        t_only(
            &s,
            "boot-1",
            181,
            ms(2),
            "p-none",
            "healthy-window.example",
            "allow",
            Value::Null,
            aid_other,
        ),
        end_other,
    ])
    .await;
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid_other),
        1,
        "unrelated healthy window must keep admitting while another window's t_prev is unreadable"
    );

    let [start, end] = window_events("boot-1", 80, 86, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 83, ms(3), "p-none", "during-fault.example", "allow", Value::Null, aid),
    ])
    .await;
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        0,
        "incomplete reconciliation on unreadable partition must hold admission at 0 room"
    );
    let w_fault = window_row(&s, aid).await;
    assert_eq!(w_fault["transition_only"], 0, "{w_fault}");
    assert_eq!(w_fault["not_kept"], 1, "{w_fault}");

    // 3. Restore `t_prev`'s partition files and post 2 new keys into `t0`: automatic retry must
    // recover `t_prev`'s 2 kept keys, admit exactly 1 more key at cap = 3, and drop the 2nd.
    std::fs::remove_file(&db_path).unwrap();
    for suf in suffixes {
        let src = bak_dir.path().join(format!("prev.db{suf}"));
        if src.exists() {
            let dst = std::path::PathBuf::from(format!("{}{suf}", db_path.display()));
            std::fs::rename(&src, &dst).unwrap();
        }
    }
    s.post(vec![
        t_only(&s, "boot-1", 84, ms(4), "p-none", "recovered-keep.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 85, ms(5), "p-none", "recovered-drop.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        1,
        "after recovery, reconciled t_prev count (2) must leave exactly 1 slot in t0 at cap = 3"
    );
    let w_recovered = window_row(&s, aid).await;
    assert_eq!(w_recovered["transition_only"], 3, "{w_recovered}");
    assert_eq!(w_recovered["not_kept"], 2, "{w_recovered}");
}

/// #130/#144: When pre-epoch predecessor T22 is unreadable, a transition-only batch targeting
/// healthy T23 must NOT fail delivery with 503 during post-commit overlap checks: it commits the
/// key as `not_kept` on T23 (0 room -> strict cap), withholds unchecked authoritative totals, keeps
/// reconciliation dirty, lets unrelated healthy post-epoch windows admit normally, and recovers
/// exact overlap-aware counts and remaining room once T22 becomes readable again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_pre_epoch_predecessor_does_not_block_healthy_partition_or_exceed_cap() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let h22: Timestamp = "1969-12-31T22:00:00Z".parse().unwrap();
    let h23: Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    let t22_ts = |ms: i64| h22 + jiff::SignedDuration::from_millis(ms);
    let t23_ts = |ms: i64| h23 + jiff::SignedDuration::from_millis(ms);
    let aid_pre = "7777777777777771";
    let aid_post = "7777777777777772";
    let post_t0 = in_one_hour();
    let post_ms = |n: i64| post_t0 + jiff::SignedDuration::from_millis(n);

    // 1. Complete clean startup reconciliation on an empty store via a healthy post-epoch batch so
    //    we exercise runtime unreadable-predecessor isolation.
    s.c.state.logs.set_transition_only_cap(3);
    let [p_start, p_end] = window_events("boot-p", 10, 12, post_t0, aid_post, &obj_o, &obj_t);
    s.post(vec![
        p_start,
        t_only(&s, "boot-p", 11, post_ms(1), "p-none", "post1.example", "allow", Value::Null, aid_post),
    ])
    .await;
    assert_eq!(part_rows(&s, post_t0, "transition_only", aid_post), 1);

    // 2. Seed pre-epoch T22 with 2 durable kept transition-only rows for `aid_pre` (unmerged in
    //    core.db) and then make T22 unreadable on disk.
    let store = s.c.state.logs.writer().store().clone();
    {
        let p22 = store.open(&h22, true).unwrap().unwrap();
        for (seq, ts_t) in [(1i64, t22_ts(10)), (2i64, t22_ts(20))] {
            p22.conn
                .execute(
                    "INSERT INTO transition_only(edge_id, boot, seq, ts, profile, qname, qtype, rcode, decision, attempt_id)
                     VALUES (?1, 'boot-pre', ?2, ?3, 'p-none', 'pre.example', 'A', 'NOERROR', 'allow', ?4)",
                    rusqlite::params![s.edge.id, seq, picket_core::util::ts(&ts_t), aid_pre],
                )
                .unwrap();
            p22.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES (?1, 'boot-pre', ?2, ?3, 1)",
                    rusqlite::params![s.edge.id, seq, aid_pre],
                )
                .unwrap();
        }
        p22.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 2, 0)",
                rusqlite::params![s.edge.id, aid_pre],
            )
            .unwrap();
    }
    let p22_path = store.path_for(&h22);
    let bak = tempfile::tempdir().unwrap();
    let suffixes = ["", "-wal", "-shm"];
    for suf in suffixes {
        let src = std::path::PathBuf::from(format!("{}{suf}", p22_path.display()));
        if src.exists() {
            std::fs::rename(&src, bak.path().join(format!("t22.db{suf}"))).unwrap();
        }
    }
    std::fs::write(&p22_path, b"corrupt-t22-partition").unwrap();

    // 3. Deliver a transition-only batch targeting healthy T23 directly via `store_batch` (using a
    //    pre-epoch decode clock so T23 is inside the log window): must return Ok (NO 503 stall!),
    //    record key 3 as not_kept in T23 (0 kept), and withhold unchecked totals from core.db.
    let send_pre_batch = |records: Vec<Value>| {
        let now_pre = t23_ts(5_000);
        let log_window = s.c.state.settings().retention.query_logs.as_duration();
        let ctx = picket_core::logs::decode::Context {
            now: now_pre,
            oldest: picket_core::util::window_start(now_pre, log_window),
        };
        let body = records
            .into_iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let batch = picket_core::logs::decode::decode_lines(
            body.as_bytes(),
            &ctx,
            &picket_core::logs::decode::LIMITS,
        )
        .unwrap();
        let state = s.c.state.clone();
        let eid = s.edge.id.clone();
        let fp = s.edge.fingerprint.clone();
        async move { state.logs.store_batch(&state, &eid, &fp, batch).await }
    };

    let [pre_start, pre_end] = window_events("boot-pre", 1, 6, h23, aid_pre, &obj_o, &obj_t);
    let r_fault = send_pre_batch(vec![
        pre_start,
        t_only(&s, "boot-pre", 3, t23_ts(100), "p-none", "during-t22-fault.example", "allow", Value::Null, aid_pre),
    ])
    .await
    .expect("unreadable predecessor T22 must not return 503 for healthy T23 delivery");
    assert_eq!(r_fault.transition_only, 0, "0 room during T22 fault");
    assert_eq!(part_rows(&s, h23, "transition_only", aid_pre), 0);
    // T15: Confirm ingest withheld unchecked T23 totals from `core.db` while T22 is unreadable.
    let w_pre_fault = window_row(&s, aid_pre).await;
    assert_eq!(
        w_pre_fault["transition_only"], 0,
        "core.db must withhold unchecked transition_only during T22 fault: {w_pre_fault}"
    );
    assert_eq!(
        w_pre_fault["not_kept"], 0,
        "core.db must withhold unchecked not_kept during T22 fault: {w_pre_fault}"
    );
    // Retrying the same key while T22 is still unreadable must also succeed cleanly (no 503 loop).
    let r_retry = send_pre_batch(vec![
        t_only(&s, "boot-pre", 3, t23_ts(100), "p-none", "during-t22-fault.example", "allow", Value::Null, aid_pre),
    ])
    .await
    .expect("retry while T22 is unreadable must not 503");
    assert_eq!(r_retry.duplicates, 1);

    // 4. While T22 is still unreadable, unrelated post-epoch `aid_post` must keep admitting!
    s.post(vec![
        t_only(&s, "boot-p", 12, post_ms(2), "p-none", "post2.example", "allow", Value::Null, aid_post),
        p_end,
    ])
    .await;
    assert_eq!(
        part_rows(&s, post_t0, "transition_only", aid_post),
        2,
        "healthy post-epoch window must remain verifiable and admit while T22 is unreadable"
    );

    // 5. Restore T22 and send 2 new keys into T23: automatic reconciliation recovers T22's 2 kept
    //    keys + T23's durable not_kept key, admits exactly 1 more key at cap = 3, and drops the 2nd.
    std::fs::remove_file(&p22_path).unwrap();
    for suf in suffixes {
        let src = bak.path().join(format!("t22.db{suf}"));
        if src.exists() {
            let dst = std::path::PathBuf::from(format!("{}{suf}", p22_path.display()));
            std::fs::rename(&src, &dst).unwrap();
        }
    }
    let r_rec = send_pre_batch(vec![
        t_only(&s, "boot-pre", 4, t23_ts(200), "p-none", "rec-keep.example", "allow", Value::Null, aid_pre),
        t_only(&s, "boot-pre", 5, t23_ts(300), "p-none", "rec-drop.example", "allow", Value::Null, aid_pre),
        pre_end,
    ])
    .await
    .expect("post-recovery T23 delivery must succeed");
    assert_eq!(r_rec.transition_only, 1);
    assert_eq!(part_rows(&s, h23, "transition_only", aid_pre), 1);
    let w_pre = window_row(&s, aid_pre).await;
    assert_eq!(w_pre["transition_only"], 3, "T22 (2) + T23 (1) = 3: {w_pre}");
    assert_eq!(w_pre["not_kept"], 2, "seq 3 (during fault) + seq 5 (over cap) = 2: {w_pre}");
}

/// #32: once a final window's transition-only rows are set to go, its scan is never reset, so an
/// unexpected event that would reset it (a `start_from_disk` unstaged event naming it) can't
/// replay it without them and undo the alert it raised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_whose_records_went_keeps_its_verdicts() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let t0 = in_one_hour();
    let aid = "9999999999999999";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 90, 92, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(&s, "boot-1", 91, ms(4), "p-none", "ads.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["false_allows"], 1, "{w}");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 0, "dropped");

    s.post(vec![ev(
        "boot-1",
        93,
        ms(60),
        "activation_unstaged",
        json!({"reason": "start_from_disk", "attempt_id": aid, "previous_object": obj_o, "leftover_objects": [], "seq_start": 90}),
    )])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["checked_count"], 1, "not replayed from the start: {w}");
    assert_eq!(w["false_allows"], 1, "{w}");
    assert_eq!(alerts_of_kind(&s, "transition_false_allow").await.len(), 1);
}

/// #32: the check reads the partitions' transition-only totals for every hour it visits, so counts
/// core.db failed to record for an hour no later batch writes to come back with the window's check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transition_only_counts_of_an_hour_core_db_missed_come_back_with_the_check() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-none", "none").await;
    let h2 = in_one_hour();
    let h1 = h2 - jiff::SignedDuration::from_hours(1);
    let aid = "aaaaaaaaaaaa0001";
    let at = |t: Timestamp, n: i64| t + jiff::SignedDuration::from_millis(n);
    let trigger = |on: bool| {
        let sql = if on {
            format!(
                "CREATE TRIGGER refuse_bounds_ins BEFORE INSERT ON activation_query_bounds WHEN NEW.attempt_id = '{aid}'
                 BEGIN SELECT RAISE(ABORT, 'core.db refuses the counts'); END;
                 CREATE TRIGGER refuse_bounds_upd BEFORE UPDATE ON activation_query_bounds WHEN NEW.attempt_id = '{aid}'
                 BEGIN SELECT RAISE(ABORT, 'core.db refuses the counts'); END;"
            )
        } else {
            "DROP TRIGGER refuse_bounds_ins; DROP TRIGGER refuse_bounds_upd;".to_string()
        };
        let db = s.c.state.db.clone();
        async move {
            db.write(move |c| {
                c.execute_batch(&sql)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap()
        }
    };
    // Hour 2: stored and counted in core.db.
    s.post(vec![
        t_only(&s, "boot-1", 103, at(h2, 1), "p-none", "more.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 104, at(h2, 2), "p-none", "last.example", "allow", Value::Null, aid),
    ])
    .await;
    // Hour 1: stored, acked, but core.db counts nothing; no later transition-only batch runs
    // before the check.
    trigger(true).await;
    s.post(vec![
        t_only(&s, "boot-1", 101, at(h1, 1), "p-none", "ads.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 102, at(h1, 2), "p-none", "fine.example", "allow", Value::Null, aid),
    ])
    .await;
    trigger(false).await;
    assert_eq!(part_rows(&s, h1, "transition_only", aid), 2);
    // Events open and close the window without another transition-only batch: before the check,
    // core.db still holds hour 2's counts only.
    s.post(vec![
        ev("boot-1", 100, h1, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100})),
        ev("boot-1", 105, at(h2, 3), "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 105})),
    ])
    .await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 2, "before the check, hour 2 only: {w}");
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 4, "hour 1 reconciled by the check: {w}");
    assert_eq!(w["checked_count"], 4, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
}

/// #32: a window with false blocks keeps its blocked transition-only records when the rest go, so a
/// late predecessor's leftover revision can still re-read them to tell a mixed state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_with_false_blocks_keeps_its_blocked_records() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-fb",
        json!({"id": "p-fb", "name": "p-fb", "allow": ["allow-b"], "block": ["b1"], "query_log": "none"}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||fb2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;
    let t0 = in_one_hour();
    let aid = "bbbbbbbbbbbb0001";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 110, 113, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        // Both revisions let it through (allow-b): the edge's block is a false block.
        t_only(
            &s,
            "boot-1",
            111,
            ms(2),
            "p-fb",
            "ok.ads.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
            aid,
        ),
        t_only(&s, "boot-1", 112, ms(4), "p-fb", "fine.example", "allow", Value::Null, aid),
        end,
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1, "the blocked record stays");
    let kept: String = s.part(
        t0,
        &format!("SELECT qname FROM transition_only WHERE attempt_id = '{aid}'"),
    );
    assert_eq!(kept, "ok.ads.example");
}

/// 12. When a client's profile assignment changes between `O` and `T`, each endpoint replays the
/// query under the profile `O` or `T` actually selects for that client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_profile_change_replays_each_endpoint_under_its_own_profile() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-strict",
        json!({"id": "p-strict", "name": "p-strict", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-open",
        json!({"id": "p-open", "name": "p-open", "allow": ["allow-b"]}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "source_ips": ["192.0.2.10/32"], "profile": "p-strict"}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Move client `tablet` from `p-strict` to `p-open` in T.
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "source_ips": ["192.0.2.10/32"], "profile": "p-open"}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "cccccccccccccccc";
    let mut r_ok_allow = s.q("boot-1", 11, t0, "ads.example", "allow", Value::Null);
    r_ok_allow["profile"] = json!("p-open");
    r_ok_allow["selected"] = json!("client_range");
    r_ok_allow["attempt_id"] = json!(aid);

    let mut r_ok_block = s.q(
        "boot-1",
        12,
        t0,
        "ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
    );
    r_ok_block["profile"] = json!("p-strict");
    r_ok_block["selected"] = json!("client_range");
    r_ok_block["attempt_id"] = json!(aid);

    let mut r_false_block = s.q(
        "boot-1",
        13,
        t0,
        "ok.ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
    );
    r_false_block["profile"] = json!("p-strict");
    r_false_block["selected"] = json!("client_range");
    r_false_block["attempt_id"] = json!(aid);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        r_ok_allow,
        r_ok_block,
        r_false_block,
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 3, "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
}

/// 13. An open window whose `started_at` is older than `query_logs` retention stays intact and
/// pinned while still serving queries, accepts fresh queries, and keeps its revisions pinned for
/// a subsequent `after_degraded` attempt (Codex review finding 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_window_past_log_retention_stays_pinned_and_accepts_fresh_queries() {
    let s = Setup::new(None).await;
    s.c.state.clock.pin(true);
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-old",
        json!({"id": "p-old", "name": "p-old", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    save(&s.c, "f-allow", "||only-t1.example^\n||always-ok.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||always-ok.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-allow", "||always-ok.example^\n").await;
    let allow_t1 = build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||only-t1.example^\n||always-ok.example^\n||t1-tag.example^\n").await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let (obj_t1, cfg_t1) = publish_next(&s, &obj_o).await;

    save(&s.c, "f-allow", "||only-t1.example^\n||always-ok.example^\n||t2-tag.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let ancient = Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30);
    let ancient_s = picket_core::util::ts(&ancient);
    let aid_open = "d111111111111111";
    s.post(vec![
        ev("boot-1", 10, Timestamp::now() - jiff::SignedDuration::from_secs(30), "activation_started", json!({
            "attempt_id": aid_open,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10,
        })),
        ev("boot-1", 11, Timestamp::now() - jiff::SignedDuration::from_secs(30), "activation_failed", json!({
            "attempt_id": aid_open,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10,
            "seq_end": 11,
            "published": true,
            "stage": "fetch",
            "reason": "stuck revert",
        })),
    ])
    .await;
    s.drain().await;

    // Age the open window's started_at and all revision rows 30 days into the past, while
    // keeping a recent query (`last_query_at`) within retention (simulating a long-lived
    // degraded edge still serving traffic under `aid_open`; open windows with NO query activity
    // for longer than log retention time out so dropped close events cannot pin forever).
    let recent_q_ts = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    s.post(vec![q_with(
        &s,
        "boot-1",
        12,
        recent_q_ts,
        "p-old",
        "always-ok.example",
        "allow",
        Value::Null,
        Some(aid_open),
    )])
    .await;
    s.drain().await;

    let a2 = ancient_s.clone();
    let aid_copy = aid_open.to_string();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "UPDATE activation_windows SET started_at = ?1 WHERE attempt_id = ?2",
                params![a2, aid_copy],
            )?;
            c.execute("UPDATE edge_manifests SET published_at = ?1", [&a2])?;
            c.execute("UPDATE edge_configs SET published_at = ?1, last_used_at = ?1", [&a2])?;
            c.execute("UPDATE bundle_versions SET published_at = ?1, superseded_at = ?1, last_used_at = NULL", [&a2])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    run_hook(&s, &BundleRetention::of(&s.c.state)).await;

    // Open window and T1's revisions must still exist!
    let w = window_row(&s, aid_open).await;
    assert_eq!(w["status"], "open", "{w}");
    let t1_present: (i64, i64, i64, i64) = {
        let (mo, co, bh, ah) = (obj_t1.clone(), cfg_t1.clone(), b1_t1.clone(), allow_t1.clone());
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("SELECT count(*) FROM edge_manifests WHERE manifest_id = ?1", [mo], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM edge_configs WHERE config_id = ?1", [co], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM bundle_versions WHERE head_id = ?1", [bh], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM bundle_versions WHERE head_id = ?1", [ah], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(t1_present, (1, 1, 1, 1), "open window keeps T1 pinned past log retention");

    // Fresh query carrying the old open window's attempt_id still triggers replay and raises alert.
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(5);
    s.post(vec![q_with(
        &s,
        "boot-1",
        50,
        now,
        "p-old",
        "always-ok.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "always-ok.example", "kind": "subs", "stage": "query"}),
        Some(aid_open),
    )])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_open).await["false_blocks"], 1);
    assert_eq!(alerts_of_kind(&s, "transition_false_block").await.len(), 1);

    // Subsequent after_degraded attempt still inherits T1 as leftover and classifies mixed_state.
    let aid_next = "d222222222222222";
    s.post(vec![
        ev("boot-1", 60, now, "activation_started", json!({
            "attempt_id": aid_next,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 60,
            "mode": "after_degraded",
        })),
        q_with(&s, "boot-1", 61, now, "p-old", "only-t1.example", "block", json!({"step": 3, "bundle": "b1", "key": "only-t1.example", "kind": "subs", "stage": "query"}), Some(aid_next)),
        ev("boot-1", 62, now, "activation_completed", json!({
            "attempt_id": aid_next,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 60,
            "seq_end": 62,
        })),
    ])
    .await;
    s.drain().await;
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 2, "{fb:?}");
    let next_alert = fb.iter().find(|a| a.2["attempt_id"] == aid_next).unwrap();
    assert_eq!(next_alert.2["mixed_state"], true);
    assert_eq!(next_alert.2["leftover_revisions"], json!([obj_t1]));
}

/// 14. Reversed delivery of `activation_started` / `start_from_disk` events across batches never
/// closes a newer open window; instead the late predecessor is initialized as already superseded
/// at the newer window's `start_seq` (Codex review finding 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reversed_boundary_delivery_closes_older_predecessor_not_newer_window() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||rev1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;
    save(&s.c, "f-sec", "||ads.example^\n||rev2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(40);
    let t1 = t0 + jiff::SignedDuration::from_secs(5);
    let aid_new = "e200000000000000";
    let aid_old = "e100000000000000";
    let aid_disk = "e050000000000000";

    // Batch 1: newer after_degraded window at seq_start = 200 arrives first.
    s.post(vec![ev(
        "boot-1",
        200,
        t1,
        "activation_started",
        json!({
            "attempt_id": aid_new,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 200,
            "mode": "after_degraded",
        }),
    )])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_new).await["status"], "open");

    // Batch 2: late older predecessor at seq_start = 100 and start_from_disk at seq_start = 50.
    s.post(vec![
        ev(
            "boot-1",
            100,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_old,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 100,
            }),
        ),
        ev(
            "boot-1",
            50,
            t0,
            "activation_unstaged",
            json!({
                "reason": "start_from_disk",
                "attempt_id": aid_disk,
                "previous_object": obj_o,
                "leftover_objects": [obj_t1],
                "seq_start": 50,
            }),
        ),
    ])
    .await;
    s.drain().await;

    // Newer window (seq 200) MUST still be open with end_seq IS NULL and inherited T1 leftover!
    let w_new = window_row(&s, aid_new).await;
    assert_eq!(w_new["status"], "open", "late start must not close newer window: {w_new}");
    assert_eq!(w_new["leftover_objects"], json!([obj_t1]), "{w_new}");
    let new_end_seq: Option<i64> = s
        .c
        .state
        .db
        .read({
            let edge = s.edge.id.clone();
            move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT end_seq FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                    params![edge, aid_new],
                    |r| r.get(0),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(new_end_seq, None, "newer window end_seq must remain NULL");

    // Older predecessor (seq 100) was initialized as superseded at seq 200 and checked.
    let w_old = window_row(&s, aid_old).await;
    assert_eq!(w_old["status"], "checked", "{w_old}");
    assert_eq!(w_old["close_reason"], "superseded_start", "{w_old}");
    let old_end_seq: Option<i64> = s
        .c
        .state
        .db
        .read({
            let edge = s.edge.id.clone();
            move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT end_seq FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                    params![edge, aid_old],
                    |r| r.get(0),
                )?)
            }
        })
        .await
        .unwrap();
    assert_eq!(old_end_seq, Some(200));

    // Older start_from_disk (seq 50) was also superseded at seq 100 and checked.
    let w_disk = window_row(&s, aid_disk).await;
    assert_eq!(w_disk["status"], "checked", "{w_disk}");
    assert_eq!(w_disk["close_reason"], "superseded_start", "{w_disk}");
}

/// 15. Paginated window checking processes beyond `PAGE_LIMIT` records across multiple steps,
/// keeping the window `pending` (and pinned) until exhausted and catching a sole violation past
/// the first page (Codex review finding 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paginated_window_catches_sole_violation_past_first_page() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-page",
        json!({"id": "p-page", "name": "p-page", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||page2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let page_limit = picket_core::logs::transition_check::PAGE_LIMIT;
    let total = page_limit + 5;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f111111111111111";

    s.post(vec![ev(
        "boot-1",
        1,
        t0,
        "activation_started",
        json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1}),
    )])
    .await;

    // Post `total - 1` clean allows in chunks, then the SOLE false block as the very last record.
    let mut seq = 2u64;
    let mut batch = Vec::with_capacity(500);
    for _ in 0..(total - 1) {
        batch.push(q_with(&s, "boot-1", seq, t0, "p-page", "ok.ads.example", "allow", Value::Null, Some(aid)));
        seq += 1;
        if batch.len() == 500 {
            s.post(std::mem::take(&mut batch)).await;
        }
    }
    batch.push(q_with(
        &s,
        "boot-1",
        seq,
        t0,
        "p-page",
        "ok.ads.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"}),
        Some(aid),
    ));
    seq += 1;
    batch.push(ev(
        "boot-1",
        seq,
        t0,
        "activation_completed",
        json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1, "seq_end": seq}),
    ));
    s.post(batch).await;

    // Step 1 processes exactly PAGE_LIMIT records and leaves the window `pending` (pins still held!).
    picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    let w_mid = window_row(&s, aid).await;
    assert_eq!(w_mid["status"], "pending", "must stay pending after page 1: {w_mid}");
    assert_eq!(w_mid["checked_count"], i64::try_from(page_limit).unwrap(), "{w_mid}");
    assert_eq!(w_mid["false_blocks"], 0, "{w_mid}");

    // Drain finishes the remaining 5 records and catches the sole violation on page 2!
    s.drain().await;
    let w_end = window_row(&s, aid).await;
    assert_eq!(w_end["status"], "checked", "{w_end}");
    assert_eq!(w_end["checked_count"], i64::try_from(total).unwrap(), "{w_end}");
    assert_eq!(w_end["determined_count"], i64::try_from(total).unwrap(), "{w_end}");
    assert_eq!(w_end["false_blocks"], 1, "{w_end}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["checked"], i64::try_from(total).unwrap());
}

/// 16. When profile selection or `admitted_sources` depends on a device MAC that was hidden by a
/// logged client name, replay returns indeterminate rather than selecting the wrong profile and
/// raising false alerts; when the raw MAC IS logged, replay decides deterministically (Codex
/// review finding 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mac_based_admission_and_mac_reassignment_return_indeterminate_not_false_alerts() {
    let s = Setup::new(None).await;
    put_entity(
        &s.c,
        "profiles",
        "p-mac-strict",
        json!({
            "id": "p-mac-strict",
            "name": "p-mac-strict",
            "block": ["b1"],
            "admitted_sources": network(&s.c, "mac-01", &["aa:bb:cc:dd:ee:01"]).await
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-mac-open",
        json!({
            "id": "p-mac-open",
            "name": "p-mac-open"
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({
            "id": "tablet",
            "name": "tablet",
            "macs": ["aa:bb:cc:dd:ee:01"],
            "profile": "p-mac-strict"
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "range-dev",
        json!({
            "id": "range-dev",
            "name": "range-dev",
            "source_ips": ["192.0.2.55/32"],
            "profile": "p-mac-strict"
        }),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // T: move MAC aa:bb:cc:dd:ee:01 from tablet to kids (p-mac-open).
    put_entity(
        &s.c,
        "clients",
        "tablet",
        json!({"id": "tablet", "name": "tablet", "macs": ["aa:bb:cc:dd:ee:99"], "profile": "p-mac-strict"}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "kids",
        json!({"id": "kids", "name": "kids", "macs": ["aa:bb:cc:dd:ee:01"], "profile": "p-mac-open"}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f222222222222222";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"});

    // (a) Named client matched by MAC with raw-MAC admitted_sources: no raw MAC in record -> Indeterminate.
    let mut r_named_mac = s.q("boot-1", 11, t0, "ads.example", "block", b_reason.clone());
    r_named_mac["profile"] = json!("p-mac-strict");
    r_named_mac["selected"] = json!("client_mac");
    r_named_mac["device"] = json!("tablet");
    r_named_mac["attempt_id"] = json!(aid);

    // (b) Range-matched client whose profile admits only a raw MAC: no raw MAC in record -> Indeterminate.
    let mut r_range_mac_admit = s.q("boot-1", 12, t0, "ads.example", "block", b_reason.clone());
    r_range_mac_admit["source_addr"] = json!("192.0.2.55");
    r_range_mac_admit["profile"] = json!("p-mac-strict");
    r_range_mac_admit["selected"] = json!("client_range");
    r_range_mac_admit["device"] = json!("range-dev");
    r_range_mac_admit["attempt_id"] = json!(aid);

    // (c) Raw MAC present in record: O selects p-mac-strict (Block), T selects p-mac-open (Allow) -> Equal!
    let mut r_raw_mac = s.q("boot-1", 13, t0, "ads.example", "block", b_reason);
    r_raw_mac["profile"] = json!("p-mac-strict");
    r_raw_mac["selected"] = json!("client_mac");
    r_raw_mac["device"] = json!("aa:bb:cc:dd:ee:01");
    r_raw_mac["attempt_id"] = json!(aid);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        r_named_mac,
        r_range_mac_admit,
        r_raw_mac,
        ev("boot-1", 14, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 14})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["determined_count"], 1, "raw-MAC record is determined: {w}");
    assert_eq!(w["indeterminate_count"], 2, "named-MAC records are indeterminate: {w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 17. Non-IP DNS rewrites (TXT) and SVCB/HTTPS parameter rewrites are compared byte-for-byte
/// canonically against complete wire responses (`response`), catching unexpected rewrite contents
/// as `transition_false_allow`, and returning `Indeterminate` when wire evidence is absent (Codex
/// review finding 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_ip_and_svcb_rewrite_contents_compared_against_wire_and_indeterminate_without_wire() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::{NULL, TXT};
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let build_txt_wire = |name: &str, text: &str| -> String {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii(name).unwrap();
        msg.add_query(Query::query(qn.clone(), RecordType::TXT));
        msg.add_answer(Record::from_rdata(
            qn,
            60,
            RData::TXT(TXT::try_new(std::iter::once(text.as_bytes())).unwrap()),
        ));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };
    let build_https_wire = |name: &str, prio: u16, target: &str, params: &[(&str, &str)]| -> String {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let qn = Name::from_ascii(name).unwrap();
        msg.add_query(Query::query(qn.clone(), RecordType::HTTPS));
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let raw = picket_wire::svcb::rewrite_rdata(prio, target, &owned).unwrap();
        msg.add_answer(Record::from_rdata(
            qn,
            60,
            RData::Unknown {
                code: RecordType::HTTPS,
                rdata: NULL::with(raw),
            },
        ));
        base64::engine::general_purpose::STANDARD.encode(msg.to_vec().unwrap())
    };

    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||txt.example^$dnsrewrite=NOERROR;TXT;old\n||svc.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h2\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||txt.example^$dnsrewrite=NOERROR;TXT;new\n||svc.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f333333333333333";
    let rw_reason = |k: &str| json!({"step": 3, "bundle": "b1", "key": k, "kind": "subs", "stage": "query"});

    let mut txt_bad = q_with(&s, "boot-1", 11, t0, "p1", "txt.example", "rewrite", rw_reason("txt.example"), Some(aid));
    txt_bad["qtype"] = json!("TXT");
    txt_bad["response"] = json!(build_txt_wire("txt.example.", "unexpected"));

    let mut txt_ok = q_with(&s, "boot-1", 12, t0, "p1", "txt.example", "rewrite", rw_reason("txt.example"), Some(aid));
    txt_ok["qtype"] = json!("TXT");
    txt_ok["response"] = json!(build_txt_wire("txt.example.", "new"));

    let mut txt_nowire = q_with(&s, "boot-1", 13, t0, "p1", "txt.example", "rewrite", rw_reason("txt.example"), Some(aid));
    txt_nowire["qtype"] = json!("TXT");

    let mut svc_bad = q_with(&s, "boot-1", 14, t0, "p1", "svc.example", "rewrite", rw_reason("svc.example"), Some(aid));
    svc_bad["qtype"] = json!("HTTPS");
    svc_bad["response"] = json!(build_https_wire("svc.example.", 1, ".", &[("alpn", "h2,h3")]));

    let mut svc_ok = q_with(&s, "boot-1", 15, t0, "p1", "svc.example", "rewrite", rw_reason("svc.example"), Some(aid));
    svc_ok["qtype"] = json!("HTTPS");
    svc_ok["response"] = json!(build_https_wire("svc.example.", 1, ".", &[("alpn", "h3")]));

    let mut svc_nowire = q_with(&s, "boot-1", 16, t0, "p1", "svc.example", "rewrite", rw_reason("svc.example"), Some(aid));
    svc_nowire["qtype"] = json!("HTTPS");

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        txt_bad,
        txt_ok,
        txt_nowire,
        svc_bad,
        svc_ok,
        svc_nowire,
        ev("boot-1", 17, t0, "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 17})),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 6, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["indeterminate_count"], 2, "wire-less non-IP rewrites are indeterminate: {w}");
    assert_eq!(w["false_allows"], 2, "bad TXT and bad HTTPS params caught: {w}");

    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let ev_view = evidence_of(&s, fa[0].0).await;
    let items = ev_view["items"].as_array().unwrap();
    let mut bad_names: Vec<&str> = items.iter().map(|i| i["qname"].as_str().unwrap()).collect();
    bad_names.sort_unstable();
    assert_eq!(bad_names, vec!["svc.example", "txt.example"]);
    let mut bad_seqs: Vec<i64> = items.iter().map(|i| i["seq"].as_i64().unwrap()).collect();
    bad_seqs.sort_unstable();
    assert_eq!(bad_seqs, vec![11, 14], "{ev_view}");
}

/// 18. Repeated rechecks from late clean queries do not recount evicted/uncopied evidence records,
/// do not increment alert occurrences, and do not reopen a manually resolved alert; a genuine
/// late violation increments counts by exactly 1 (Codex review finding 6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_rechecks_do_not_recount_evicted_evidence_or_reopen_resolved_alerts() {
    let s = Setup::new(Some(json!({"alerts": {"evidence_per_alert": 10}}))).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||ok.ads.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-idem",
        json!({"id": "p-idem", "name": "p-idem", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||idem2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f444444444444444";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"});

    // 12 initial false blocks (with evidence_per_alert = 10, 2 copies are evicted by the cap).
    let mut initial = vec![ev(
        "boot-1",
        10,
        t0,
        "activation_started",
        json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10}),
    )];
    for i in 1_u64..=12 {
        initial.push(q_with(
            &s,
            "boot-1",
            10 + i,
            t0 + jiff::SignedDuration::from_millis(i64::try_from(i).unwrap() * 5),
            "p-idem",
            "ok.ads.example",
            "block",
            b_reason.clone(),
            Some(aid),
        ));
    }
    initial.push(ev(
        "boot-1",
        23,
        t0 + jiff::SignedDuration::from_millis(100),
        "activation_completed",
        json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 23}),
    ));
    s.post(initial).await;
    s.drain().await;

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1);
    let alert_id = fb[0].0;
    let ev1 = evidence_of(&s, alert_id).await;
    assert_eq!(ev1["counts"]["client"]["tablet"], 12, "{ev1}");
    assert_eq!(ev1["items"].as_array().unwrap().len(), 10, "capped to 10 copies");

    // Resolve the alert by hand.
    let resp = common::bundles::ui(
        &s.c,
        reqwest::Method::POST,
        &format!("/alerts/{alert_id}/resolve"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);

    // Late CLEAN query arrives for the same attempt_id.
    s.post(vec![q_with(
        &s,
        "boot-1",
        24,
        t0 + jiff::SignedDuration::from_millis(115),
        "p-idem",
        "ok.ads.example",
        "allow",
        Value::Null,
        Some(aid),
    )])
    .await;
    s.drain().await;

    let (state_after_clean, count_after_clean, details_s): (String, i64, String) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT state, count, details_json FROM alerts WHERE id = ?1",
                [alert_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(state_after_clean, "resolved", "late clean query must not reopen resolved alert");
    assert_eq!(count_after_clean, 12, "late clean query must not increment alert occurrences");
    let details_after_clean: Value = serde_json::from_str(&details_s).unwrap();
    assert_eq!(details_after_clean["checked"], 13, "{details_after_clean}");
    let ev2 = evidence_of(&s, alert_id).await;
    assert_eq!(
        ev2["counts"]["client"]["tablet"], 12,
        "evicted evidence record must not be recounted on recheck: {ev2}"
    );

    // Genuine late FALSE BLOCK arrives: reopens alert and increments count & evidence by exactly 1.
    s.post(vec![q_with(
        &s,
        "boot-1",
        25,
        t0 + jiff::SignedDuration::from_millis(120),
        "p-idem",
        "ok.ads.example",
        "block",
        b_reason,
        Some(aid),
    )])
    .await;
    s.drain().await;

    let (state_after_fb, count_after_fb): (String, i64) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT state, count FROM alerts WHERE id = ?1",
                [alert_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(state_after_fb, "open");
    assert_eq!(count_after_fb, 13);
    let ev3 = evidence_of(&s, alert_id).await;
    assert_eq!(ev3["counts"]["client"]["tablet"], 13, "{ev3}");
}

/// 19. Retrying a batch whose late query was already committed to its log partition (e.g., after a
/// crash or failed `core.db` write before `batch_effects_in`) still re-dirties the attempt window
/// so the persisted query is replayed, while further duplicate retries remain idempotent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retrying_already_persisted_late_query_re_dirties_and_replays_window() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||extra-retry.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "f555555555555555";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "ads.example", "kind": "subs", "stage": "query"});

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10})),
        q_with(&s, "boot-1", 11, t0, "p1", "ads.example", "block", b_reason, Some(aid)),
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(10), "activation_completed", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12})),
    ])
    .await;
    s.drain().await;

    let w1 = window_row(&s, aid).await;
    assert_eq!(w1["status"], "checked", "{w1}");
    assert_eq!(w1["checked_count"], 1, "{w1}");
    assert_eq!(w1["false_allows"], 0, "{w1}");

    // Simulate a late false-allow query committing to its log partition while core crashes before
    // `core.db`'s `batch_effects_in` marks the window dirty (background analysis is paused).
    let late_q = q_with(
        &s,
        "boot-1",
        13,
        t0 + jiff::SignedDuration::from_millis(20),
        "p1",
        "ads.example",
        "allow",
        Value::Null,
        Some(aid),
    );
    s.post(vec![late_q.clone()]).await;
    let edge_id = s.edge.id.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "UPDATE activation_windows SET status = 'checked', dirty = 0 WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge_id, aid],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.drain().await;
    assert_eq!(window_row(&s, aid).await["false_allows"], 0);

    // Edge retries the same batch: the log partition reports `late_q` as a duplicate, yet ingest
    // must still re-dirty `aid` so transition replay evaluates the unread persisted row.
    s.post(vec![late_q.clone()]).await;
    s.drain().await;

    let w2 = window_row(&s, aid).await;
    assert_eq!(w2["status"], "checked", "{w2}");
    assert_eq!(w2["checked_count"], 2, "{w2}");
    assert_eq!(w2["false_allows"], 1, "{w2}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let alert_id = fa[0].0;

    // Resolve the alert and resend the already-evaluated batch again: cursor idempotency keeps the
    // alert resolved and counts unchanged.
    let resp = common::bundles::ui(
        &s.c,
        reqwest::Method::POST,
        &format!("/alerts/{alert_id}/resolve"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);

    s.post(vec![late_q]).await;
    s.drain().await;

    let w3 = window_row(&s, aid).await;
    assert_eq!(w3["status"], "checked", "{w3}");
    assert_eq!(w3["checked_count"], 2, "{w3}");
    assert_eq!(w3["false_allows"], 1, "{w3}");
    let (state, count): (String, i64) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT state, count FROM alerts WHERE id = ?1",
                [alert_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(state, "resolved");
    assert_eq!(count, 1);
}

/// 20. When an out-of-order failed predecessor arrives AFTER an `after_degraded` window has
/// already been checked and raised a `transition_false_block` alert, the already-evaluated false
/// blocks are reclassified against the newly discovered leftover revision and the window + alert
/// update to mixed-state without recounting occurrences, recounting evidence, or reopening a
/// resolved alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_predecessor_after_degraded_reclassifies_already_checked_false_blocks_without_recounting() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-reclass",
        json!({"id": "p-reclass", "name": "p-reclass", "allow": ["allow-b"], "block": ["b1"]}),
    )
    .await;

    // O: `leftover-only.example` is explicitly allowed at step 2 (ladder stop -> Allow).
    save(&s.c, "f-allow", "||leftover-only.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(&s.c, "f-sec", "||ads.example^\n||leftover-only.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T1: removes the allow so `leftover-only.example` is blocked by `b1`.
    save(&s.c, "f-allow", "||other.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;

    // T2: restores the step-2 allow for `leftover-only.example` (plus an extra block rule).
    save(&s.c, "f-allow", "||leftover-only.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||leftover-only.example^\n||final-only.example^\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_pred = "f666666666666661";
    let aid_next = "f666666666666662";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "leftover-only.example", "kind": "subs", "stage": "query"});

    // Deliver the newer `after_degraded` window FIRST (before predecessor `aid_pred` arrives).
    s.post(vec![
        ev("boot-1", 20, t0 + jiff::SignedDuration::from_millis(20), "activation_started", json!({
            "attempt_id": aid_next,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "mode": "after_degraded"
        })),
        q_with(&s, "boot-1", 21, t0 + jiff::SignedDuration::from_millis(25), "p-reclass", "leftover-only.example", "block", b_reason.clone(), Some(aid_next)),
        q_with(&s, "boot-1", 22, t0 + jiff::SignedDuration::from_millis(30), "p-reclass", "leftover-only.example", "block", b_reason, Some(aid_next)),
        ev("boot-1", 23, t0 + jiff::SignedDuration::from_millis(35), "activation_completed", json!({
            "attempt_id": aid_next,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "seq_end": 23
        })),
    ])
    .await;
    s.drain().await;

    let w_before = window_row(&s, aid_next).await;
    assert_eq!(w_before["status"], "checked", "{w_before}");
    assert_eq!(w_before["checked_count"], 2, "{w_before}");
    assert_eq!(w_before["false_blocks"], 2, "{w_before}");

    let fb_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_before.len(), 1, "{fb_before:?}");
    let alert_id = fb_before[0].0;
    assert_eq!(fb_before[0].2["mixed_state"], false, "{:?}", fb_before[0].2);
    assert_eq!(fb_before[0].2["leftover_revisions"], json!([]), "{:?}", fb_before[0].2);
    assert_eq!(evidence_of(&s, alert_id).await["counts"]["client"]["tablet"], 2);

    // Resolve the alert before the late predecessor arrives.
    let resp = common::bundles::ui(
        &s.c,
        reqwest::Method::POST,
        &format!("/alerts/{alert_id}/resolve"),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);

    // Now the out-of-order predecessor `aid_pred` (target T1) arrives.
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid_pred,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10
        })),
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(5), "activation_failed", json!({
            "attempt_id": aid_pred,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10,
            "seq_end": 12,
            "published": true
        })),
    ])
    .await;
    s.drain().await;

    // `aid_next` must now be classified as mixed-state with T1, without recounting or reopening.
    let w_after = window_row(&s, aid_next).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(w_after["checked_count"], 2, "{w_after}");
    assert_eq!(w_after["false_blocks"], 2, "{w_after}");
    let edge_id = s.edge.id.clone();
    let (mixed_flag, mixed_revs_s, lcur): (i64, String, Option<String>) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT mixed_state, mixed_state_revisions_json, leftover_cursor_json
                 FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                params![edge_id, aid_next],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(mixed_flag, 1);
    assert_eq!(serde_json::from_str::<Value>(&mixed_revs_s).unwrap(), json!([obj_t1]));
    assert!(lcur.is_none(), "reclassification cursor cleared once finished");

    let (alert_state, alert_count, alert_title, alert_details_s): (String, i64, String, String) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT state, count, title, details_json FROM alerts WHERE id = ?1",
                [alert_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(alert_state, "resolved", "reclassification must not reopen resolved alert");
    assert_eq!(alert_count, 2, "reclassification must not increment alert count");
    assert!(alert_title.contains("mixed-state"), "{alert_title}");
    assert!(alert_title.contains(&short(&obj_t1)), "{alert_title}");
    let alert_details: Value = serde_json::from_str(&alert_details_s).unwrap();
    assert_eq!(alert_details["mixed_state"], true, "{alert_details}");
    assert_eq!(alert_details["leftover_revisions"], json!([obj_t1]), "{alert_details}");
    assert_eq!(evidence_of(&s, alert_id).await["counts"]["client"]["tablet"], 2);
}

/// 21. An `after_degraded` attempt that fails BEFORE its first publication (`published = false`)
/// stays open (recording `close_reason = "failed_before_publish"`) so inherited leftover revisions
/// stay pinned through retention and propagate to the next `after_degraded` retry without
/// promoting the unpublished target into leftovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_degraded_failed_before_publish_stays_open_pins_leftovers_and_passes_them_to_next_retry() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||t1-leftover.example^\n").await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let (obj_t1, cfg_t1) = publish_next(&s, &obj_o).await;

    save(&s.c, "f-sec", "||ads.example^\n||t2-unpub.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    save(&s.c, "f-sec", "||ads.example^\n||t3-final.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t3, _) = publish_next(&s, &obj_t2).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid1 = "f777777777777771";
    let aid2 = "f777777777777772";
    let aid3 = "f777777777777773";

    // A1 (O -> T1) fails after publishing -> stays open pinning T1.
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
        })),
        ev("boot-1", 11, t0 + jiff::SignedDuration::from_millis(5), "activation_failed", json!({
            "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1,
            "seq_start": 10, "seq_end": 11, "published": true
        })),
    ])
    .await;
    s.drain().await;

    // A2 (after_degraded, O -> T2) supersedes A1 and inherits [T1], then fails BEFORE publishing.
    s.post(vec![
        ev("boot-1", 20, t0 + jiff::SignedDuration::from_millis(10), "activation_started", json!({
            "attempt_id": aid2, "previous_object": obj_o, "target_object": obj_t2,
            "seq_start": 20, "mode": "after_degraded"
        })),
        ev("boot-1", 21, t0 + jiff::SignedDuration::from_millis(15), "activation_failed", json!({
            "attempt_id": aid2, "previous_object": obj_o, "target_object": obj_t2,
            "seq_start": 20, "seq_end": 21, "published": false
        })),
    ])
    .await;
    s.drain().await;

    assert_eq!(window_row(&s, aid1).await["status"], "checked");
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w2["status"], "open", "after_degraded failed_before_publish must stay open: {w2}");
    assert_eq!(w2["close_reason"], "failed_before_publish", "{w2}");
    assert_eq!(w2["leftover_objects"], json!([obj_t1]), "{w2}");

    // Age manifests/configs/bundles past retention and run retention hooks: T1 must stay pinned!
    let ancient = ts(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 60));
    let a2 = ancient.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("UPDATE edge_manifests SET published_at = ?1", [&a2])?;
            c.execute("UPDATE edge_configs SET published_at = ?1, last_used_at = ?1", [&a2])?;
            c.execute("UPDATE bundle_versions SET published_at = ?1, superseded_at = ?1, last_used_at = NULL", [&a2])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    run_hook(&s, &BundleRetention::of(&s.c.state)).await;

    let t1_present: (i64, i64, i64) = {
        let (mo, co, bh) = (obj_t1.clone(), cfg_t1.clone(), b1_t1.clone());
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>((
                    c.query_row("SELECT count(*) FROM edge_manifests WHERE manifest_id = ?1", [mo], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM edge_configs WHERE config_id = ?1", [co], |r| r.get(0))?,
                    c.query_row("SELECT count(*) FROM bundle_versions WHERE head_id = ?1", [bh], |r| r.get(0))?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(t1_present, (1, 1, 1), "T1 must remain pinned by open A2");

    // Next after_degraded retry A3 (without explicit leftover_objects) inherits [T1] ONLY
    // (not unpublished T2!) and closes A2.
    s.post(vec![
        ev("boot-1", 30, t0 + jiff::SignedDuration::from_millis(20), "activation_started", json!({
            "attempt_id": aid3, "previous_object": obj_o, "target_object": obj_t3,
            "seq_start": 30, "mode": "after_degraded"
        })),
        ev("boot-1", 31, t0 + jiff::SignedDuration::from_millis(25), "activation_completed", json!({
            "attempt_id": aid3, "previous_object": obj_o, "target_object": obj_t3,
            "seq_start": 30, "seq_end": 31
        })),
    ])
    .await;
    s.drain().await;

    assert_eq!(window_row(&s, aid2).await["status"], "checked");
    let w3 = window_row(&s, aid3).await;
    assert_eq!(w3["status"], "checked", "{w3}");
    assert_eq!(
        w3["leftover_objects"],
        json!([obj_t1]),
        "A3 inherits T1 and omits unpublished T2: {w3}"
    );
}

/// 22. A truncated CNAME rewrite (`tc = true`, `response = None`, `answer_id` pointing to the
/// target's upstream A response) must NOT fall back to `answer_wire` and raise a false
/// `transition_false_allow`; it falls back to `r.cname.first()`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_cname_rewrite_ignores_upstream_answer_wire_and_matches_cname_preview() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-sec",
        "||alias.example^$dnsrewrite=NOERROR;CNAME;target.example\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(
        &s.c,
        "f-sec",
        "||alias.example^$dnsrewrite=NOERROR;CNAME;target.example\n||other-cn.example^\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    // Upstream answer for `target.example` (contains only an A record, no CNAME RR).
    let up_wire = common::logs::answer_wire("target.example", &[], &[[198, 51, 100, 42]]);
    let (ans_id, ans_rec) = common::logs::answer_record("boot-1", 9, t0, &up_wire);

    let aid = "f888888888888888";
    let rw_reason = json!({"step": 3, "bundle": "b1", "key": "alias.example", "kind": "subs", "stage": "query"});

    let mut q = q_with(&s, "boot-1", 11, t0, "p1", "alias.example", "rewrite", rw_reason, Some(aid));
    q["tc"] = json!(true);
    q["answer_id"] = json!(ans_id);
    q["cname"] = json!(["target.example"]);
    q["answers"] = json!(["198.51.100.42"]);

    s.post(vec![
        ans_rec,
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10
        })),
        q,
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(10), "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 1, "{w}");
    assert_eq!(w["determined_count"], 1, "{w}");
    assert_eq!(w["false_allows"], 0, "truncated CNAME rewrite must match via r.cname: {w}");
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 23. Removing/moving a client between O and T must not leak `r.device` into `$client` rules
/// under T, and a MAC-configured client without a `profile` must still produce `Indeterminate`
/// on `listener_endpoint` queries when `r.device` hides the raw MAC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_client_does_not_leak_device_name_and_mac_only_client_without_profile_is_indeterminate() {
    use base64::Engine as _;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    let s = Setup::new(None).await;
    put_entity(
        &s.c,
        "clients",
        "kids-tablet",
        json!({
            "id": "kids-tablet",
            "name": "kids-tablet",
            "source_ips": ["192.0.2.88/32"],
            "profile": "p1"
        }),
    )
    .await;
    save(&s.c, "f-sec", "||scoped.example^$client=kids-tablet\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T: move kids-tablet off 192.0.2.88 so 192.0.2.88 no longer matches client `kids-tablet`.
    put_entity(
        &s.c,
        "clients",
        "kids-tablet",
        json!({
            "id": "kids-tablet",
            "name": "kids-tablet",
            "source_ips": ["192.0.2.99/32"],
            "profile": "p1"
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let mut ans_msg = Message::new(1, MessageType::Response, OpCode::Query);
    let qn = Name::from_ascii("scoped.example.").unwrap();
    ans_msg.add_query(Query::query(qn.clone(), RecordType::A));
    ans_msg.add_answer(Record::from_rdata(qn, 60, RData::A(A::new(198, 51, 100, 1))));
    let ans_wire = base64::engine::general_purpose::STANDARD.encode(ans_msg.to_vec().unwrap());

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_a = "f999999999999991";
    let mut q_removed = q_with(&s, "boot-1", 11, t0, "p1", "scoped.example", "allow", Value::Null, Some(aid_a));
    q_removed["source_addr"] = json!("192.0.2.88");
    q_removed["device"] = json!("kids-tablet");
    q_removed["answers"] = json!(["198.51.100.1"]);
    q_removed["response"] = json!(ans_wire);

    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10
        })),
        q_removed,
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(5), "activation_completed", json!({
            "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 10, "seq_end": 12
        })),
    ])
    .await;
    s.drain().await;

    let wa = window_row(&s, aid_a).await;
    assert_eq!(wa["status"], "checked", "{wa}");
    assert_eq!(wa["determined_count"], 1, "{wa}");
    assert_eq!(wa["false_allows"], 0, "T must not leak r.device into $client rules: {wa}");
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());

    // Part B: MAC-configured client with NO `profile` on `listener_endpoint` with a named device
    // (hiding raw MAC) must return Indeterminate rather than raising a false alert.
    put_entity(
        &s.c,
        "clients",
        "mac-tag-only",
        json!({
            "id": "mac-tag-only",
            "name": "mac-tag-only",
            "macs": ["aa:bb:cc:dd:ee:44"]
        }),
    )
    .await;
    save(&s.c, "f-sec", "||mac-scoped.example^$client=mac-tag-only\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_m1, _) = publish_next(&s, &obj_t).await;
    save(&s.c, "f-sec", "||mac-scoped.example^$client=mac-tag-only\n||mac-extra.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_m2, _) = publish_next(&s, &obj_m1).await;

    let aid_b = "f999999999999992";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "mac-scoped.example", "kind": "subs", "stage": "query"});
    let mut q_mac_ep = q_with(&s, "boot-1", 21, t0 + jiff::SignedDuration::from_millis(10), "p1", "mac-scoped.example", "block", b_reason, Some(aid_b));
    q_mac_ep["selected"] = json!("listener_endpoint");
    q_mac_ep["device"] = json!("mac-tag-only");

    s.post(vec![
        ev("boot-1", 20, t0 + jiff::SignedDuration::from_millis(10), "activation_started", json!({
            "attempt_id": aid_b, "previous_object": obj_m1, "target_object": obj_m2, "seq_start": 20
        })),
        q_mac_ep,
        ev("boot-1", 22, t0 + jiff::SignedDuration::from_millis(15), "activation_completed", json!({
            "attempt_id": aid_b, "previous_object": obj_m1, "target_object": obj_m2, "seq_start": 20, "seq_end": 22
        })),
    ])
    .await;
    s.drain().await;

    let wb = window_row(&s, aid_b).await;
    assert_eq!(wb["status"], "checked", "{wb}");
    assert_eq!(wb["indeterminate_count"], 1, "MAC-only client without profile must be indeterminate: {wb}");
    assert_eq!(wb["false_blocks"], 0, "{wb}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
}

/// 24. Out-of-order `activation_started` resets an already-scanned window when `previous_object`
/// arrives late (replacing the `Allow` placeholder with `O`), and merges incoming
/// `leftover_objects` with leftovers already propagated onto the row instead of dropping them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_order_start_merges_leftovers_and_resets_scan_when_prev_object_arrives_late() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||ooo-t1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;
    save(&s.c, "f-sec", "||ads.example^\n||ooo-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;
    save(&s.c, "f-sec", "||ads.example^\n||ooo-t3.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t3, _) = publish_next(&s, &obj_t2).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_reset = "faaaaaaaaaaaaaa1";

    // Part A: `activation_completed` arrives WITHOUT `previous_object` and is checked first.
    // Because `prev_object_id` is NULL (placeholder Allow), allowing `ads.example` looks Equal.
    s.post(vec![
        q_with(&s, "boot-1", 11, t0, "p1", "ads.example", "allow", Value::Null, Some(aid_reset)),
        ev("boot-1", 12, t0 + jiff::SignedDuration::from_millis(5), "activation_completed", json!({
            "attempt_id": aid_reset, "target_object": obj_t1, "seq_start": 10, "seq_end": 12
        })),
    ])
    .await;
    s.drain().await;

    let w_before = window_row(&s, aid_reset).await;
    assert_eq!(w_before["status"], "checked", "{w_before}");
    assert_eq!(w_before["checked_count"], 1, "{w_before}");
    assert_eq!(w_before["false_allows"], 0, "{w_before}");
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());

    // Late `activation_started` arrives WITH `previous_object = O` (which also blocks ads.example):
    // scan resets and catches the false allow without double-counting checked records.
    s.post(vec![ev("boot-1", 10, t0, "activation_started", json!({
        "attempt_id": aid_reset, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
    }))])
    .await;
    s.drain().await;

    let w_after = window_row(&s, aid_reset).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(w_after["checked_count"], 1, "reset avoids double-counting: {w_after}");
    assert_eq!(w_after["false_allows"], 1, "re-evaluation against (O, T1) catches false allow: {w_after}");
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");

    // Part B: merging leftovers on conflict — an `after_degraded` window already holds `T1`
    // (propagated from predecessor) when a second/late `activation_started` arrives carrying `T2`.
    let aid_pred = "faaaaaaaaaaaaaa2";
    let aid_merge = "faaaaaaaaaaaaaa3";
    s.post(vec![
        ev("boot-1", 30, t0 + jiff::SignedDuration::from_millis(20), "activation_started", json!({
            "attempt_id": aid_merge,
            "previous_object": obj_o,
            "target_object": obj_t3,
            "seq_start": 30,
            "mode": "after_degraded"
        })),
        ev("boot-1", 20, t0 + jiff::SignedDuration::from_millis(10), "activation_started", json!({
            "attempt_id": aid_pred,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 20
        })),
        // Duplicate/late start carrying additional leftover T2 must merge into [T1, T2].
        ev("boot-1", 31, t0 + jiff::SignedDuration::from_millis(25), "activation_started", json!({
            "attempt_id": aid_merge,
            "previous_object": obj_o,
            "target_object": obj_t3,
            "seq_start": 30,
            "mode": "after_degraded",
            "leftover_objects": [obj_t2]
        })),
    ])
    .await;
    s.drain().await;

    let wm = window_row(&s, aid_merge).await;
    let mut got: Vec<String> = serde_json::from_value(wm["leftover_objects"].clone()).unwrap();
    got.sort();
    let mut expected = vec![obj_t1, obj_t2];
    expected.sort();
    assert_eq!(got, expected, "existing and incoming leftovers must be merged: {wm}");

    // Part C: disproved false-block alert + evidence cleanup on scan reset.
    // O_blk blocks `only-prev.example`; T_allow explicitly allows it at step 2.
    manual_feed(&s.c, "f-allow-c", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow-c", "||other-c.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-c",
        json!({"id": "allow-c", "name": "allow-c", "purpose": "allow", "feeds": [{"feed": "f-allow-c"}]}),
    )
    .await;
    build(&s.c, "allow-c").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-reconcile",
        json!({"id": "p-reconcile", "name": "p-reconcile", "allow": ["allow-c"], "block": ["b1"]}),
    )
    .await;
    save(&s.c, "f-sec", "||ads.example^\n||only-prev.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o_blk, _) = publish_next(&s, &obj_t3).await;

    save(&s.c, "f-allow-c", "||only-prev.example^\n").await;
    build(&s.c, "allow-c").await.unwrap();
    let (obj_t_allow, _) = publish_next(&s, &obj_o_blk).await;

    let aid_disproved = "faaaaaaaaaaaaaa4";
    let b_reason = json!({"step": 3, "bundle": "b1", "key": "only-prev.example", "kind": "subs", "stage": "query"});
    // `activation_completed` arrives WITHOUT `previous_object`: both placeholder O (Allow) and
    // T_allow (Allow) allow `only-prev.example`, so blocking it raises `transition_false_block`.
    s.post(vec![
        q_with(&s, "boot-1", 41, t0 + jiff::SignedDuration::from_millis(30), "p-reconcile", "only-prev.example", "block", b_reason, Some(aid_disproved)),
        ev("boot-1", 42, t0 + jiff::SignedDuration::from_millis(35), "activation_completed", json!({
            "attempt_id": aid_disproved, "target_object": obj_t_allow, "seq_start": 40, "seq_end": 42
        })),
    ])
    .await;
    s.drain().await;

    let fb_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_before.len(), 1, "spurious false block raised before O arrived: {fb_before:?}");
    let stale_id = fb_before[0].0;
    assert_eq!(evidence_of(&s, stale_id).await["items"].as_array().unwrap().len(), 1);

    // Late `activation_started` arrives WITH `previous_object = obj_o_blk` (which blocks
    // `only-prev.example`): corrected replay disproves the false block and removes the stale alert
    // and its evidence cleanly.
    s.post(vec![ev("boot-1", 40, t0 + jiff::SignedDuration::from_millis(28), "activation_started", json!({
        "attempt_id": aid_disproved,
        "previous_object": obj_o_blk,
        "target_object": obj_t_allow,
        "seq_start": 40
    }))])
    .await;
    s.drain().await;

    let wd = window_row(&s, aid_disproved).await;
    assert_eq!(wd["status"], "checked", "{wd}");
    assert_eq!(wd["checked_count"], 1, "{wd}");
    assert_eq!(wd["determined_count"], 1, "{wd}");
    assert_eq!(wd["false_blocks"], 0, "corrected replay against (O_blk, T_allow) has 0 false blocks: {wd}");
    assert!(
        alerts_of_kind(&s, "transition_false_block").await.is_empty(),
        "disproved false-block alert must be removed on scan reset"
    );
    let ev_rows: i64 = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT count(*) FROM alert_evidence WHERE alert_id = ?1",
                [stale_id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(ev_rows, 0, "stale alert evidence must also be cleaned up");

    // Part D: scan reset followed by `outcome.unavailable` (e.g. late-arriving `previous_object`
    // is missing on core) must still delete the stale alert + evidence and clear `reset_alerts`.
    let aid_unavail = "faaaaaaaaaaaaaa5";
    let b_reason2 = json!({"step": 3, "bundle": "b1", "key": "only-prev.example", "kind": "subs", "stage": "query"});
    s.post(vec![
        q_with(&s, "boot-1", 51, t0 + jiff::SignedDuration::from_millis(40), "p-reconcile", "only-prev.example", "block", b_reason2, Some(aid_unavail)),
        ev("boot-1", 52, t0 + jiff::SignedDuration::from_millis(45), "activation_completed", json!({
            "attempt_id": aid_unavail, "target_object": obj_t_allow, "seq_start": 50, "seq_end": 52
        })),
    ])
    .await;
    s.drain().await;

    let fb_u_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_u_before.len(), 1, "spurious false block before late missing O: {fb_u_before:?}");
    let stale_u_id = fb_u_before[0].0;
    assert_eq!(evidence_of(&s, stale_u_id).await["items"].as_array().unwrap().len(), 1);

    s.post(vec![ev("boot-1", 50, t0 + jiff::SignedDuration::from_millis(38), "activation_started", json!({
        "attempt_id": aid_unavail,
        "previous_object": "deadbeef00000000",
        "target_object": obj_t_allow,
        "seq_start": 50
    }))])
    .await;
    s.drain().await;

    let wu = window_row(&s, aid_unavail).await;
    assert_eq!(wu["status"], "unavailable", "{wu}");
    let reset_flag: i64 = s
        .scalar_core(&format!(
            "SELECT reset_alerts FROM activation_windows WHERE attempt_id = '{aid_unavail}'"
        ))
        .await;
    assert_eq!(reset_flag, 0, "reset_alerts must be cleared on unavailable early return");
    assert!(
        alerts_of_kind(&s, "transition_false_block").await.is_empty(),
        "stale alert must be removed even when newly supplied revision is unavailable"
    );
    let ev_u_rows: i64 = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT count(*) FROM alert_evidence WHERE alert_id = ?1",
                [stale_u_id],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(ev_u_rows, 0, "stale alert evidence must also be removed on unavailable");
}

/// 25. Step-4 lookup replay matches `LookupClient::sync_attempt` + `SyncOutcome::blocks`:
/// - `Unknown` verdicts (both live/logged and from a verdict set) block under `fail_mode = closed`
///   when `calls_live` is true, and do NOT block on cache-only qtypes (`!calls_live`).
/// - A cached logged verdict strictly newer than the endpoint's verdict-set entry (preserved in
///   RAM by `activate_set_base`) conflicting with the set is classified `Indeterminate` instead of
///   raising a false alert, while an older/equal cached verdict yields to the verdict set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_closed_unknown_and_newer_ram_verdict_vs_verdict_set() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Q9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "closed",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-fc",
        json!({
            "id": "p-fc",
            "name": "p-fc",
            "block": [],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;

    publish_verdict_set(
        &s,
        "q9",
        &[
            ("vs-unknown.example", Some("unknown")),
            ("vs-ram-clean.example", Some("block")),
            ("vs-ram-block.example", Some("clean")),
            ("vs-set-blocks.example", Some("block")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    // Publish T with an unrelated TTL change so O != T while both share the same q9 verdict set.
    put_entity(
        &s.c,
        "profiles",
        "p-fc",
        json!({
            "id": "p-fc",
            "name": "p-fc",
            "block": [],
            "block_response": {"type": "nxdomain", "ttl": 20},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let set_obtained_s: String = s
        .scalar_core(
            "SELECT obtained_at FROM lookup_verdicts WHERE provider_id = 'q9' AND name = 'vs-ram-clean.example'",
        )
        .await;
    let set_obtained = picket_core::util::parse_ts(&set_obtained_s).unwrap();
    let newer_at = set_obtained + jiff::SignedDuration::from_secs(60);
    let older_at = set_obtained - jiff::SignedDuration::from_secs(60);
    let q_at = newer_at + jiff::SignedDuration::from_secs(10);

    let aid = "fb00000000000001";
    let vs_reason = json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"});
    let lookup_item = |verdict: &str, cached: bool, at: Timestamp| {
        json!([{
            "provider": "q9",
            "verdict": verdict,
            "cached": cached,
            "obtained_at": ts(at),
            "gen": cache_gen,
            "ms": 1,
            "timed_out": false,
            "retry": false
        }])
    };

    // 1. Live Unknown on A (set miss) under fail_mode = closed -> legitimate block (Equal).
    let mut q_live_unk = q_with(&s, "boot-1", 101, q_at, "p-fc", "live-unknown.example", "block", vs_reason.clone(), Some(aid));
    q_live_unk["lookups"] = lookup_item("unknown", false, q_at);

    // 2. Verdict-set Unknown on A (`calls_live == true`) under fail_mode = closed -> legitimate block (Equal).
    let mut q_vs_unk_a = q_with(&s, "boot-1", 102, q_at, "p-fc", "vs-unknown.example", "block", vs_reason.clone(), Some(aid));
    q_vs_unk_a["lookups"] = lookup_item("unknown", true, set_obtained);

    // 3. Verdict-set Unknown on TXT (`calls_live == false`) -> cache_only turns Unknown into Miss
    //    (nonblocking even under closed), so blocking it IS a real transition_false_block.
    let mut q_vs_unk_txt = q_with(&s, "boot-1", 103, q_at, "p-fc", "vs-unknown.example", "block", vs_reason.clone(), Some(aid));
    q_vs_unk_txt["qtype"] = json!("TXT");

    // 4. Newer cached RAM Clean overriding older verdict-set Block -> Indeterminate (no false allow).
    let mut q_ram_clean = q_with(&s, "boot-1", 104, q_at, "p-fc", "vs-ram-clean.example", "allow", Value::Null, Some(aid));
    q_ram_clean["lookups"] = lookup_item("clean", true, newer_at);

    // 5. Newer cached RAM Block overriding older verdict-set Clean -> Indeterminate (no false block).
    let mut q_ram_block = q_with(&s, "boot-1", 105, q_at, "p-fc", "vs-ram-block.example", "block", vs_reason, Some(aid));
    q_ram_block["lookups"] = lookup_item("block", true, newer_at);

    // 6. Older cached Clean does NOT survive `activate_set_base` against newer verdict-set Block,
    //    so allowing it IS caught as a real transition_false_allow.
    let mut q_stale_clean = q_with(&s, "boot-1", 106, q_at, "p-fc", "vs-set-blocks.example", "allow", Value::Null, Some(aid));
    q_stale_clean["lookups"] = lookup_item("clean", true, older_at);

    // 7. Step-3 query-stage block on a cache-only qtype (TXT) with a verdict-set miss never ran
    //    step 4, so RAM could hold a live Block -> Indeterminate (isolated in its own attempt so
    //    counts cannot cancel with RAM conflict cases).
    let aid_step3_txt = "fb00000000000002";
    let step3_reason =
        json!({"step": 3, "bundle": "b1", "key": "ram-only-txt.example", "kind": "subs", "stage": "query"});
    let mut q_step3_txt_miss = q_with(
        &s,
        "boot-1",
        201,
        q_at,
        "p-fc",
        "ram-only-txt.example",
        "block",
        step3_reason,
        Some(aid_step3_txt),
    );
    q_step3_txt_miss["qtype"] = json!("TXT");

    // 8. Allowed query on a cache-only qtype (TXT) with a verdict-set miss DID execute step 4,
    //    confirming a RAM+set miss -> Equal (isolated in its own attempt).
    let aid_allow_txt = "fb00000000000003";
    let mut q_allow_txt_miss = q_with(
        &s,
        "boot-1",
        301,
        q_at,
        "p-fc",
        "clean-txt-miss.example",
        "allow",
        Value::Null,
        Some(aid_allow_txt),
    );
    q_allow_txt_miss["qtype"] = json!("TXT");

    // 9. Step-3 query-stage block on a live Clean verdict-set hit never ran step 4, so an
    //    unobserved newer RAM Block could override the set -> Indeterminate (no false block).
    let aid_step3_set_clean = "fb00000000000004";
    let step3_clean_reason =
        json!({"step": 3, "bundle": "b1", "key": "vs-ram-block.example", "kind": "subs", "stage": "query"});
    let q_step3_set_clean = q_with(
        &s,
        "boot-1",
        401,
        q_at,
        "p-fc",
        "vs-ram-block.example",
        "block",
        step3_clean_reason,
        Some(aid_step3_set_clean),
    );

    // 10. Executed cache-only TXT query allowed with `lookups: []` while the verdict set is loaded
    //     and holds `Block`: a strictly newer RAM Clean/Unknown overriding the set turns into an
    //     unlogged `SyncResult::Miss` -> Indeterminate (must NOT raise false allow).
    let aid_txt_ram_clean = "fb00000000000005";
    let mut q_txt_ram_clean = q_with(
        &s,
        "boot-1",
        501,
        q_at,
        "p-fc",
        "vs-set-blocks.example",
        "allow",
        Value::Null,
        Some(aid_txt_ram_clean),
    );
    q_txt_ram_clean["qtype"] = json!("TXT");

    // 11. Same TXT allow against a verdict-set `Block` while `q9` is listed in
    //     `versions.not_loaded.verdict_sets`: replay skips the unloaded verdict set, so a
    //     confirmed step-4 TXT RAM miss determines cleanly as Allow (no false allow).
    let aid_txt_detached = "fb00000000000006";
    let mut q_txt_detached = q_with(
        &s,
        "boot-1",
        601,
        q_at,
        "p-fc",
        "vs-set-blocks.example",
        "allow",
        Value::Null,
        Some(aid_txt_detached),
    );
    q_txt_detached["qtype"] = json!("TXT");
    q_txt_detached["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});

    s.post(vec![
        ev("boot-1", 100, q_at, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_live_unk,
        q_vs_unk_a,
        q_vs_unk_txt,
        q_ram_clean,
        q_ram_block,
        q_stale_clean,
        ev("boot-1", 107, q_at, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 107
        })),
        ev("boot-1", 200, q_at, "activation_started", json!({
            "attempt_id": aid_step3_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200
        })),
        q_step3_txt_miss,
        ev("boot-1", 202, q_at, "activation_completed", json!({
            "attempt_id": aid_step3_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 200, "seq_end": 202
        })),
        ev("boot-1", 300, q_at, "activation_started", json!({
            "attempt_id": aid_allow_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 300
        })),
        q_allow_txt_miss,
        ev("boot-1", 302, q_at, "activation_completed", json!({
            "attempt_id": aid_allow_txt, "previous_object": obj_o, "target_object": obj_t, "seq_start": 300, "seq_end": 302
        })),
        ev("boot-1", 400, q_at, "activation_started", json!({
            "attempt_id": aid_step3_set_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 400
        })),
        q_step3_set_clean,
        ev("boot-1", 402, q_at, "activation_completed", json!({
            "attempt_id": aid_step3_set_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 400, "seq_end": 402
        })),
        ev("boot-1", 500, q_at, "activation_started", json!({
            "attempt_id": aid_txt_ram_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 500
        })),
        q_txt_ram_clean,
        ev("boot-1", 502, q_at, "activation_completed", json!({
            "attempt_id": aid_txt_ram_clean, "previous_object": obj_o, "target_object": obj_t, "seq_start": 500, "seq_end": 502
        })),
        ev("boot-1", 600, q_at, "activation_started", json!({
            "attempt_id": aid_txt_detached, "previous_object": obj_o, "target_object": obj_t, "seq_start": 600
        })),
        q_txt_detached,
        ev("boot-1", 602, q_at, "activation_completed", json!({
            "attempt_id": aid_txt_detached, "previous_object": obj_o, "target_object": obj_t, "seq_start": 600, "seq_end": 602
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 6, "{w}");
    assert_eq!(w["determined_count"], 4, "live/set Unknown A + TXT false block + stale Clean false allow: {w}");
    assert_eq!(w["indeterminate_count"], 2, "newer RAM Clean and newer RAM Block conflicts: {w}");
    assert_eq!(w["false_blocks"], 1, "only TXT block on Unknown set entry is a false block: {w}");
    assert_eq!(w["false_allows"], 1, "only older cached Clean vs newer set Block is a false allow: {w}");

    let w_step3 = window_row(&s, aid_step3_txt).await;
    assert_eq!(w_step3["status"], "checked", "{w_step3}");
    assert_eq!(w_step3["checked_count"], 1, "{w_step3}");
    assert_eq!(w_step3["determined_count"], 0, "unexecuted step-3 TXT miss must be indeterminate: {w_step3}");
    assert_eq!(w_step3["indeterminate_count"], 1, "{w_step3}");
    assert_eq!(w_step3["false_blocks"], 0, "{w_step3}");

    let w_allow = window_row(&s, aid_allow_txt).await;
    assert_eq!(w_allow["status"], "checked", "{w_allow}");
    assert_eq!(w_allow["checked_count"], 1, "{w_allow}");
    assert_eq!(w_allow["determined_count"], 1, "confirmed step-4 TXT miss must determine cleanly: {w_allow}");
    assert_eq!(w_allow["indeterminate_count"], 0, "{w_allow}");
    assert_eq!(w_allow["false_blocks"], 0, "{w_allow}");
    assert_eq!(w_allow["false_allows"], 0, "{w_allow}");

    let w_step3_clean = window_row(&s, aid_step3_set_clean).await;
    assert_eq!(w_step3_clean["status"], "checked", "{w_step3_clean}");
    assert_eq!(w_step3_clean["checked_count"], 1, "{w_step3_clean}");
    assert_eq!(
        w_step3_clean["determined_count"],
        0,
        "unexecuted step-3 lookup on Clean set hit must be indeterminate: {w_step3_clean}"
    );
    assert_eq!(w_step3_clean["indeterminate_count"], 1, "{w_step3_clean}");
    assert_eq!(w_step3_clean["false_blocks"], 0, "{w_step3_clean}");

    let w_txt_ram = window_row(&s, aid_txt_ram_clean).await;
    assert_eq!(w_txt_ram["status"], "checked", "{w_txt_ram}");
    assert_eq!(w_txt_ram["checked_count"], 1, "{w_txt_ram}");
    assert_eq!(
        w_txt_ram["determined_count"],
        0,
        "executed TXT allow with loaded Block set may reflect newer RAM Clean/Unknown -> indeterminate: {w_txt_ram}"
    );
    assert_eq!(w_txt_ram["indeterminate_count"], 1, "{w_txt_ram}");
    assert_eq!(w_txt_ram["false_allows"], 0, "{w_txt_ram}");

    let w_txt_det = window_row(&s, aid_txt_detached).await;
    assert_eq!(w_txt_det["status"], "checked", "{w_txt_det}");
    assert_eq!(w_txt_det["checked_count"], 1, "{w_txt_det}");
    assert_eq!(
        w_txt_det["determined_count"],
        1,
        "not_loaded verdict set is skipped so executed TXT allow determines cleanly: {w_txt_det}"
    );
    assert_eq!(w_txt_det["indeterminate_count"], 0, "{w_txt_det}");
    assert_eq!(w_txt_det["false_allows"], 0, "{w_txt_det}");

    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let fb_ev = evidence_of(&s, fb[0].0).await;
    let fb_items = fb_ev["items"].as_array().unwrap();
    assert_eq!(fb_items.len(), 1, "{fb_ev}");
    assert_eq!(fb_items[0]["qname"], "vs-unknown.example", "{fb_ev}");
    assert_eq!(fb_items[0]["qtype"], "TXT", "{fb_ev}");

    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["qname"], "vs-set-blocks.example", "{fa_ev}");
}

/// 26. Duplicate client source prefixes match `Clients::build` on the edge (first client listing
/// a CIDR owns it): when client 1 lists `10.10.0.0/24` with no profile, client 2 lists the same
/// CIDR with a blocking profile, and the default profile allows the query, an ordinary allowed
/// query is judged clean (not `transition_false_allow`), while a distinct broader CIDR on client 3
/// still falls through normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_client_prefix_keeps_first_client_matching_edge_profiles() {
    let s = Setup::new(None).await;
    save(&s.c, "f-sec", "||blocked-only-in-strict.example^\n").await;
    build(&s.c, "b1").await.unwrap();

    // Default profile allows everything; `p-strict` blocks `blocked-only-in-strict.example`.
    put_entity(
        &s.c,
        "profiles",
        "default",
        json!({"id": "default", "name": "default", "block": []}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-strict",
        json!({"id": "p-strict", "name": "p-strict", "block": ["b1"]}),
    )
    .await;

    // Client 1 owns `10.10.0.0/24` with no profile; client 2 repeats the exact same CIDR (using
    // an unmasked host bit `10.10.0.9/24` that normalizes to `10.10.0.0/24`) with `p-strict`.
    put_entity(
        &s.c,
        "clients",
        "c-first",
        json!({"name": "c-first", "position": 1, "source_ips": ["10.10.0.0/24"], "profile": null}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-second",
        json!({"name": "c-second", "position": 2, "source_ips": ["10.10.0.9/24"], "profile": "p-strict"}),
    )
    .await;
    // Client 3 owns a broader distinct CIDR `10.20.0.0/16` with `p-strict`; client 4 owns a more
    // specific `/24` inside it with `profile: null`, which DOES fall through to client 3.
    put_entity(
        &s.c,
        "clients",
        "c-narrow",
        json!({"name": "c-narrow", "position": 3, "source_ips": ["10.20.1.0/24"], "profile": null}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-broad",
        json!({"name": "c-broad", "position": 4, "source_ips": ["10.20.0.0/16"], "profile": "p-strict"}),
    )
    .await;

    let (obj_o, _) = publish_now(&s).await;
    put_entity(
        &s.c,
        "profiles",
        "default",
        json!({"id": "default", "name": "default", "block": [], "block_response": {"type": "nxdomain", "ttl": 20}}),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fc00000000000001";

    // From 10.10.0.5: edge's `Clients::build` maps `10.10.0.0/24` only to `c-first` (no profile),
    // so edge falls back to `default` and allows `blocked-only-in-strict.example`.
    let mut q_dup = s.q("boot-1", 101, t0, "blocked-only-in-strict.example", "allow", Value::Null);
    q_dup["source_addr"] = json!("10.10.0.5");
    q_dup["profile"] = json!("default");
    q_dup["selected"] = json!("default");
    q_dup["device"] = json!("c-first");
    q_dup["attempt_id"] = json!(aid);
    q_dup["publication_id"] = json!(101);

    // From 10.20.1.5: `c-narrow` (/24, profile: null) falls through to distinct broader prefix
    // `c-broad` (/16, profile: p-strict), which blocks `blocked-only-in-strict.example` in both O
    // and T, so allowing it IS caught as `transition_false_allow`.
    let mut q_broad = s.q("boot-1", 102, t0, "blocked-only-in-strict.example", "allow", Value::Null);
    q_broad["source_addr"] = json!("10.20.1.5");
    q_broad["profile"] = json!("default");
    q_broad["selected"] = json!("default");
    q_broad["device"] = json!("c-narrow");
    q_broad["attempt_id"] = json!(aid);
    q_broad["publication_id"] = json!(102);

    s.post(vec![
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_dup,
        q_broad,
        ev("boot-1", 103, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 103
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["determined_count"], 2, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(
        w["false_allows"], 1,
        "duplicate CIDR must keep first client (no false allow), while distinct broader CIDR still blocks: {w}"
    );
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["device"], "c-narrow", "{fa_ev}");
    assert_eq!(fa_items[0]["seq"], 102, "{fa_ev}");
}

/// 27. Step-5 response-stage rewrite stops scanning later block bundles for that value (matching
/// `filter::ladder` + `Ctx::response_checks`), while still checking subsequent response values.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_stage_rewrite_stops_later_block_bundle_for_that_value_only() {
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-rew-resp", json!({"category": "privacy"})).await;
    save(
        &s.c,
        "f-rew-resp",
        "||alias.example^$dnsrewrite=NOERROR;A;10.0.0.99\n",
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-rew",
        json!({"id": "b-rew", "name": "b-rew", "purpose": "block", "feeds": [{"feed": "f-rew-resp"}]}),
    )
    .await;
    build(&s.c, "b-rew").await.unwrap();

    save(&s.c, "f-sec", "||alias.example^\n||still-bad.example^\n").await;
    build(&s.c, "b1").await.unwrap();

    // `b-rew` precedes `b1`: for `alias.example`, `b-rew` returns `Outcome::Rewrite`, so `b1`'s
    // block on `alias.example` is never reached; `still-bad.example` still hits `b1`.
    put_entity(
        &s.c,
        "profiles",
        "p-resp-rew",
        json!({
            "id": "p-resp-rew",
            "name": "p-resp-rew",
            "block": ["b-rew", "b1"],
            "block_response": {"type": "nxdomain", "ttl": 10}
        }),
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    put_entity(
        &s.c,
        "profiles",
        "p-resp-rew",
        json!({
            "id": "p-resp-rew",
            "name": "p-resp-rew",
            "block": ["b-rew", "b1"],
            "block_response": {"type": "nxdomain", "ttl": 20}
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fd00000000000001";

    // Query 1: response CNAME is `alias.example` only -> winning rewrite in `b-rew` stops `b1`,
    // so both O and T allow -> Equal (no false allow).
    let mut q_rew_stops = q_with(&s, "boot-1", 101, t0, "p-resp-rew", "www.example", "allow", Value::Null, Some(aid));
    q_rew_stops["cname"] = json!(["alias.example"]);
    q_rew_stops["answers"] = json!(["198.51.100.10"]);

    // Query 2: response CNAME chain has `alias.example` AND `still-bad.example` -> after
    // `alias.example` stops on rewrite, `still-bad.example` is still checked and blocked by `b1`
    // in both O and T -> allowing it IS caught as `transition_false_allow`.
    let mut q_later_val = q_with(&s, "boot-1", 102, t0, "p-resp-rew", "www2.example", "allow", Value::Null, Some(aid));
    q_later_val["cname"] = json!(["alias.example", "still-bad.example"]);
    q_later_val["answers"] = json!(["198.51.100.11"]);

    s.post(vec![
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q_rew_stops,
        q_later_val,
        ev("boot-1", 103, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 103
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 2, "{w}");
    assert_eq!(w["determined_count"], 2, "{w}");
    assert_eq!(w["false_blocks"], 0, "{w}");
    assert_eq!(
        w["false_allows"], 1,
        "only www2.example (still-bad.example) should be a false allow: {w}"
    );
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");
    let fa_ev = evidence_of(&s, fa[0].0).await;
    let fa_items = fa_ev["items"].as_array().unwrap();
    assert_eq!(fa_items.len(), 1, "{fa_ev}");
    assert_eq!(fa_items[0]["qname"], "www2.example", "{fa_ev}");
}

/// 28. An `AAAA` answer containing an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) preserves its
/// original `AAAA` RR type during step-5 replay instead of deriving `A` from the canonicalized
/// IPv4 address (matching `Ctx::response_checks` on `AddrSource::Aaaa`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aaaa_ipv4_mapped_response_preserves_aaaa_rrtype_for_dnstype_rules() {
    fn aaaa_answer_wire(qname: &str, addrs: &[[u8; 16]]) -> Vec<u8> {
        fn name(n: &str) -> Vec<u8> {
            let mut v = Vec::new();
            for l in n.split('.').filter(|l| !l.is_empty()) {
                v.push(l.len() as u8);
                v.extend_from_slice(l.as_bytes());
            }
            v.push(0);
            v
        }
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, addrs.len() as u8, 0, 0, 0, 0];
        m.extend(name(qname));
        m.extend_from_slice(&[0, 28, 0, 1]);
        for a in addrs {
            m.extend(name(qname));
            m.extend_from_slice(&[0, 28, 0, 1, 0, 0, 1, 0, 0, 16]);
            m.extend_from_slice(a);
        }
        m
    }

    let s = Setup::new(None).await;
    // Rule 1 blocks 192.0.2.1 only for AAAA records; Rule 2 blocks 192.0.2.2 only for A records.
    save(
        &s.c,
        "f-sec",
        "192.0.2.1$dnstype=AAAA\n192.0.2.2$dnstype=A\n",
    )
    .await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({
            "id": "p1",
            "name": "p1",
            "block": ["b1"],
            "trial_bundles": ["trial-b"],
            "ttl": {"min": 30, "max": 120},
            "block_response": {"type": "nxdomain", "ttl": 20}
        }),
    )
    .await;
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid = "fe00000000000001";

    // Wire 1: AAAA answer with IPv4-mapped ::ffff:192.0.2.1.
    let wire_mapped_aaaa = aaaa_answer_wire(
        "mapped-aaaa.example",
        &[[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]],
    );
    let (ans_id_1, ans_rec_1) = common::logs::answer_record("boot-1", 90, t0, &wire_mapped_aaaa);

    // Wire 2: AAAA answer with IPv4-mapped ::ffff:192.0.2.2 (must NOT match $dnstype=A).
    let wire_mapped_a_only = aaaa_answer_wire(
        "mapped-wrong-type.example",
        &[[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 2]],
    );
    let (ans_id_2, ans_rec_2) = common::logs::answer_record("boot-1", 91, t0, &wire_mapped_a_only);

    // Wire 3: A answer with 192.0.2.2 (DOES match $dnstype=A).
    let wire_v4 = common::logs::answer_wire("plain-v4.example", &[], &[[192, 0, 2, 2]]);
    let (ans_id_3, ans_rec_3) = common::logs::answer_record("boot-1", 92, t0, &wire_v4);

    // Q1: Legitimate step-5 block on AAAA ::ffff:192.0.2.1 by `192.0.2.1$dnstype=AAAA` -> Equal
    // (must NOT raise `transition_false_block`).
    let mut q1 = q_with(
        &s,
        "boot-1",
        101,
        t0,
        "p1",
        "mapped-aaaa.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.1", "kind": "ip", "value": "192.0.2.1"}),
        Some(aid),
    );
    q1["qtype"] = json!("AAAA");
    q1["answer_id"] = json!(ans_id_1);
    q1["answers"] = json!(["192.0.2.1"]);

    // Q2: Erroneous step-5 block on AAAA ::ffff:192.0.2.2; rule `192.0.2.2$dnstype=A` does NOT
    // match an AAAA record -> caught as `transition_false_block`.
    let mut q2 = q_with(
        &s,
        "boot-1",
        102,
        t0,
        "p1",
        "mapped-wrong-type.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.2", "kind": "ip", "value": "192.0.2.2"}),
        Some(aid),
    );
    q2["qtype"] = json!("AAAA");
    q2["answer_id"] = json!(ans_id_2);
    q2["answers"] = json!(["192.0.2.2"]);

    // Q3: Legitimate step-5 block on A 192.0.2.2 by `192.0.2.2$dnstype=A` -> Equal.
    let mut q3 = q_with(
        &s,
        "boot-1",
        103,
        t0,
        "p1",
        "plain-v4.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.2", "kind": "ip", "value": "192.0.2.2"}),
        Some(aid),
    );
    q3["qtype"] = json!("A");
    q3["answer_id"] = json!(ans_id_3);
    q3["answers"] = json!(["192.0.2.2"]);

    // Q4: Preview-only fallback with IPv6 text `::ffff:192.0.2.1` preserves `AAAA` too -> Equal.
    let mut q4 = q_with(
        &s,
        "boot-1",
        104,
        t0,
        "p1",
        "preview-mapped.example",
        "block",
        json!({"step": 5, "stage": "answer_ip", "bundle": "b1", "key": "192.0.2.1", "kind": "ip", "value": "192.0.2.1"}),
        Some(aid),
    );
    q4["qtype"] = json!("AAAA");
    q4["upstream"] = json!({"server": "1.1.1.1:53", "ms": 5});
    q4["answers"] = json!(["::ffff:192.0.2.1"]);

    s.post(vec![
        ans_rec_1,
        ans_rec_2,
        ans_rec_3,
        ev("boot-1", 100, t0, "activation_started", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100
        })),
        q1,
        q2,
        q3,
        q4,
        ev("boot-1", 105, t0, "activation_completed", json!({
            "attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100, "seq_end": 105
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 4, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert_eq!(
        w["false_blocks"], 1,
        "only mapped-wrong-type.example (AAAA ::ffff:192.0.2.2 vs $dnstype=A) should be a false block: {w}"
    );
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    let fb_ev = evidence_of(&s, fb[0].0).await;
    let fb_items = fb_ev["items"].as_array().unwrap();
    assert_eq!(fb_items.len(), 1, "{fb_ev}");
    assert_eq!(fb_items[0]["qname"], "mapped-wrong-type.example", "{fb_ev}");
}

/// 29. (a) Pre-boundary held queries record `last_query_at` during replay; (b) a late
/// `activation_failed { published: false }` removes its unproven predecessor target from an
/// `after_degraded` successor's leftovers and recomputes mixed-state attribution on the existing
/// alert without incrementing `count`; (c) closing a window with zero new queries refreshes
/// `closed_at` and `close_reason` in the alert summary without incrementing `count`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_unpublished_failure_removes_unproven_leftover_and_refreshes_summary_on_close() {
    let s = Setup::new(None).await;
    // O allows `only-t1.example`; T1 blocks it; T2 allows it again.
    save(&s.c, "f-sec", "||ads.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-sec", "||ads.example^\n||only-t1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;

    save(&s.c, "f-sec", "||ads.example^\n||only-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let t_held = t0 + jiff::SignedDuration::from_secs(25);
    let t_close = t0 + jiff::SignedDuration::from_secs(10);
    let aid1 = "ff00000000000001";
    let aid2 = "ff00000000000002";

    // Pre-boundary held query for A2 arrives BEFORE A2's boundary events, with a timestamp later
    // than A2's eventual closure timestamp.
    let mut q_pre = q_with(
        &s,
        "boot-1",
        50,
        t_held,
        "p1",
        "only-t1.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "only-t1.example", "kind": "subs", "stage": "query"}),
        Some(aid2),
    );
    q_pre["upstream"] = json!({"server": "1.1.1.1:53", "ms": 5});
    q_pre["answers"] = json!(["198.51.100.1"]);
    s.post(vec![q_pre]).await;
    s.drain().await;

    // A1 starts (`target = T1`, no failure event yet), then A2 (`after_degraded`, `target = T2`)
    // starts without explicit `leftover_objects`, so A2 speculatively infers `T1` from open A1.
    s.post(vec![
        ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
        })),
        ev("boot-1", 20, t0, "activation_started", json!({
            "attempt_id": aid2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "mode": "after_degraded",
            "seq_start": 20
        })),
    ])
    .await;
    s.drain().await;

    // A2 is still open, has `last_query_at` backfilled from `q_pre`, and speculatively marked
    // `mixed_state: true` attributing the false block to `T1`.
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w2["status"], "open", "{w2}");
    assert_eq!(w2["false_blocks"], 1, "{w2}");
    assert_eq!(w2["leftover_objects"], json!([obj_t1]), "{w2}");
    let (last_q_at, mixed_before): (Option<String>, i64) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT last_query_at, mixed_state FROM activation_windows WHERE attempt_id = ?1",
                [aid2],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(last_q_at.as_deref(), Some(ts(t_held).as_str()));
    assert_eq!(mixed_before, 1);

    let fb_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_before.len(), 1, "{fb_before:?}");
    let alert_id = fb_before[0].0;
    let alert_count = || async {
        s.scalar_core::<i64>(&format!("SELECT count FROM alerts WHERE id = {alert_id}"))
            .await
    };
    assert_eq!(alert_count().await, 1);
    assert_eq!(fb_before[0].2["mixed_state"], true);
    assert_eq!(fb_before[0].2["leftover_revisions"], json!([obj_t1]));
    assert!(fb_before[0].2["closed_at"].is_null());

    // Now A1's late `activation_failed { published: false }` arrives: T1 never ran, so T1 is
    // removed from A2's leftovers and mixed-state attribution is recomputed to false without
    // incrementing the alert count.
    s.post(vec![ev("boot-1", 15, t0, "activation_failed", json!({
        "attempt_id": aid1,
        "previous_object": obj_o,
        "target_object": obj_t1,
        "seq_start": 10,
        "seq_end": 15,
        "published": false
    }))])
    .await;
    s.drain().await;

    let w2_after_reconcile = window_row(&s, aid2).await;
    assert_eq!(w2_after_reconcile["leftover_objects"], json!([]), "{w2_after_reconcile}");
    let mixed_after: i64 = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT mixed_state FROM activation_windows WHERE attempt_id = ?1",
                [aid2],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(mixed_after, 0);
    let fb_reconciled = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_reconciled.len(), 1, "{fb_reconciled:?}");
    assert_eq!(
        alert_count().await,
        1,
        "reconcile must not increment alert count"
    );
    assert_eq!(fb_reconciled[0].2["mixed_state"], false, "{fb_reconciled:?}");
    assert_eq!(fb_reconciled[0].2["leftover_revisions"], json!([]), "{fb_reconciled:?}");

    // Now A2 closes with zero additional queries: the existing alert's `closed_at` and
    // `close_reason` refresh in place without incrementing `count`.
    s.post(vec![ev("boot-1", 60, t_close, "activation_completed", json!({
        "attempt_id": aid2,
        "previous_object": obj_o,
        "target_object": obj_t2,
        "seq_start": 20,
        "seq_end": 60
    }))])
    .await;
    s.drain().await;

    let w2_closed = window_row(&s, aid2).await;
    assert_eq!(w2_closed["status"], "checked", "{w2_closed}");
    let fb_closed = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb_closed.len(), 1, "{fb_closed:?}");
    assert_eq!(
        alert_count().await,
        1,
        "closing without new queries must not increment alert count"
    );
    assert_eq!(fb_closed[0].2["close_reason"], "completed", "{fb_closed:?}");
    assert_eq!(fb_closed[0].2["closed_at"], ts(t_close), "{fb_closed:?}");
}

/// 30. (a) When boot B's `activation_started` arrives before boot B's `hello` while boot A is
/// current, boot B's later `hello` closes boot A's open window and reopens boot B's live window;
/// (b) two unsuperseded boots with tied timestamps in one batch do not close each other;
/// (c) an unreadable `edge_configs.body_json` marks the window `unavailable` instead of replaying
/// an empty default config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_reopens_pre_hello_boot_window_tied_batch_boots_and_corrupt_config() {
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||new.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);

    // (a) Boot A sends hello and opens a window.
    let (_ws_a, _) = s.edge.session(hello("boot-a")).await;
    let aid_a = "ff10000000000001";
    let aid_b = "ff10000000000002";
    s.post(vec![ev("boot-a", 1, t0, "activation_started", json!({
        "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1
    }))])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_a).await["status"], "open");

    // Boot B sends `activation_started` BEFORE its `hello` (while boot A is still current).
    let t1 = t0 + jiff::SignedDuration::from_secs(5);
    s.post(vec![ev("boot-b", 1, t1, "activation_started", json!({
        "attempt_id": aid_b, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1
    }))])
    .await;
    s.drain().await;

    // Boot B's `hello` arrives: closes boot A's window and reopens boot B's live window.
    let (_ws_b, _) = s.edge.session(hello("boot-b")).await;
    s.drain().await;
    let wa = window_row(&s, aid_a).await;
    let wb = window_row(&s, aid_b).await;
    assert_eq!(wa["status"], "checked", "boot A closed by boot B hello: {wa}");
    assert_eq!(wa["close_reason"], "new_boot", "{wa}");
    assert_eq!(wb["status"], "open", "boot B live window reopened by its hello: {wb}");
    assert!(wb["close_reason"].is_null(), "{wb}");

    // (b) Tied timestamps on two unsuperseded boots in one batch do not close either boot.
    let s2 = Setup::new(None).await;
    let (o2, _) = publish_now(&s2).await;
    save(&s2.c, "f-sec", "||ads.example^\n||new2.example^\n").await;
    build(&s2.c, "b1").await.unwrap();
    let (t2_obj, _) = publish_next(&s2, &o2).await;
    let aid_x = "ff20000000000001";
    let aid_y = "ff20000000000002";
    s2.post(vec![
        ev("boot-x", 1, t0, "activation_started", json!({
            "attempt_id": aid_x, "previous_object": o2, "target_object": t2_obj, "seq_start": 1
        })),
        ev("boot-y", 1, t0, "activation_started", json!({
            "attempt_id": aid_y, "previous_object": o2, "target_object": t2_obj, "seq_start": 1
        })),
    ])
    .await;
    s2.drain().await;
    assert_eq!(
        window_row(&s2, aid_x).await["status"],
        "open",
        "tied boot timestamps must not close boot-x"
    );
    assert_eq!(
        window_row(&s2, aid_y).await["status"],
        "open",
        "tied boot timestamps must not close boot-y"
    );

    // (c) Corrupt `edge_configs.body_json` marks the window `unavailable` instead of replaying an
    // empty default config.
    let obj_t_for_sql = t2_obj.clone();
    s2.c.state
        .db
        .write(move |c| {
            let manifest_body: String = c.query_row(
                "SELECT body_json FROM edge_manifests WHERE manifest_id = ?1",
                [&obj_t_for_sql],
                |r| r.get(0),
            )?;
            let m: serde_json::Value = serde_json::from_str(&manifest_body)?;
            let cfg_id = m["config"].as_str().unwrap();
            c.execute(
                "UPDATE edge_configs SET body_json = '{not valid json' WHERE config_id = ?1",
                [cfg_id],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let aid_bad = "ff30000000000001";
    let q_bad = q_with(&s2, "boot-z", 2, t1, "p1", "ads.example", "block", Value::Null, Some(aid_bad));
    s2.post(vec![
        ev("boot-z", 1, t1, "activation_started", json!({
            "attempt_id": aid_bad, "previous_object": o2, "target_object": t2_obj, "seq_start": 1
        })),
        q_bad,
        ev("boot-z", 3, t1, "activation_completed", json!({
            "attempt_id": aid_bad, "previous_object": o2, "target_object": t2_obj, "seq_start": 1, "seq_end": 3
        })),
    ])
    .await;
    s2.drain().await;
    let wbad = window_row(&s2, aid_bad).await;
    assert_eq!(wbad["status"], "unavailable", "corrupt config must be unavailable: {wbad}");
    assert!(alerts_of_kind(&s2, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s2, "transition_false_allow").await.is_empty());
}

/// 31. (a) Out-of-order chained `after_degraded` starts `(C, B, A)` produce the exact same
/// leftover provenance on `B` and `C` as in-order `(A, B, C)`; (b) `unpublished = 1` survives
/// `new_boot` closure so a delayed degraded start on the old boot does not promote an unpublished
/// predecessor target; (c) an `unpublished = 1` `after_degraded` window that subsequently closes
/// cleanly (`reverted`) is neither reopened by a reconnect `hello` nor inherited by later
/// `after_degraded` attempts; (d) late predecessor propagation stops at a `completed`/`reverted`
/// `after_degraded` steady-state boundary instead of leaking into later `after_degraded` windows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_order_chained_after_degraded_and_unpublished_across_new_boot() {
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(60);

    // (a) Compare delivery orders (A, B, C) vs (C, B, A).
    let run_order = |reverse: bool| async move {
        let s = Setup::new(None).await;
        let (obj_o, _) = publish_now(&s).await;
        save(&s.c, "f-sec", "||ads.example^\n||a1.example^\n").await;
        build(&s.c, "b1").await.unwrap();
        let (obj_t1, _) = publish_next(&s, &obj_o).await;

        save(&s.c, "f-sec", "||ads.example^\n||a2.example^\n").await;
        build(&s.c, "b1").await.unwrap();
        let (obj_t2, _) = publish_next(&s, &obj_t1).await;

        save(&s.c, "f-sec", "||ads.example^\n||a3.example^\n").await;
        build(&s.c, "b1").await.unwrap();
        let (obj_t3, _) = publish_next(&s, &obj_t2).await;

        let e_a = ev("boot-1", 10, t0, "activation_started", json!({
            "attempt_id": "aa00000000000001",
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10
        }));
        let e_b = ev("boot-1", 20, t0, "activation_started", json!({
            "attempt_id": "aa00000000000002",
            "previous_object": obj_o,
            "target_object": obj_t2,
            "mode": "after_degraded",
            "seq_start": 20
        }));
        let e_c = ev("boot-1", 30, t0, "activation_started", json!({
            "attempt_id": "aa00000000000003",
            "previous_object": obj_o,
            "target_object": obj_t3,
            "mode": "after_degraded",
            "seq_start": 30
        }));
        let batch = if reverse {
            vec![e_c, e_b, e_a]
        } else {
            vec![e_a, e_b, e_c]
        };
        for item in batch {
            s.post(vec![item]).await;
        }
        s.drain().await;

        let mut b_left: Vec<String> = serde_json::from_value(
            window_row(&s, "aa00000000000002").await["leftover_objects"].clone(),
        )
        .unwrap();
        let mut c_left: Vec<String> = serde_json::from_value(
            window_row(&s, "aa00000000000003").await["leftover_objects"].clone(),
        )
        .unwrap();
        b_left.sort();
        c_left.sort();
        let mut expected_c = vec![obj_t1.clone(), obj_t2.clone()];
        expected_c.sort();
        assert_eq!(b_left, vec![obj_t1]);
        assert_eq!(c_left, expected_c);
    };
    run_order(false).await;
    run_order(true).await;

    // (b) `unpublished` survives `new_boot` closure: an open `after_degraded` window that failed
    // before publishing is closed by a new boot's hello; a delayed degraded start on the old boot
    // must NOT promote its unpublished target, while still inheriting older published leftovers.
    let s = Setup::new(None).await;
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||ads.example^\n||only-t1.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;

    save(&s.c, "f-sec", "||ads.example^\n||only-t2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    save(&s.c, "f-sec", "||ads.example^\n||only-t3.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t3, _) = publish_next(&s, &obj_t2).await;

    let (_ws1, _) = s.edge.session(hello("boot-old")).await;
    let aid_t2 = "bb00000000000002";
    let aid_t3 = "bb00000000000003";
    s.post(vec![
        ev("boot-old", 10, t0, "activation_started", json!({
            "attempt_id": aid_t2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "mode": "after_degraded",
            "leftover_objects": [obj_t1],
            "seq_start": 10
        })),
        ev("boot-old", 15, t0, "activation_failed", json!({
            "attempt_id": aid_t2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 10,
            "seq_end": 15,
            "published": false
        })),
    ])
    .await;
    // New boot hello closes `aid_t2` (preserving `unpublished = 1` and `failed_before_publish`).
    let (_ws2, _) = s.edge.session(hello("boot-new")).await;
    // Delayed `after_degraded` start from `boot-old` arrives after `boot-new` hello.
    s.post(vec![ev("boot-old", 20, t0, "activation_started", json!({
        "attempt_id": aid_t3,
        "previous_object": obj_o,
        "target_object": obj_t3,
        "mode": "after_degraded",
        "seq_start": 20
    }))])
    .await;
    s.drain().await;

    let w_t3 = window_row(&s, aid_t3).await;
    assert_eq!(
        w_t3["leftover_objects"],
        json!([obj_t1]),
        "unpublished T2 must not be promoted into T3's leftovers after new_boot: {w_t3}"
    );

    // (c) An `unpublished = 1` `after_degraded` window `A2` that is later closed by
    // `activation_reverted` must NOT be reopened by a reconnect `hello` on the same boot, and
    // its already-reverted leftover `T1` must NOT leak into a later `after_degraded` attempt `A4`.
    let s3 = Setup::new(None).await;
    let (o3, _) = publish_now(&s3).await;
    save(&s3.c, "f-sec", "||ads.example^\n||c-t1.example^\n").await;
    build(&s3.c, "b1").await.unwrap();
    let (c_t1, _) = publish_next(&s3, &o3).await;
    save(&s3.c, "f-sec", "||ads.example^\n||c-t2.example^\n").await;
    build(&s3.c, "b1").await.unwrap();
    let (c_t2, _) = publish_next(&s3, &c_t1).await;
    save(&s3.c, "f-sec", "||ads.example^\n||c-t3.example^\n").await;
    build(&s3.c, "b1").await.unwrap();
    let (c_t3, _) = publish_next(&s3, &c_t2).await;
    save(&s3.c, "f-sec", "||ads.example^\n||c-t4.example^\n").await;
    build(&s3.c, "b1").await.unwrap();
    let (c_t4, _) = publish_next(&s3, &c_t3).await;

    let (_ws_c1, _) = s3.edge.session(hello("boot-c")).await;
    let aid_a2 = "cc00000000000002";
    let aid_a3 = "cc00000000000003";
    let aid_a4 = "cc00000000000004";
    s3.post(vec![
        ev("boot-c", 10, t0, "activation_started", json!({
            "attempt_id": aid_a2,
            "previous_object": o3,
            "target_object": c_t2,
            "mode": "after_degraded",
            "leftover_objects": [c_t1],
            "seq_start": 10
        })),
        ev("boot-c", 15, t0, "activation_failed", json!({
            "attempt_id": aid_a2,
            "previous_object": o3,
            "target_object": c_t2,
            "seq_start": 10,
            "seq_end": 15,
            "published": false
        })),
        ev("boot-c", 18, t0, "activation_reverted", json!({
            "attempt_id": aid_a2,
            "object": o3,
            "target": c_t2,
            "previous_object": o3,
            "target_object": c_t2,
            "seq_start": 10,
            "seq_end": 18
        })),
    ])
    .await;
    s3.drain().await;

    // Reconnect hello on the same boot before A3 starts must NOT reopen reverted A2.
    let (_ws_c2, _) = s3.edge.session(hello("boot-c")).await;
    let w_a2 = window_row(&s3, aid_a2).await;
    assert_eq!(w_a2["status"], "checked", "reverted unpublished A2 must not reopen on hello: {w_a2}");
    assert_eq!(w_a2["close_reason"], "reverted");

    // Later A3 fails leaving T3, and A4 (`after_degraded`) starts -> must inherit ONLY T3, not T1.
    s3.post(vec![
        ev("boot-c", 30, t0, "activation_started", json!({
            "attempt_id": aid_a3,
            "previous_object": o3,
            "target_object": c_t3,
            "seq_start": 30
        })),
        ev("boot-c", 35, t0, "activation_failed", json!({
            "attempt_id": aid_a3,
            "previous_object": o3,
            "target_object": c_t3,
            "seq_start": 30,
            "seq_end": 35,
            "published": true
        })),
        ev("boot-c", 40, t0, "activation_started", json!({
            "attempt_id": aid_a4,
            "previous_object": o3,
            "target_object": c_t4,
            "mode": "after_degraded",
            "seq_start": 40
        })),
    ])
    .await;
    s3.drain().await;
    let w_a4 = window_row(&s3, aid_a4).await;
    assert_eq!(
        w_a4["leftover_objects"],
        json!([c_t3]),
        "A4 must not inherit already-reverted T1 from A2: {w_a4}"
    );

    // (d) Out-of-order predecessor `A` stops propagating after a cleanly closed `after_degraded`
    // window `B` (`activation_reverted` and `activation_completed`), so `A`'s target reaches `B`
    // but does not leak into a later `after_degraded` `C`.
    for close_event in ["activation_reverted", "activation_completed"] {
        let s4 = Setup::new(None).await;
        let (o4, _) = publish_now(&s4).await;
        save(&s4.c, "f-sec", "||ads.example^\n||d-t1.example^\n").await;
        build(&s4.c, "b1").await.unwrap();
        let (d_t1, _) = publish_next(&s4, &o4).await;
        save(&s4.c, "f-sec", "||ads.example^\n||d-t2.example^\n").await;
        build(&s4.c, "b1").await.unwrap();
        let (d_t2, _) = publish_next(&s4, &d_t1).await;
        save(&s4.c, "f-sec", "||ads.example^\n||d-t3.example^\n").await;
        build(&s4.c, "b1").await.unwrap();
        let (d_t3, _) = publish_next(&s4, &d_t2).await;

        let aid_da = "dd00000000000001";
        let aid_db = "dd00000000000002";
        let aid_dc = "dd00000000000003";
        let close_fields = if close_event == "activation_reverted" {
            json!({
                "attempt_id": aid_db,
                "object": o4,
                "target": d_t2,
                "previous_object": o4,
                "target_object": d_t2,
                "seq_start": 20,
                "seq_end": 25
            })
        } else {
            json!({
                "attempt_id": aid_db,
                "previous_object": o4,
                "target_object": d_t2,
                "seq_start": 20,
                "seq_end": 25
            })
        };
        // Deliver B (cleanly closed) and C before late predecessor A.
        s4.post(vec![
            ev("boot-d", 20, t0, "activation_started", json!({
                "attempt_id": aid_db,
                "previous_object": o4,
                "target_object": d_t2,
                "mode": "after_degraded",
                "seq_start": 20
            })),
            ev("boot-d", 25, t0, close_event, close_fields),
            ev("boot-d", 40, t0, "activation_started", json!({
                "attempt_id": aid_dc,
                "previous_object": o4,
                "target_object": d_t3,
                "mode": "after_degraded",
                "seq_start": 40
            })),
        ])
        .await;
        s4.post(vec![ev("boot-d", 10, t0, "activation_started", json!({
            "attempt_id": aid_da,
            "previous_object": o4,
            "target_object": d_t1,
            "seq_start": 10
        }))])
        .await;
        s4.drain().await;

        let w_db = window_row(&s4, aid_db).await;
        let w_dc = window_row(&s4, aid_dc).await;
        assert_eq!(
            w_db["leftover_objects"],
            json!([d_t1]),
            "{close_event}: B should receive A's leftover: {w_db}"
        );
        assert_eq!(
            w_dc["leftover_objects"],
            json!([]),
            "{close_event}: A's leftover must not leak past cleanly closed B into C: {w_dc}"
        );
    }

    // (e) Intermediate `after_degraded` window `B` whose own target equals `A`'s target `X` (and
    // `B` fails unpublished) filters `X` out identically in `(A, B, C)` and `(C, B, A)` orders.
    let run_filtered = |reverse: bool| async move {
        let s = Setup::new(None).await;
        let (o, _) = publish_now(&s).await;
        save(&s.c, "f-sec", "||ads.example^\n||x-only.example^\n").await;
        build(&s.c, "b1").await.unwrap();
        let (obj_x, _) = publish_next(&s, &o).await;
        save(&s.c, "f-sec", "||ads.example^\n||z-only.example^\n").await;
        build(&s.c, "b1").await.unwrap();
        let (obj_z, _) = publish_next(&s, &obj_x).await;

        let e_a = ev("boot-e", 10, t0, "activation_started", json!({
            "attempt_id": "ee00000000000001",
            "previous_object": o,
            "target_object": obj_x,
            "seq_start": 10
        }));
        let e_b_start = ev("boot-e", 20, t0, "activation_started", json!({
            "attempt_id": "ee00000000000002",
            "previous_object": o,
            "target_object": obj_x,
            "mode": "after_degraded",
            "seq_start": 20
        }));
        let e_b_fail = ev("boot-e", 22, t0, "activation_failed", json!({
            "attempt_id": "ee00000000000002",
            "previous_object": o,
            "target_object": obj_x,
            "seq_start": 20,
            "seq_end": 22,
            "published": false
        }));
        let e_c = ev("boot-e", 30, t0, "activation_started", json!({
            "attempt_id": "ee00000000000003",
            "previous_object": o,
            "target_object": obj_z,
            "mode": "after_degraded",
            "seq_start": 30
        }));
        if reverse {
            s.post(vec![e_c]).await;
            s.post(vec![e_b_start, e_b_fail]).await;
            s.post(vec![e_a]).await;
        } else {
            s.post(vec![e_a]).await;
            s.post(vec![e_b_start, e_b_fail]).await;
            s.post(vec![e_c]).await;
        }
        s.drain().await;
        let wc = window_row(&s, "ee00000000000003").await;
        assert_eq!(
            wc["leftover_objects"],
            json!([]),
            "reverse={reverse}: C must not inherit X filtered by intermediate B: {wc}"
        );
    };
    run_filtered(false).await;
    run_filtered(true).await;

    // (f) Provisional window resolved by late `activation_started (mode = after_degraded)`:
    // deliver C start, B post-publication failure (provisional `attempt`), A start, then B start.
    // C must recover A's target T1 through B and classify a false block explained only by T1 as
    // `mixed_state` naming T1.
    let s5 = Setup::new(None).await;
    save(&s5.c, "f-sec", "||ads.example^\n").await;
    build(&s5.c, "b1").await.unwrap();
    let (o5, _) = publish_now(&s5).await;
    save(&s5.c, "f-sec", "||ads.example^\n||only-from-a.example^\n").await;
    build(&s5.c, "b1").await.unwrap();
    let (f_t1, _) = publish_next(&s5, &o5).await;
    save(&s5.c, "f-sec", "||ads.example^\n||only-from-b.example^\n").await;
    build(&s5.c, "b1").await.unwrap();
    let (f_t2, _) = publish_next(&s5, &f_t1).await;
    save(&s5.c, "f-sec", "||ads.example^\n||only-from-c.example^\n").await;
    build(&s5.c, "b1").await.unwrap();
    let (f_t3, _) = publish_next(&s5, &f_t2).await;

    let aid_fa = "ff00000000000001";
    let aid_fb = "ff00000000000002";
    let aid_fc = "ff00000000000003";
    let mut q_fc = q_with(
        &s5,
        "boot-f",
        31,
        t0,
        "p1",
        "only-from-a.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "only-from-a.example", "kind": "subs", "stage": "query"}),
        Some(aid_fc),
    );
    q_fc["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
    q_fc["answers"] = json!(["198.51.100.1"]);

    // 1. C start + false block query explained only by A's target T1.
    s5.post(vec![
        ev("boot-f", 30, t0, "activation_started", json!({
            "attempt_id": aid_fc,
            "previous_object": o5,
            "target_object": f_t3,
            "mode": "after_degraded",
            "seq_start": 30
        })),
        q_fc,
        ev("boot-f", 35, t0, "activation_completed", json!({
            "attempt_id": aid_fc,
            "previous_object": o5,
            "target_object": f_t3,
            "seq_start": 30,
            "seq_end": 35
        })),
    ])
    .await;
    // 2. B post-publication failure (creates provisional `attempt`).
    s5.post(vec![ev("boot-f", 25, t0, "activation_failed", json!({
        "attempt_id": aid_fb,
        "previous_object": o5,
        "target_object": f_t2,
        "seq_start": 20,
        "seq_end": 25,
        "published": true
    }))])
    .await;
    // 3. A start (superseded by provisional B). Drain first to confirm C's alert already exists
    // without mixed-state attribution before B's late start reconciles the lineage.
    s5.post(vec![ev("boot-f", 10, t0, "activation_started", json!({
        "attempt_id": aid_fa,
        "previous_object": o5,
        "target_object": f_t1,
        "seq_start": 10
    }))])
    .await;
    s5.drain().await;
    let fb_before = alerts_of_kind(&s5, "transition_false_block").await;
    assert_eq!(fb_before.len(), 1, "expected initial false-block alert before B start: {fb_before:?}");
    let alert_id_before = fb_before[0].0;
    assert_eq!(
        fb_before[0].2["mixed_state"],
        json!(false),
        "C's alert must start without mixed_state before B's start resolves lineage: {:?}",
        fb_before[0].2
    );

    // 4. B start resolves B's kind to `after_degraded` and recovers A -> B -> C lineage.
    s5.post(vec![ev("boot-f", 20, t0, "activation_started", json!({
        "attempt_id": aid_fb,
        "previous_object": o5,
        "target_object": f_t2,
        "mode": "after_degraded",
        "seq_start": 20
    }))])
    .await;
    s5.drain().await;

    let w_fc = window_row(&s5, aid_fc).await;
    let mut fc_left: Vec<String> = serde_json::from_value(w_fc["leftover_objects"].clone()).unwrap();
    fc_left.sort();
    let mut expected_fc = vec![f_t1.clone(), f_t2.clone()];
    expected_fc.sort();
    assert_eq!(fc_left, expected_fc, "C must recover both A and B targets: {w_fc}");
    let fb_alerts = alerts_of_kind(&s5, "transition_false_block").await;
    assert_eq!(fb_alerts.len(), 1, "expected 1 false-block alert: {fb_alerts:?}");
    assert_eq!(
        fb_alerts[0].0, alert_id_before,
        "late B start must update the existing alert in place rather than creating a new one"
    );
    assert_eq!(
        fb_alerts[0].2["mixed_state"],
        json!(true),
        "C's false block must be reclassified as mixed_state using recovered T1: {:?}",
        fb_alerts[0].2
    );
    assert_eq!(
        fb_alerts[0].2["leftover_revisions"],
        json!([f_t1]),
        "leftover_revisions must name A's target T1: {:?}",
        fb_alerts[0].2
    );

    // (g) Late `activation_reverted` on predecessor `A` reconciles both `A`'s target `X` and
    // `A`'s own explicit leftover `E_A` out of a newer `after_degraded` window `B` and clears
    // `mixed_state` on `B`'s existing alert, while preserving `B`'s own explicit leftover `E_B`
    // and contributions from a later degraded attempt `D` (`Y`).
    let s6 = Setup::new(None).await;
    save(&s6.c, "f-sec", "||ads.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (o6, _) = publish_now(&s6).await;
    save(&s6.c, "f-sec", "||ads.example^\n||only-exp-a.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (g_ea, _) = publish_next(&s6, &o6).await;
    save(&s6.c, "f-sec", "||ads.example^\n||only-reverted-x.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (g_x, _) = publish_next(&s6, &g_ea).await;
    save(&s6.c, "f-sec", "||ads.example^\n||only-degraded-y.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (g_y, _) = publish_next(&s6, &g_x).await;
    save(&s6.c, "f-sec", "||ads.example^\n||only-exp-b.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (g_eb, _) = publish_next(&s6, &g_y).await;
    save(&s6.c, "f-sec", "||ads.example^\n||only-target-b.example^\n").await;
    build(&s6.c, "b1").await.unwrap();
    let (g_b, _) = publish_next(&s6, &g_eb).await;

    let aid_ga = "9900000000000001";
    let aid_gd = "9900000000000002";
    let aid_gb = "9900000000000003";
    let mut q_gb = q_with(
        &s6,
        "boot-g",
        31,
        t0,
        "p1",
        "only-reverted-x.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "only-reverted-x.example", "kind": "subs", "stage": "query"}),
        Some(aid_gb),
    );
    q_gb["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
    q_gb["answers"] = json!(["198.51.100.1"]);

    // Deliver A start (carrying explicit E_A), then B start (carrying own explicit E_B) + query
    // blocked only by X, before D's start or A's revert arrive.
    s6.post(vec![
        ev("boot-g", 10, t0, "activation_started", json!({
            "attempt_id": aid_ga,
            "previous_object": o6,
            "target_object": g_x,
            "mode": "after_degraded",
            "leftover_objects": [g_ea],
            "seq_start": 10
        })),
        ev("boot-g", 30, t0, "activation_started", json!({
            "attempt_id": aid_gb,
            "previous_object": o6,
            "target_object": g_b,
            "mode": "after_degraded",
            "leftover_objects": [g_eb],
            "seq_start": 30
        })),
        q_gb,
        ev("boot-g", 35, t0, "activation_completed", json!({
            "attempt_id": aid_gb,
            "previous_object": o6,
            "target_object": g_b,
            "seq_start": 30,
            "seq_end": 35
        })),
    ])
    .await;
    s6.drain().await;

    let g_before = alerts_of_kind(&s6, "transition_false_block").await;
    assert_eq!(g_before.len(), 1, "{g_before:?}");
    let g_alert_id = g_before[0].0;
    assert_eq!(g_before[0].2["mixed_state"], json!(true), "{g_before:?}");
    assert_eq!(g_before[0].2["leftover_revisions"], json!([g_x]), "{g_before:?}");

    // Now D's start (after A) and A's late revert arrive: both X and A's explicit E_A must be
    // reconciled out of B while B's own explicit E_B and D's target Y stay, and B's existing
    // alert must clear `mixed_state`.
    s6.post(vec![
        ev("boot-g", 20, t0, "activation_started", json!({
            "attempt_id": aid_gd,
            "previous_object": o6,
            "target_object": g_y,
            "seq_start": 20
        })),
        ev("boot-g", 15, t0, "activation_reverted", json!({
            "attempt_id": aid_ga,
            "object": o6,
            "target": g_x,
            "previous_object": o6,
            "target_object": g_x,
            "seq_start": 10,
            "seq_end": 15
        })),
    ])
    .await;
    s6.drain().await;

    let w_gb = window_row(&s6, aid_gb).await;
    let mut gb_left: Vec<String> = serde_json::from_value(w_gb["leftover_objects"].clone()).unwrap();
    gb_left.sort();
    let mut expected_gb = vec![g_eb.clone(), g_y.clone()];
    expected_gb.sort();
    assert_eq!(
        gb_left, expected_gb,
        "late revert of A must remove X and A's explicit E_A from B while preserving E_B and Y: {w_gb}"
    );
    let g_after = alerts_of_kind(&s6, "transition_false_block").await;
    assert_eq!(g_after.len(), 1, "{g_after:?}");
    assert_eq!(g_after[0].0, g_alert_id, "existing alert must be updated in place");
    assert_eq!(
        g_after[0].2["mixed_state"],
        json!(false),
        "mixed_state must clear once reverted X is removed: {:?}",
        g_after[0].2
    );
    assert_eq!(
        g_after[0].2["leftover_revisions"],
        json!([]),
        "leftover_revisions must no longer name reverted X: {:?}",
        g_after[0].2
    );
}

/// 32. Bundles named by a profile or provider scope that have no head in `manifest.bundles`
/// (`missing_heads` in `edges/render.rs`) are skipped as no match rather than turning the whole
/// window `unavailable`; a head that IS named in `manifest.bundles` but missing from storage
/// still marks the window `unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless_bundle_in_profile_and_scope_skips_as_no_match() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);

    // Create head-less bundles (never built, so `edges/render.rs` omits them from `manifest.bundles`)
    // alongside one compiled block bundle `b1`.
    put_entity(
        &s.c,
        "bundles",
        "allow-empty",
        json!({"id": "allow-empty", "name": "Allow Empty", "purpose": "allow", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "block-empty",
        json!({"id": "block-empty", "name": "Block Empty", "purpose": "block", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "scope-empty",
        json!({"id": "scope-empty", "name": "Scope Empty", "purpose": "block", "feeds": []}),
    )
    .await;
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Quad9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "open",
            "scope": {
                "qtypes": ["A"],
                "exclude_bundles": ["scope-empty"]
            },
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-headless",
        json!({
            "id": "p-headless",
            "name": "Headless",
            "allow": ["allow-empty"],
            "block": ["b1", "block-empty"],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-headless-nolookup",
        json!({
            "id": "p-headless-nolookup",
            "name": "HeadlessNoLookup",
            "allow": ["allow-empty"],
            "block": ["b1", "block-empty"],
            "block_response": {"type": "nxdomain", "ttl": 10}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-hl",
        json!({"id": "c-hl", "name": "c-hl", "profile": "p-headless", "source_ips": ["10.90.0.1/32"]}),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-hl2",
        json!({"id": "c-hl2", "name": "c-hl2", "profile": "p-headless-nolookup", "source_ips": ["10.90.0.2/32"]}),
    )
    .await;

    save(&s.c, "f-sec", "||bad.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-sec", "||bad.example^\n||other.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let t0 = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let aid_ok = "cc00000000000001";
    let mut q_allow = q_with(&s, "boot-hl", 2, t0, "p-headless", "ok.example", "allow", Value::Null, Some(aid_ok));
    q_allow["client_ip"] = json!("10.90.0.1");
    q_allow["lookups"] = json!([{
        "provider": "q9",
        "verdict": "clean",
        "cached": false,
        "obtained_at": ts(t0),
        "gen": cache_gen,
        "ms": 1,
        "timed_out": false,
        "retry": false
    }]);
    let mut q_fb = q_with(
        &s,
        "boot-hl",
        3,
        t0,
        "p-headless-nolookup",
        "false-blocked.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "false-blocked.example", "kind": "subs", "stage": "query"}),
        Some(aid_ok),
    );
    q_fb["client_ip"] = json!("10.90.0.2");
    q_fb["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
    q_fb["answers"] = json!(["198.51.100.1"]);

    s.post(vec![
        ev("boot-hl", 1, t0, "activation_started", json!({
            "attempt_id": aid_ok,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1
        })),
        q_allow,
        q_fb,
        ev("boot-hl", 4, t0, "activation_completed", json!({
            "attempt_id": aid_ok,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 4
        })),
    ])
    .await;
    s.drain().await;

    let w_ok = window_row(&s, aid_ok).await;
    assert_eq!(w_ok["status"], "checked", "head-less bundles must skip, not mark unavailable: {w_ok}");
    assert_eq!(w_ok["checked_count"], 2, "{w_ok}");
    assert_eq!(w_ok["determined_count"], 2, "{w_ok}");
    assert_eq!(w_ok["false_blocks"], 1, "{w_ok}");

    // A head that IS named in `manifest.bundles` (`b1_t2`, uncached in `ReplayCaches`) whose
    // version row is missing from storage must still mark the window `unavailable`.
    save(&s.c, "f-sec", "||bad.example^\n||other.example^\n||third.example^\n").await;
    let b1_t2 = build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t).await;
    let b1_t2_del = b1_t2.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("DELETE FROM bundle_versions WHERE head_id = ?1", [b1_t2_del])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let aid_missing = "cc00000000000002";
    let mut q_m = q_with(&s, "boot-hl", 12, t0, "p-headless", "ok.example", "allow", Value::Null, Some(aid_missing));
    q_m["client_ip"] = json!("10.90.0.1");
    s.post(vec![
        ev("boot-hl", 11, t0, "activation_started", json!({
            "attempt_id": aid_missing,
            "previous_object": obj_t,
            "target_object": obj_t2,
            "seq_start": 11
        })),
        q_m,
        ev("boot-hl", 13, t0, "activation_completed", json!({
            "attempt_id": aid_missing,
            "previous_object": obj_t,
            "target_object": obj_t2,
            "seq_start": 11,
            "seq_end": 13
        })),
    ])
    .await;
    s.drain().await;

    let w_m = window_row(&s, aid_missing).await;
    assert_eq!(
        w_m["status"], "unavailable",
        "named bundle head missing from storage must remain unavailable: {w_m}"
    );
}

/// 33. SSD-less edges and edges with `versions.not_loaded.verdict_sets` do not consult the
/// verdict set: uncached live lookups and `not_loaded` verdict sets decide from the logged lookup
/// rather than raising false `transition_false_allow` or `transition_false_block` alerts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssd_less_and_not_loaded_verdict_sets_decide_from_live_lookup() {
    let s = Setup::new(None).await;
    // Its synchronous lookup provider renders once the edge has reported the module.
    s.edge.report_modules(&s.c).await;
    s.c.state.clock.pin(true);
    put_entity(
        &s.c,
        "lookup-providers",
        "q9",
        json!({
            "id": "q9",
            "name": "Quad9",
            "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"pointer": "/risk", "block_if": ">= 7"}},
            "fail_mode": "open",
            "scope": {"exclude_bundles": [], "qtypes": ["A"]},
            "cache": {"clean_ttl_s": 86400, "block_ttl_s": 86400, "unknown_ttl_s": 86400},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p-nl",
        json!({
            "id": "p-nl",
            "name": "NoSet",
            "allow": [],
            "block": ["b1"],
            "block_response": {"type": "nxdomain", "ttl": 10},
            "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]
        }),
    )
    .await;
    put_entity(
        &s.c,
        "clients",
        "c-nl",
        json!({"id": "c-nl", "name": "c-nl", "profile": "p-nl", "source_ips": ["10.0.0.2/32"]}),
    )
    .await;

    save(&s.c, "f-sec", "||unrelated.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    publish_verdict_set(
        &s,
        "q9",
        &[
            ("set-blocks.example", Some("block")),
            ("set-cleans.example", Some("clean")),
        ],
    )
    .await;
    let (obj_o, _) = publish_now(&s).await;

    save(&s.c, "f-sec", "||unrelated2.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let cache_gen: String = s
        .scalar_core("SELECT cache_generation FROM lookup_providers WHERE id = 'q9'")
        .await;
    let set_obtained_str: String = s
        .scalar_core("SELECT obtained_at FROM lookup_verdicts WHERE provider_id = 'q9' AND name = 'set-blocks.example'")
        .await;
    let set_obtained: Timestamp = set_obtained_str.parse().unwrap();
    let older_at = set_obtained - jiff::SignedDuration::from_secs(60);
    let q_at = set_obtained + jiff::SignedDuration::from_secs(10);

    let aid = "dd00000000000001";
    let lookup_item = |verdict: &str, cached: bool, at: Timestamp| {
        json!([{
            "provider": "q9",
            "verdict": verdict,
            "cached": cached,
            "obtained_at": ts(at),
            "gen": cache_gen,
            "ms": 1,
            "timed_out": false,
            "retry": false
        }])
    };
    // (a) SSD-less edge WITHOUT `not_loaded`: set holds Block, live uncached lookup says Clean -> Equal.
    let mut q_live_clean = q_with(&s, "boot-nl", 2, q_at, "p-nl", "set-blocks.example", "allow", Value::Null, Some(aid));
    q_live_clean["lookups"] = lookup_item("clean", false, q_at);
    // (b) SSD-less edge WITHOUT `not_loaded`: set holds Clean, live uncached lookup says Block -> Equal.
    let mut q_live_block = q_with(
        &s,
        "boot-nl",
        3,
        q_at,
        "p-nl",
        "set-cleans.example",
        "block",
        json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"}),
        Some(aid),
    );
    q_live_block["lookups"] = lookup_item("block", false, q_at);
    // (c) `versions.not_loaded.verdict_sets = ["q9"]` with older cached RAM Clean vs newer unloaded
    //     Block set -> set skipped, decided from logged RAM Clean -> Equal (no false allow).
    let mut q_not_loaded_ram = q_with(&s, "boot-nl", 4, q_at, "p-nl", "set-blocks.example", "allow", Value::Null, Some(aid));
    q_not_loaded_ram["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});
    q_not_loaded_ram["lookups"] = lookup_item("clean", true, older_at);
    // (d) `versions.not_loaded.verdict_sets = ["q9"]` with live uncached Block vs Clean set -> Equal.
    let mut q_not_loaded_live = q_with(
        &s,
        "boot-nl",
        5,
        q_at,
        "p-nl",
        "set-cleans.example",
        "block",
        json!({"step": 4, "provider": "q9", "kind": "lookup", "stage": "query"}),
        Some(aid),
    );
    q_not_loaded_live["versions"]["not_loaded"] = json!({"verdict_sets": ["q9"]});
    q_not_loaded_live["lookups"] = lookup_item("block", false, q_at);

    s.post(vec![
        ev("boot-nl", 1, q_at, "activation_started", json!({
            "attempt_id": aid,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1
        })),
        q_live_clean,
        q_live_block,
        q_not_loaded_ram,
        q_not_loaded_live,
        ev("boot-nl", 6, q_at, "activation_completed", json!({
            "attempt_id": aid,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 6
        })),
    ])
    .await;
    s.drain().await;

    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["checked_count"], 4, "{w}");
    assert_eq!(w["determined_count"], 4, "{w}");
    assert_eq!(w["indeterminate_count"], 0, "{w}");
    assert_eq!(w["false_blocks"], 0, "set-less live blocks must not raise false blocks: {w}");
    assert_eq!(w["false_allows"], 0, "set-less live/RAM allows must not raise false allows: {w}");
    assert!(alerts_of_kind(&s, "transition_false_block").await.is_empty());
    assert!(alerts_of_kind(&s, "transition_false_allow").await.is_empty());
}

/// 34. Per-window error isolation, backoff, and time-bounded partition scanning:
/// - An unreadable hour partition at `now - 10h` is never opened by a window at `now`, so the
///   healthy window checks cleanly and raises its alert in the same turn.
/// - A window whose time range covers the unreadable partition fails, records `error_count = 1`
///   and a future `retry_after`, does NOT block later windows in the same turn, and succeeds once
///   the partition is fixed and the clock advances past `retry_after`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn window_error_isolation_partition_bounds_and_backoff() {
    let s = Setup::new(None).await;
    s.c.state.clock.pin(true);
    let now = s.c.state.clock.now();
    let t_old = now - jiff::SignedDuration::from_hours(10);
    let t_now = now - jiff::SignedDuration::from_secs(30);

    save(&s.c, "f-sec", "||o.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||t.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    // Create a corrupt SQLite file in the `t_old` hour partition so any attempt to open it fails.
    let old_hour = picket_core::logs::partition::hour_start(&t_old);
    let old_key = picket_core::logs::partition::hour_key(&old_hour);
    let logs_dir = s.c.state.data_dir.join("logs");
    std::fs::create_dir_all(&logs_dir).unwrap();
    let bad_path = logs_dir.join(format!("{old_key}.db"));
    std::fs::write(&bad_path, b"not a sqlite database").unwrap();

    // Window 1 (`aid_bad`) sits at `t_old` (ordered first by `started_at`); window 2 (`aid_good`)
    // sits at `t_now` and has a false block.
    let aid_bad = "ee00000000000001";
    let aid_good = "ee00000000000002";
    let mut q_good = q_with(
        &s,
        "boot-iso",
        21,
        t_now,
        "p1",
        "neither-blocks.example",
        "block",
        json!({"step": 3, "bundle": "b1", "key": "neither-blocks.example", "kind": "subs", "stage": "query"}),
        Some(aid_good),
    );
    q_good["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
    q_good["answers"] = json!(["198.51.100.1"]);

    s.post(vec![
        ev("boot-iso", 1, t_old, "activation_started", json!({
            "attempt_id": aid_bad,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1
        })),
        ev("boot-iso", 2, t_old, "activation_completed", json!({
            "attempt_id": aid_bad,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 2
        })),
        ev("boot-iso", 20, t_now, "activation_started", json!({
            "attempt_id": aid_good,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 20
        })),
        q_good,
        ev("boot-iso", 22, t_now, "activation_completed", json!({
            "attempt_id": aid_good,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 20,
            "seq_end": 22
        })),
    ])
    .await;

    // `run_pending` must isolate `aid_bad`'s partition open error, back it off, AND finish
    // `aid_good` in the very same turn without ever opening `bad_path`.
    let n = picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(n, 1, "healthy window succeeded despite earlier failing window");
    let w_good = window_row(&s, aid_good).await;
    assert_eq!(w_good["status"], "checked", "{w_good}");
    assert_eq!(w_good["false_blocks"], 1, "{w_good}");
    assert_eq!(alerts_of_kind(&s, "transition_false_block").await.len(), 1);

    let (bad_status, err_count, retry_after): (String, i64, Option<String>) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT status, error_count, retry_after FROM activation_windows WHERE attempt_id = ?1",
                [aid_bad],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(bad_status, "pending");
    assert_eq!(err_count, 1);
    assert!(retry_after.is_some(), "failing window must be backed off");

    // `drain()` must return immediately (0) while `aid_bad` is backed off.
    assert_eq!(picket_core::logs::transition_check::drain(&s.c.state).await.unwrap(), 0);

    // Repair the corrupt partition and expire `retry_after` to simulate time passing past the 30s
    // backoff: `aid_bad` checks cleanly and resets `error_count` / `retry_after`.
    std::fs::remove_file(&bad_path).unwrap();
    let past_retry = ts(now - jiff::SignedDuration::from_secs(1));
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "UPDATE activation_windows SET retry_after = ?2 WHERE attempt_id = ?1",
                params![aid_bad, past_retry],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.drain().await;
    let (bad_status2, err_count2, retry_after2): (String, i64, Option<String>) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT status, error_count, retry_after FROM activation_windows WHERE attempt_id = ?1",
                [aid_bad],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(bad_status2, "checked");
    assert_eq!(err_count2, 0);
    assert!(retry_after2.is_none());
}

/// 35. Covers:
/// - (a) Reclassify hitting an unavailable leftover bundle head sets `leftover_unavailable` so
///   the following normal pass (with 0 new rows) moves the closed window to `unavailable`, NOT
///   `checked`.
/// - (b) `raise_exact_count_in` announces the exact stored alert `count` across multi-batch false
///   blocks (matching `alerts.count`).
/// - (c) Open windows whose start and latest query have both aged past `query_logs` retention
///   release their pins and expire in `EdgesRetention`, whereas open windows with a recent
///   `last_query_at` remain pinned and alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reclassify_unavailable_leftover_head_exact_count_and_stale_open_timeout() {
    let s = Setup::new(None).await;
    s.c.state.clock.pin(true);
    let now = s.c.state.clock.now();
    let t0 = now - jiff::SignedDuration::from_secs(60);

    // O: blocks nothing relevant.
    save(&s.c, "f-sec", "||o-only.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;

    // T1 (leftover whose bundle head we will delete while keeping its manifest): blocks fb.example.
    save(&s.c, "f-sec", "||fb.example^\n").await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;

    // T2: does not block fb.example.
    save(&s.c, "f-sec", "||t2-only.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    // Subscribe to UI alert events before raising to verify announced `count` == stored `count`.
    let mut ui_rx = s.c.state.events.subscribe();

    // (a)+(b): Closed `after_degraded` window B checks 2 false blocks in two batches, then a late
    // predecessor A introduces leftover T1 whose bundle head row has been removed.
    let aid_a = "ff00000000000001";
    let aid_b = "ff00000000000002";
    let make_fb = |seq: u64, name: &str| {
        let mut q = q_with(
            &s,
            "boot-u",
            seq,
            t0,
            "p1",
            name,
            "block",
            json!({"step": 3, "bundle": "b1", "key": name, "kind": "subs", "stage": "query"}),
            Some(aid_b),
        );
        q["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
        q["answers"] = json!(["198.51.100.1"]);
        q
    };
    s.post(vec![
        ev("boot-u", 20, t0, "activation_started", json!({
            "attempt_id": aid_b,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "mode": "after_degraded",
            "seq_start": 20
        })),
        make_fb(21, "fb.example"),
    ])
    .await;
    s.drain().await;

    // Second false block arrives in a later batch + closes B: exact count must be 2 in both DB
    // and announced UI event (never 1 + 1 drifted or stale).
    s.post(vec![
        make_fb(22, "fb.example"),
        ev("boot-u", 23, t0, "activation_completed", json!({
            "attempt_id": aid_b,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "seq_end": 23
        })),
    ])
    .await;
    s.drain().await;

    let alerts_b = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(alerts_b.len(), 1, "{alerts_b:?}");
    let stored_count: i64 = s
        .scalar_core(&format!("SELECT count FROM alerts WHERE id = {}", alerts_b[0].0))
        .await;
    assert_eq!(stored_count, 2);
    s.c.state.events.flush_coalesced();
    let mut announced_counts = Vec::new();
    while let Ok(ev) = ui_rx.try_recv() {
        if ev.kind == "alert"
            && let Some(arr) = ev.data.get("alerts").and_then(Value::as_array)
        {
            for a in arr {
                if a.get("kind").and_then(Value::as_str) == Some("transition_false_block")
                    && let Some(cnt) = a.get("count").and_then(Value::as_i64)
                {
                    announced_counts.push(cnt);
                }
            }
        }
    }
    assert_eq!(
        announced_counts.last().copied(),
        Some(2),
        "announced alert count must equal stored count 2: {announced_counts:?}"
    );

    // Delete T1's bundle head row (keeping T1's manifest in `edge_manifests`), then deliver late
    // predecessor A so B schedules leftover reclassification against T1 with 0 new rows past cursor.
    let b1_t1_del = b1_t1.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("DELETE FROM bundle_versions WHERE head_id = ?1", [b1_t1_del])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.post(vec![ev("boot-u", 10, t0, "activation_started", json!({
        "attempt_id": aid_a,
        "previous_object": obj_o,
        "target_object": obj_t1,
        "seq_start": 10
    }))])
    .await;
    s.drain().await;

    let w_b = window_row(&s, aid_b).await;
    assert_eq!(
        w_b["status"], "unavailable",
        "closed window whose leftover reclassify hit unavailable bundle head must end unavailable, not checked: {w_b}"
    );

    // (c) Open windows past log retention: one with no recent queries unpins & expires; one with
    // a recent `last_query_at` stays pinned & alive.
    let old_ts = ts(now - jiff::SignedDuration::from_hours(24 * 10));
    let recent_ts = ts(now - jiff::SignedDuration::from_secs(60));
    let cutoff = ts(now - jiff::SignedDuration::from_hours(72));
    let aid_stale = "ff00000000000003";
    let aid_active = "ff00000000000004";
    let (e_id, o_id, t1_id, t2_id) = (s.edge.id.clone(), obj_o.clone(), obj_t1.clone(), obj_t2.clone());
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO activation_windows(
                     edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                     start_seq, started_at, last_query_at, status, dirty
                 ) VALUES
                     (?1, ?2, 'boot-old-1', 'attempt', ?4, ?5, 1, ?7, NULL, 'open', 0),
                     (?1, ?3, 'boot-old-2', 'attempt', ?4, ?6, 1, ?7, ?8, 'open', 0)",
                params![e_id, aid_stale, aid_active, o_id, t1_id, t2_id, old_ts, recent_ts],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let pinned = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(picket_core::logs::transition_check::pinned_revisions(
                c, &cutoff,
            )?)
        })
        .await
        .unwrap();
    assert!(
        !pinned.boots.contains(&(s.edge.id.clone(), "boot-old-1".into())),
        "stale open window past retention must not pin its boot/revisions: {pinned:?}"
    );
    assert!(
        pinned.boots.contains(&(s.edge.id.clone(), "boot-old-2".into())),
        "open window with recent last_query_at must remain pinned: {pinned:?}"
    );
    assert!(pinned.manifests.contains(&obj_t2));

    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    let remaining: Vec<String> = s
        .c
        .state
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT attempt_id FROM activation_windows WHERE attempt_id IN (?1, ?2) ORDER BY attempt_id",
            )?;
            let rows = st
                .query_map([aid_stale, aid_active], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await
        .unwrap();
    assert_eq!(remaining, vec![aid_active.to_string()]);
}

/// 36. Pre-boundary query bounds & bounded partition-scan pagination:
/// - (a) Dropped `activation_started`: a query at `now - 4h` ingested BEFORE `activation_completed`
///   at `now` is preserved in `activation_query_bounds`, attached to the new window on close, and
///   evaluated instead of being skipped.
/// - (b) Even without a row in `activation_query_bounds` (e.g. restored logs), a close-only window
///   (`start_seen = 0`) leaves its lower bound open and recovers the earlier query.
/// - (c) A sparse window spanning 55 hourly partitions (> `MAX_PARTITION_CACHE` and
///   > `MAX_PARTITIONS_PER_PAGE`) makes resumable multi-page progress via `scan_hour`, catches a
///   violation in the last hour, and a later query arriving in an earlier already-scanned hour
///   resets `scan_hour` and is still caught.
/// - (d) Stale unmatched rows in `activation_query_bounds` expire under `EdgesRetention`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_boundary_query_bounds_and_bounded_partition_scan_pagination() {
    let s = Setup::new(None).await;
    s.c.state.clock.pin(true);
    let now = s.c.state.clock.now();

    save(&s.c, "f-sec", "||both-blocked.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||both-blocked.example^\n||extra-t.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let make_false_allow = |boot: &str, seq: u64, at: jiff::Timestamp, aid: &str| {
        let mut q = q_with(
            &s,
            boot,
            seq,
            at,
            "p1",
            "both-blocked.example",
            "allow",
            json!(null),
            Some(aid),
        );
        q["upstream"] = json!({"server": "1.1.1.1:53", "ms": 2});
        q["answers"] = json!(["198.51.100.1"]);
        q
    };

    // (a) Dropped `activation_started`: query at `now - 4h` arrives BEFORE `activation_completed`
    // at `now`. Bounds are staged in `activation_query_bounds`, consumed on close, and the false
    // allow is caught.
    let aid_pre = "aa11000000000001";
    let t_q_early = now - jiff::SignedDuration::from_hours(4);
    let t_close = now;
    let q_early = make_false_allow("boot-pre", 10, t_q_early, aid_pre);
    s.post(vec![q_early]).await;

    let staged_count: i64 = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT count(*) FROM activation_query_bounds WHERE attempt_id = ?1",
                [aid_pre],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(staged_count, 1, "unmatched query must record pending bounds");

    s.post(vec![ev("boot-pre", 20, t_close, "activation_completed", json!({
        "attempt_id": aid_pre,
        "previous_object": obj_o,
        "target_object": obj_t,
        "seq_start": 1,
        "seq_end": 20
    }))])
    .await;

    let remaining_staged: i64 = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT count(*) FROM activation_query_bounds WHERE attempt_id = ?1",
                [aid_pre],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        remaining_staged, 0,
        "creating the window must consume pending bounds"
    );

    s.drain().await;
    let w_pre = window_row(&s, aid_pre).await;
    assert_eq!(w_pre["status"], "checked", "{w_pre}");
    assert_eq!(w_pre["checked_count"], 1, "{w_pre}");
    assert_eq!(w_pre["false_allows"], 1, "{w_pre}");
    let fa_pre = s
        .alert(&format!("transition_false_allow:{}:{aid_pre}", s.edge.id))
        .await
        .expect("false allow raised despite dropped activation_started");
    assert_eq!(fa_pre["count"], 1);

    // (b) Close-only recovery even when `activation_query_bounds` has no row (`start_seen = 0`).
    let aid_no_bounds = "aa11000000000002";
    let q_early2 = make_false_allow("boot-pre2", 10, t_q_early, aid_no_bounds);
    s.post(vec![q_early2]).await;
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "DELETE FROM activation_query_bounds WHERE attempt_id = ?1",
                [aid_no_bounds],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    s.post(vec![ev("boot-pre2", 20, t_close, "activation_completed", json!({
        "attempt_id": aid_no_bounds,
        "previous_object": obj_o,
        "target_object": obj_t,
        "seq_start": 1,
        "seq_end": 20
    }))])
    .await;
    s.drain().await;
    let w_nb = window_row(&s, aid_no_bounds).await;
    assert_eq!(w_nb["status"], "checked", "{w_nb}");
    assert_eq!(w_nb["checked_count"], 1, "{w_nb}");
    assert_eq!(w_nb["false_allows"], 1, "{w_nb}");

    // (c) Sparse window spanning 55 hourly partitions (> MAX_PARTITION_CACHE=32 and
    // > MAX_PARTITIONS_PER_PAGE=48): persists `scan_hour` across pages and resumes without
    // rescanning, then catches a late query in an earlier hour by resetting `scan_hour`.
    let aid_sparse = "aa11000000000003";
    let span_hours: i64 = 55;
    let t_start = now - jiff::SignedDuration::from_hours(span_hours);
    let store = s.c.state.logs.writer().store().clone();
    tokio::task::spawn_blocking(move || {
        for h in 0..=span_hours {
            let hour = t_start
                .checked_add(jiff::SignedDuration::from_hours(h))
                .unwrap();
            let _ = store.open(&hour, true).unwrap().unwrap();
        }
    })
    .await
    .unwrap();

    let q_last = make_false_allow("boot-sparse", 100, now, aid_sparse);
    s.post(vec![
        ev("boot-sparse", 1, t_start, "activation_started", json!({
            "attempt_id": aid_sparse,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1
        })),
        q_last,
        ev("boot-sparse", 200, now, "activation_completed", json!({
            "attempt_id": aid_sparse,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 200
        })),
    ])
    .await;

    // First single step visits MAX_PARTITIONS_PER_PAGE (48) empty partitions and persists scan_hour.
    let stepped1 = picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(stepped1, 1);
    let (st1, sh1): (String, Option<String>) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT status, scan_hour FROM activation_windows WHERE attempt_id = ?1",
                [aid_sparse],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(st1, "pending", "sparse window should paginate across partition batches");
    assert!(
        sh1.is_some(),
        "first sparse page must persist scan_hour progress"
    );

    // Second step resumes from scan_hour, visits remaining partitions, finds the violation in the
    // final hour, clears scan_hour, and marks the window checked.
    let stepped2 = picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(stepped2, 1);
    let (st2, sh2): (String, Option<String>) = s
        .c
        .state
        .db
        .read(move |c| {
            Ok::<_, anyhow::Error>(c.query_row(
                "SELECT status, scan_hour FROM activation_windows WHERE attempt_id = ?1",
                [aid_sparse],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(st2, "checked");
    assert!(sh2.is_none(), "completed scan must clear scan_hour");
    let w_sp = window_row(&s, aid_sparse).await;
    assert_eq!(w_sp["checked_count"], 1, "{w_sp}");
    assert_eq!(w_sp["false_allows"], 1, "{w_sp}");

    // Late query arriving in hour 2 (far earlier than the previous scan frontier) re-dirties and is caught.
    let t_late_early = t_start + jiff::SignedDuration::from_hours(2);
    let q_late = make_false_allow("boot-sparse", 101, t_late_early, aid_sparse);
    s.post(vec![q_late]).await;
    s.drain().await;
    let w_sp2 = window_row(&s, aid_sparse).await;
    assert_eq!(w_sp2["status"], "checked", "{w_sp2}");
    assert_eq!(w_sp2["checked_count"], 2, "{w_sp2}");
    assert_eq!(w_sp2["false_allows"], 2, "{w_sp2}");

    // (d) Stale unmatched bounds row expires under EdgesRetention.
    let old_bound_ts = ts(now - jiff::SignedDuration::from_hours(24 * 10));
    let aid_stale_bound = "aa11000000000004";
    let e_id = s.edge.id.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO activation_query_bounds(edge_id, attempt_id, first_query_at, last_query_at)
                 VALUES (?1, ?2, ?3, ?3)",
                params![e_id, aid_stale_bound, old_bound_ts],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    run_hook(&s, &EdgesRetention::of(&s.c.state)).await;
    let stale_left: i64 =
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT count(*) FROM activation_query_bounds WHERE attempt_id = ?1",
                    [aid_stale_bound],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
    assert_eq!(stale_left, 0, "stale unmatched bounds must expire on retention");
}

/// #130: With a legacy-only clean row in neighbour `1970-01-01T00.db` and a duplicate key whose
/// canonical copy in `1969-12-31T23.db` is `'allow'` (false allow) while its legacy neighbour copy
/// in `1970-01-01T00.db` is `'block'`, activation replay must report `checked_count == 2` and
/// `false_allows == 1` — proving both legacy-only inclusion and canonical-wins deduplication for
/// `events` and `transition_only` rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_epoch_duplicate_keys_across_partitions_count_once_in_activation_replay() {
    let s = Setup::new(None).await;
    save(&s.c, "f-sec", "||both-blocked.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_o, _) = publish_now(&s).await;
    save(&s.c, "f-sec", "||both-blocked.example^\n||extra-t.example^\n").await;
    build(&s.c, "b1").await.unwrap();
    let (obj_t, _) = publish_next(&s, &obj_o).await;

    let store = s.c.state.logs.writer().store().clone();
    let h_23: jiff::Timestamp = "1969-12-31T23:00:00Z".parse().unwrap();
    let h_00: jiff::Timestamp = "1970-01-01T00:00:00Z".parse().unwrap();
    let t_start = "1969-12-31T23:59:50.000000Z";
    let t_ok = "1969-12-31T23:59:59.400000Z";
    let t_fa = "1969-12-31T23:59:59.500000Z";
    let t_close = "1970-01-01T00:00:05.000000Z";
    let boot = "boot-pre-dup";
    let aid_ev = "aa22000000000001";
    let aid_tr = "aa22000000000002";

    {
        let p23 = store.open(&h_23, true).unwrap().unwrap();
        let p00 = store.open(&h_00, true).unwrap().unwrap();
        // 1. `events` case: legacy-only seq 10 (equal) in `00.db`, canonical seq 11 ('allow' ->
        // false allow) in `23.db`, and differing duplicate seq 11 ('block' -> equal) in `00.db`.
        for (p, seq, ts_s, qname, decision) in [
            (&p00, 10i64, t_ok, "clean.example", "allow"),
            (&p23, 11i64, t_fa, "both-blocked.example", "allow"),
            (&p00, 11i64, t_fa, "both-blocked.example", "block"),
        ] {
            p.conn
                .execute(
                    "INSERT INTO events(
                         edge_id, boot, seq, ts, listener, proto, client_ip, device, profile,
                         qname, qtype, rcode, decision, answers_json, targets_json, cname_json,
                         lookups_json, selected, attempt_id
                     ) VALUES (?1, ?2, ?3, ?4, 'lan-dns', 'udp', '192.0.2.10', 'tablet', 'p1',
                               ?5, 'A', 'NOERROR', ?6, '[]', '[]', '[]', '[]',
                               'listener_endpoint', ?7)",
                    params![s.edge.id, boot, seq, ts_s, qname, decision, aid_ev],
                )
                .unwrap();
        }
        // 2. `transition_only` case: legacy-only seq 20 (equal) in `00.db`, canonical seq 21
        // ('allow' -> false allow) in `23.db`, and differing duplicate seq 21 ('block') in `00.db`.
        for (p, seq, ts_s, qname, decision) in [
            (&p00, 20i64, t_ok, "clean-t.example", "allow"),
            (&p23, 21i64, t_fa, "both-blocked.example", "allow"),
            (&p00, 21i64, t_fa, "both-blocked.example", "block"),
        ] {
            p.conn
                .execute(
                    "INSERT INTO transition_only(
                         edge_id, boot, seq, ts, listener, proto, client_ip, device, profile,
                         qname, qtype, rcode, decision, answers_json, targets_json, cname_json,
                         lookups_json, selected, attempt_id
                     ) VALUES (?1, ?2, ?3, ?4, 'lan-dns', 'udp', '192.0.2.10', 'tablet', 'p1',
                               ?5, 'A', 'NOERROR', ?6, '[]', '[]', '[]', '[]',
                               'listener_endpoint', ?7)",
                    params![s.edge.id, boot, seq, ts_s, qname, decision, aid_tr],
                )
                .unwrap();
            p.conn
                .execute(
                    "INSERT INTO transition_only_seen(edge_id, boot, seq, attempt_id, kept)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    params![s.edge.id, boot, seq, aid_tr],
                )
                .unwrap();
        }
        p23.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 1, 0)",
                params![s.edge.id, aid_tr],
            )
            .unwrap();
        p00.conn
            .execute(
                "INSERT INTO transition_only_totals(edge_id, attempt_id, kept, not_kept)
                 VALUES (?1, ?2, 2, 0)",
                params![s.edge.id, aid_tr],
            )
            .unwrap();
    }

    {
        let eid = s.edge.id.clone();
        let o = obj_o.clone();
        let t = obj_t.clone();
        s.c.state
            .db
            .write(move |c| {
                for (i, aid) in [aid_ev, aid_tr].into_iter().enumerate() {
                    let base_seq = (i as i64) * 100 + 1;
                    c.execute(
                        "INSERT INTO activation_windows(
                             edge_id, attempt_id, boot, kind, prev_object_id, target_object_id,
                             start_seq, end_seq, started_at, start_seen, closed_at, close_reason,
                             first_query_at, last_query_at, status, dirty
                         ) VALUES (?1, ?2, ?3, 'attempt', ?4, ?5, ?6, ?7, ?8, 1, ?9, 'completed',
                                   ?10, ?11, 'pending', 1)",
                        params![
                            eid,
                            aid,
                            boot,
                            o,
                            t,
                            base_seq,
                            base_seq + 50,
                            t_start,
                            t_close,
                            t_ok,
                            t_fa
                        ],
                    )?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    s.drain().await;

    for (label, aid) in [("events", aid_ev), ("transition_only", aid_tr)] {
        let w = window_row(&s, aid).await;
        assert_eq!(w["status"], "checked", "{label}: {w}");
        assert_eq!(
            w["checked_count"], 2,
            "{label}: two distinct keys with one cross-partition duplicate must check 2 rows, not 3: {w}"
        );
        assert_eq!(
            w["false_allows"], 1,
            "{label}: duplicate false allow must count once, not twice: {w}"
        );
    }
    let tr_kept: i64 =
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT transition_only_count FROM activation_windows WHERE attempt_id = ?1",
                    [aid_tr],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
    assert_eq!(
        tr_kept, 2,
        "transition_only_count after replay must reflect 2 distinct keys, not 3"
    );
}
