//! Windows whose events or queries arrive late or out of order: reversed boundaries, late
//! predecessors and starts, retried late queries, `after_degraded` leftovers across failures and
//! new boots, and boots reopened by a later hello.

use super::*;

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
    assert_eq!(
        w_new["status"], "open",
        "late start must not close newer window: {w_new}"
    );
    assert_eq!(w_new["leftover_objects"], json!([obj_t1]), "{w_new}");
    let new_end_seq: Option<i64> =
        s.c.state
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
    let old_end_seq: Option<i64> =
        s.c.state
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
    let (state, count): (String, i64) =
        s.c.state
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
    let b_reason =
        json!({"step": 3, "bundle": "b1", "key": "leftover-only.example", "kind": "subs", "stage": "query"});

    // Deliver the newer `after_degraded` window FIRST (before predecessor `aid_pred` arrives).
    s.post(vec![
        ev(
            "boot-1",
            20,
            t0 + jiff::SignedDuration::from_millis(20),
            "activation_started",
            json!({
                "attempt_id": aid_next,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "mode": "after_degraded"
            }),
        ),
        q_with(
            &s,
            "boot-1",
            21,
            t0 + jiff::SignedDuration::from_millis(25),
            "p-reclass",
            "leftover-only.example",
            "block",
            b_reason.clone(),
            Some(aid_next),
        ),
        q_with(
            &s,
            "boot-1",
            22,
            t0 + jiff::SignedDuration::from_millis(30),
            "p-reclass",
            "leftover-only.example",
            "block",
            b_reason,
            Some(aid_next),
        ),
        ev(
            "boot-1",
            23,
            t0 + jiff::SignedDuration::from_millis(35),
            "activation_completed",
            json!({
                "attempt_id": aid_next,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "seq_end": 23
            }),
        ),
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
    assert_eq!(
        fb_before[0].2["leftover_revisions"],
        json!([]),
        "{:?}",
        fb_before[0].2
    );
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
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_pred,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10
            }),
        ),
        ev(
            "boot-1",
            12,
            t0 + jiff::SignedDuration::from_millis(5),
            "activation_failed",
            json!({
                "attempt_id": aid_pred,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10,
                "seq_end": 12,
                "published": true
            }),
        ),
    ])
    .await;
    s.drain().await;

    // `aid_next` must now be classified as mixed-state with T1, without recounting or reopening.
    let w_after = window_row(&s, aid_next).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(w_after["checked_count"], 2, "{w_after}");
    assert_eq!(w_after["false_blocks"], 2, "{w_after}");
    let edge_id = s.edge.id.clone();
    let (mixed_flag, mixed_revs_s, lcur): (i64, String, Option<String>) =
        s.c.state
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
    assert_eq!(
        serde_json::from_str::<Value>(&mixed_revs_s).unwrap(),
        json!([obj_t1])
    );
    assert!(lcur.is_none(), "reclassification cursor cleared once finished");

    let (alert_state, alert_count, alert_title, alert_details_s): (String, i64, String, String) =
        s.c.state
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
    assert_eq!(
        alert_state, "resolved",
        "reclassification must not reopen resolved alert"
    );
    assert_eq!(alert_count, 2, "reclassification must not increment alert count");
    assert!(alert_title.contains("mixed-state"), "{alert_title}");
    assert!(alert_title.contains(&short(&obj_t1)), "{alert_title}");
    let alert_details: Value = serde_json::from_str(&alert_details_s).unwrap();
    assert_eq!(alert_details["mixed_state"], true, "{alert_details}");
    assert_eq!(
        alert_details["leftover_revisions"],
        json!([obj_t1]),
        "{alert_details}"
    );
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
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
            }),
        ),
        ev(
            "boot-1",
            11,
            t0 + jiff::SignedDuration::from_millis(5),
            "activation_failed",
            json!({
                "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1,
                "seq_start": 10, "seq_end": 11, "published": true
            }),
        ),
    ])
    .await;
    s.drain().await;

    // A2 (after_degraded, O -> T2) supersedes A1 and inherits [T1], then fails BEFORE publishing.
    s.post(vec![
        ev(
            "boot-1",
            20,
            t0 + jiff::SignedDuration::from_millis(10),
            "activation_started",
            json!({
                "attempt_id": aid2, "previous_object": obj_o, "target_object": obj_t2,
                "seq_start": 20, "mode": "after_degraded"
            }),
        ),
        ev(
            "boot-1",
            21,
            t0 + jiff::SignedDuration::from_millis(15),
            "activation_failed",
            json!({
                "attempt_id": aid2, "previous_object": obj_o, "target_object": obj_t2,
                "seq_start": 20, "seq_end": 21, "published": false
            }),
        ),
    ])
    .await;
    s.drain().await;

    assert_eq!(window_row(&s, aid1).await["status"], "checked");
    let w2 = window_row(&s, aid2).await;
    assert_eq!(
        w2["status"], "open",
        "after_degraded failed_before_publish must stay open: {w2}"
    );
    assert_eq!(w2["close_reason"], "failed_before_publish", "{w2}");
    assert_eq!(w2["leftover_objects"], json!([obj_t1]), "{w2}");

    // Age manifests/configs/bundles past retention and run retention hooks: T1 must stay pinned!
    let ancient = ts(Timestamp::now() - jiff::SignedDuration::from_hours(24 * 60));
    let a2 = ancient.clone();
    s.c.state
        .db
        .write(move |c| {
            c.execute("UPDATE edge_manifests SET published_at = ?1", [&a2])?;
            c.execute(
                "UPDATE edge_configs SET published_at = ?1, last_used_at = ?1",
                [&a2],
            )?;
            c.execute(
                "UPDATE bundle_versions SET published_at = ?1, superseded_at = ?1, last_used_at = NULL",
                [&a2],
            )?;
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
                    c.query_row(
                        "SELECT count(*) FROM edge_manifests WHERE manifest_id = ?1",
                        [mo],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM edge_configs WHERE config_id = ?1",
                        [co],
                        |r| r.get(0),
                    )?,
                    c.query_row(
                        "SELECT count(*) FROM bundle_versions WHERE head_id = ?1",
                        [bh],
                        |r| r.get(0),
                    )?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(t1_present, (1, 1, 1), "T1 must remain pinned by open A2");

    // Next after_degraded retry A3 (without explicit leftover_objects) inherits [T1] ONLY
    // (not unpublished T2!) and closes A2.
    s.post(vec![
        ev(
            "boot-1",
            30,
            t0 + jiff::SignedDuration::from_millis(20),
            "activation_started",
            json!({
                "attempt_id": aid3, "previous_object": obj_o, "target_object": obj_t3,
                "seq_start": 30, "mode": "after_degraded"
            }),
        ),
        ev(
            "boot-1",
            31,
            t0 + jiff::SignedDuration::from_millis(25),
            "activation_completed",
            json!({
                "attempt_id": aid3, "previous_object": obj_o, "target_object": obj_t3,
                "seq_start": 30, "seq_end": 31
            }),
        ),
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
        q_with(
            &s,
            "boot-1",
            11,
            t0,
            "p1",
            "ads.example",
            "allow",
            Value::Null,
            Some(aid_reset),
        ),
        ev(
            "boot-1",
            12,
            t0 + jiff::SignedDuration::from_millis(5),
            "activation_completed",
            json!({
                "attempt_id": aid_reset, "target_object": obj_t1, "seq_start": 10, "seq_end": 12
            }),
        ),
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
    s.post(vec![ev(
        "boot-1",
        10,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_reset, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
        }),
    )])
    .await;
    s.drain().await;

    let w_after = window_row(&s, aid_reset).await;
    assert_eq!(w_after["status"], "checked", "{w_after}");
    assert_eq!(
        w_after["checked_count"], 1,
        "reset avoids double-counting: {w_after}"
    );
    assert_eq!(
        w_after["false_allows"], 1,
        "re-evaluation against (O, T1) catches false allow: {w_after}"
    );
    let fa = alerts_of_kind(&s, "transition_false_allow").await;
    assert_eq!(fa.len(), 1, "{fa:?}");

    // Part B: merging leftovers on conflict — an `after_degraded` window already holds `T1`
    // (propagated from predecessor) when a second/late `activation_started` arrives carrying `T2`.
    let aid_pred = "faaaaaaaaaaaaaa2";
    let aid_merge = "faaaaaaaaaaaaaa3";
    s.post(vec![
        ev(
            "boot-1",
            30,
            t0 + jiff::SignedDuration::from_millis(20),
            "activation_started",
            json!({
                "attempt_id": aid_merge,
                "previous_object": obj_o,
                "target_object": obj_t3,
                "seq_start": 30,
                "mode": "after_degraded"
            }),
        ),
        ev(
            "boot-1",
            20,
            t0 + jiff::SignedDuration::from_millis(10),
            "activation_started",
            json!({
                "attempt_id": aid_pred,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 20
            }),
        ),
        // Duplicate/late start carrying additional leftover T2 must merge into [T1, T2].
        ev(
            "boot-1",
            31,
            t0 + jiff::SignedDuration::from_millis(25),
            "activation_started",
            json!({
                "attempt_id": aid_merge,
                "previous_object": obj_o,
                "target_object": obj_t3,
                "seq_start": 30,
                "mode": "after_degraded",
                "leftover_objects": [obj_t2]
            }),
        ),
    ])
    .await;
    s.drain().await;

    let wm = window_row(&s, aid_merge).await;
    let mut got: Vec<String> = serde_json::from_value(wm["leftover_objects"].clone()).unwrap();
    got.sort();
    let mut expected = vec![obj_t1, obj_t2];
    expected.sort();
    assert_eq!(
        got, expected,
        "existing and incoming leftovers must be merged: {wm}"
    );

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
    let b_reason =
        json!({"step": 3, "bundle": "b1", "key": "only-prev.example", "kind": "subs", "stage": "query"});
    // `activation_completed` arrives WITHOUT `previous_object`: both placeholder O (Allow) and
    // T_allow (Allow) allow `only-prev.example`, so blocking it raises `transition_false_block`.
    s.post(vec![
        q_with(
            &s,
            "boot-1",
            41,
            t0 + jiff::SignedDuration::from_millis(30),
            "p-reconcile",
            "only-prev.example",
            "block",
            b_reason,
            Some(aid_disproved),
        ),
        ev(
            "boot-1",
            42,
            t0 + jiff::SignedDuration::from_millis(35),
            "activation_completed",
            json!({
                "attempt_id": aid_disproved, "target_object": obj_t_allow, "seq_start": 40, "seq_end": 42
            }),
        ),
    ])
    .await;
    s.drain().await;

    let fb_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(
        fb_before.len(),
        1,
        "spurious false block raised before O arrived: {fb_before:?}"
    );
    let stale_id = fb_before[0].0;
    assert_eq!(
        evidence_of(&s, stale_id).await["items"].as_array().unwrap().len(),
        1
    );

    // Late `activation_started` arrives WITH `previous_object = obj_o_blk` (which blocks
    // `only-prev.example`): corrected replay disproves the false block and removes the stale alert
    // and its evidence cleanly.
    s.post(vec![ev(
        "boot-1",
        40,
        t0 + jiff::SignedDuration::from_millis(28),
        "activation_started",
        json!({
            "attempt_id": aid_disproved,
            "previous_object": obj_o_blk,
            "target_object": obj_t_allow,
            "seq_start": 40
        }),
    )])
    .await;
    s.drain().await;

    let wd = window_row(&s, aid_disproved).await;
    assert_eq!(wd["status"], "checked", "{wd}");
    assert_eq!(wd["checked_count"], 1, "{wd}");
    assert_eq!(wd["determined_count"], 1, "{wd}");
    assert_eq!(
        wd["false_blocks"], 0,
        "corrected replay against (O_blk, T_allow) has 0 false blocks: {wd}"
    );
    assert!(
        alerts_of_kind(&s, "transition_false_block").await.is_empty(),
        "disproved false-block alert must be removed on scan reset"
    );
    let ev_rows: i64 =
        s.c.state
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
    let b_reason2 =
        json!({"step": 3, "bundle": "b1", "key": "only-prev.example", "kind": "subs", "stage": "query"});
    s.post(vec![
        q_with(
            &s,
            "boot-1",
            51,
            t0 + jiff::SignedDuration::from_millis(40),
            "p-reconcile",
            "only-prev.example",
            "block",
            b_reason2,
            Some(aid_unavail),
        ),
        ev(
            "boot-1",
            52,
            t0 + jiff::SignedDuration::from_millis(45),
            "activation_completed",
            json!({
                "attempt_id": aid_unavail, "target_object": obj_t_allow, "seq_start": 50, "seq_end": 52
            }),
        ),
    ])
    .await;
    s.drain().await;

    let fb_u_before = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(
        fb_u_before.len(),
        1,
        "spurious false block before late missing O: {fb_u_before:?}"
    );
    let stale_u_id = fb_u_before[0].0;
    assert_eq!(
        evidence_of(&s, stale_u_id).await["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    s.post(vec![ev(
        "boot-1",
        50,
        t0 + jiff::SignedDuration::from_millis(38),
        "activation_started",
        json!({
            "attempt_id": aid_unavail,
            "previous_object": "deadbeef00000000",
            "target_object": obj_t_allow,
            "seq_start": 50
        }),
    )])
    .await;
    s.drain().await;

    let wu = window_row(&s, aid_unavail).await;
    assert_eq!(wu["status"], "unavailable", "{wu}");
    let reset_flag: i64 = s
        .scalar_core(&format!(
            "SELECT reset_alerts FROM activation_windows WHERE attempt_id = '{aid_unavail}'"
        ))
        .await;
    assert_eq!(
        reset_flag, 0,
        "reset_alerts must be cleared on unavailable early return"
    );
    assert!(
        alerts_of_kind(&s, "transition_false_block").await.is_empty(),
        "stale alert must be removed even when newly supplied revision is unavailable"
    );
    let ev_u_rows: i64 =
        s.c.state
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
    assert_eq!(
        ev_u_rows, 0,
        "stale alert evidence must also be removed on unavailable"
    );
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
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid1, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10
            }),
        ),
        ev(
            "boot-1",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid2,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "mode": "after_degraded",
                "seq_start": 20
            }),
        ),
    ])
    .await;
    s.drain().await;

    // A2 is still open, has `last_query_at` backfilled from `q_pre`, and speculatively marked
    // `mixed_state: true` attributing the false block to `T1`.
    let w2 = window_row(&s, aid2).await;
    assert_eq!(w2["status"], "open", "{w2}");
    assert_eq!(w2["false_blocks"], 1, "{w2}");
    assert_eq!(w2["leftover_objects"], json!([obj_t1]), "{w2}");
    let (last_q_at, mixed_before): (Option<String>, i64) =
        s.c.state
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
    s.post(vec![ev(
        "boot-1",
        15,
        t0,
        "activation_failed",
        json!({
            "attempt_id": aid1,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10,
            "seq_end": 15,
            "published": false
        }),
    )])
    .await;
    s.drain().await;

    let w2_after_reconcile = window_row(&s, aid2).await;
    assert_eq!(
        w2_after_reconcile["leftover_objects"],
        json!([]),
        "{w2_after_reconcile}"
    );
    let mixed_after: i64 =
        s.c.state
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
    assert_eq!(alert_count().await, 1, "reconcile must not increment alert count");
    assert_eq!(fb_reconciled[0].2["mixed_state"], false, "{fb_reconciled:?}");
    assert_eq!(
        fb_reconciled[0].2["leftover_revisions"],
        json!([]),
        "{fb_reconciled:?}"
    );

    // Now A2 closes with zero additional queries: the existing alert's `closed_at` and
    // `close_reason` refresh in place without incrementing `count`.
    s.post(vec![ev(
        "boot-1",
        60,
        t_close,
        "activation_completed",
        json!({
            "attempt_id": aid2,
            "previous_object": obj_o,
            "target_object": obj_t2,
            "seq_start": 20,
            "seq_end": 60
        }),
    )])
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
    s.post(vec![ev(
        "boot-a",
        1,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_a, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1
        }),
    )])
    .await;
    s.drain().await;
    assert_eq!(window_row(&s, aid_a).await["status"], "open");

    // Boot B sends `activation_started` BEFORE its `hello` (while boot A is still current).
    let t1 = t0 + jiff::SignedDuration::from_secs(5);
    s.post(vec![ev(
        "boot-b",
        1,
        t1,
        "activation_started",
        json!({
            "attempt_id": aid_b, "previous_object": obj_o, "target_object": obj_t, "seq_start": 1
        }),
    )])
    .await;
    s.drain().await;

    // Boot B's `hello` arrives: closes boot A's window and reopens boot B's live window.
    let (_ws_b, _) = s.edge.session(hello("boot-b")).await;
    s.drain().await;
    let wa = window_row(&s, aid_a).await;
    let wb = window_row(&s, aid_b).await;
    assert_eq!(wa["status"], "checked", "boot A closed by boot B hello: {wa}");
    assert_eq!(wa["close_reason"], "new_boot", "{wa}");
    assert_eq!(
        wb["status"], "open",
        "boot B live window reopened by its hello: {wb}"
    );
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
        ev(
            "boot-x",
            1,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_x, "previous_object": o2, "target_object": t2_obj, "seq_start": 1
            }),
        ),
        ev(
            "boot-y",
            1,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_y, "previous_object": o2, "target_object": t2_obj, "seq_start": 1
            }),
        ),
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
    let q_bad = q_with(
        &s2,
        "boot-z",
        2,
        t1,
        "p1",
        "ads.example",
        "block",
        Value::Null,
        Some(aid_bad),
    );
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
    assert_eq!(
        wbad["status"], "unavailable",
        "corrupt config must be unavailable: {wbad}"
    );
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

        let e_a = ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": "aa00000000000001",
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10
            }),
        );
        let e_b = ev(
            "boot-1",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": "aa00000000000002",
                "previous_object": obj_o,
                "target_object": obj_t2,
                "mode": "after_degraded",
                "seq_start": 20
            }),
        );
        let e_c = ev(
            "boot-1",
            30,
            t0,
            "activation_started",
            json!({
                "attempt_id": "aa00000000000003",
                "previous_object": obj_o,
                "target_object": obj_t3,
                "mode": "after_degraded",
                "seq_start": 30
            }),
        );
        let batch = if reverse {
            vec![e_c, e_b, e_a]
        } else {
            vec![e_a, e_b, e_c]
        };
        for item in batch {
            s.post(vec![item]).await;
        }
        s.drain().await;

        let mut b_left: Vec<String> =
            serde_json::from_value(window_row(&s, "aa00000000000002").await["leftover_objects"].clone())
                .unwrap();
        let mut c_left: Vec<String> =
            serde_json::from_value(window_row(&s, "aa00000000000003").await["leftover_objects"].clone())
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
        ev(
            "boot-old",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_t2,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "mode": "after_degraded",
                "leftover_objects": [obj_t1],
                "seq_start": 10
            }),
        ),
        ev(
            "boot-old",
            15,
            t0,
            "activation_failed",
            json!({
                "attempt_id": aid_t2,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 10,
                "seq_end": 15,
                "published": false
            }),
        ),
    ])
    .await;
    // New boot hello closes `aid_t2` (preserving `unpublished = 1` and `failed_before_publish`).
    let (_ws2, _) = s.edge.session(hello("boot-new")).await;
    // Delayed `after_degraded` start from `boot-old` arrives after `boot-new` hello.
    s.post(vec![ev(
        "boot-old",
        20,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_t3,
            "previous_object": obj_o,
            "target_object": obj_t3,
            "mode": "after_degraded",
            "seq_start": 20
        }),
    )])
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
        ev(
            "boot-c",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_a2,
                "previous_object": o3,
                "target_object": c_t2,
                "mode": "after_degraded",
                "leftover_objects": [c_t1],
                "seq_start": 10
            }),
        ),
        ev(
            "boot-c",
            15,
            t0,
            "activation_failed",
            json!({
                "attempt_id": aid_a2,
                "previous_object": o3,
                "target_object": c_t2,
                "seq_start": 10,
                "seq_end": 15,
                "published": false
            }),
        ),
        ev(
            "boot-c",
            18,
            t0,
            "activation_reverted",
            json!({
                "attempt_id": aid_a2,
                "object": o3,
                "target": c_t2,
                "previous_object": o3,
                "target_object": c_t2,
                "seq_start": 10,
                "seq_end": 18
            }),
        ),
    ])
    .await;
    s3.drain().await;

    // Reconnect hello on the same boot before A3 starts must NOT reopen reverted A2.
    let (_ws_c2, _) = s3.edge.session(hello("boot-c")).await;
    let w_a2 = window_row(&s3, aid_a2).await;
    assert_eq!(
        w_a2["status"], "checked",
        "reverted unpublished A2 must not reopen on hello: {w_a2}"
    );
    assert_eq!(w_a2["close_reason"], "reverted");

    // Later A3 fails leaving T3, and A4 (`after_degraded`) starts -> must inherit ONLY T3, not T1.
    s3.post(vec![
        ev(
            "boot-c",
            30,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_a3,
                "previous_object": o3,
                "target_object": c_t3,
                "seq_start": 30
            }),
        ),
        ev(
            "boot-c",
            35,
            t0,
            "activation_failed",
            json!({
                "attempt_id": aid_a3,
                "previous_object": o3,
                "target_object": c_t3,
                "seq_start": 30,
                "seq_end": 35,
                "published": true
            }),
        ),
        ev(
            "boot-c",
            40,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_a4,
                "previous_object": o3,
                "target_object": c_t4,
                "mode": "after_degraded",
                "seq_start": 40
            }),
        ),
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
            ev(
                "boot-d",
                20,
                t0,
                "activation_started",
                json!({
                    "attempt_id": aid_db,
                    "previous_object": o4,
                    "target_object": d_t2,
                    "mode": "after_degraded",
                    "seq_start": 20
                }),
            ),
            ev("boot-d", 25, t0, close_event, close_fields),
            ev(
                "boot-d",
                40,
                t0,
                "activation_started",
                json!({
                    "attempt_id": aid_dc,
                    "previous_object": o4,
                    "target_object": d_t3,
                    "mode": "after_degraded",
                    "seq_start": 40
                }),
            ),
        ])
        .await;
        s4.post(vec![ev(
            "boot-d",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_da,
                "previous_object": o4,
                "target_object": d_t1,
                "seq_start": 10
            }),
        )])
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

        let e_a = ev(
            "boot-e",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": "ee00000000000001",
                "previous_object": o,
                "target_object": obj_x,
                "seq_start": 10
            }),
        );
        let e_b_start = ev(
            "boot-e",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": "ee00000000000002",
                "previous_object": o,
                "target_object": obj_x,
                "mode": "after_degraded",
                "seq_start": 20
            }),
        );
        let e_b_fail = ev(
            "boot-e",
            22,
            t0,
            "activation_failed",
            json!({
                "attempt_id": "ee00000000000002",
                "previous_object": o,
                "target_object": obj_x,
                "seq_start": 20,
                "seq_end": 22,
                "published": false
            }),
        );
        let e_c = ev(
            "boot-e",
            30,
            t0,
            "activation_started",
            json!({
                "attempt_id": "ee00000000000003",
                "previous_object": o,
                "target_object": obj_z,
                "mode": "after_degraded",
                "seq_start": 30
            }),
        );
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
        ev(
            "boot-f",
            30,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_fc,
                "previous_object": o5,
                "target_object": f_t3,
                "mode": "after_degraded",
                "seq_start": 30
            }),
        ),
        q_fc,
        ev(
            "boot-f",
            35,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid_fc,
                "previous_object": o5,
                "target_object": f_t3,
                "seq_start": 30,
                "seq_end": 35
            }),
        ),
    ])
    .await;
    // 2. B post-publication failure (creates provisional `attempt`).
    s5.post(vec![ev(
        "boot-f",
        25,
        t0,
        "activation_failed",
        json!({
            "attempt_id": aid_fb,
            "previous_object": o5,
            "target_object": f_t2,
            "seq_start": 20,
            "seq_end": 25,
            "published": true
        }),
    )])
    .await;
    // 3. A start (superseded by provisional B). Drain first to confirm C's alert already exists
    // without mixed-state attribution before B's late start reconciles the lineage.
    s5.post(vec![ev(
        "boot-f",
        10,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_fa,
            "previous_object": o5,
            "target_object": f_t1,
            "seq_start": 10
        }),
    )])
    .await;
    s5.drain().await;
    let fb_before = alerts_of_kind(&s5, "transition_false_block").await;
    assert_eq!(
        fb_before.len(),
        1,
        "expected initial false-block alert before B start: {fb_before:?}"
    );
    let alert_id_before = fb_before[0].0;
    assert_eq!(
        fb_before[0].2["mixed_state"],
        json!(false),
        "C's alert must start without mixed_state before B's start resolves lineage: {:?}",
        fb_before[0].2
    );

    // 4. B start resolves B's kind to `after_degraded` and recovers A -> B -> C lineage.
    s5.post(vec![ev(
        "boot-f",
        20,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_fb,
            "previous_object": o5,
            "target_object": f_t2,
            "mode": "after_degraded",
            "seq_start": 20
        }),
    )])
    .await;
    s5.drain().await;

    let w_fc = window_row(&s5, aid_fc).await;
    let mut fc_left: Vec<String> = serde_json::from_value(w_fc["leftover_objects"].clone()).unwrap();
    fc_left.sort();
    let mut expected_fc = vec![f_t1.clone(), f_t2.clone()];
    expected_fc.sort();
    assert_eq!(
        fc_left, expected_fc,
        "C must recover both A and B targets: {w_fc}"
    );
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
        ev(
            "boot-g",
            10,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_ga,
                "previous_object": o6,
                "target_object": g_x,
                "mode": "after_degraded",
                "leftover_objects": [g_ea],
                "seq_start": 10
            }),
        ),
        ev(
            "boot-g",
            30,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_gb,
                "previous_object": o6,
                "target_object": g_b,
                "mode": "after_degraded",
                "leftover_objects": [g_eb],
                "seq_start": 30
            }),
        ),
        q_gb,
        ev(
            "boot-g",
            35,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid_gb,
                "previous_object": o6,
                "target_object": g_b,
                "seq_start": 30,
                "seq_end": 35
            }),
        ),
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
        ev(
            "boot-g",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_gd,
                "previous_object": o6,
                "target_object": g_y,
                "seq_start": 20
            }),
        ),
        ev(
            "boot-g",
            15,
            t0,
            "activation_reverted",
            json!({
                "attempt_id": aid_ga,
                "object": o6,
                "target": g_x,
                "previous_object": o6,
                "target_object": g_x,
                "seq_start": 10,
                "seq_end": 15
            }),
        ),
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
    assert_eq!(
        g_after[0].0, g_alert_id,
        "existing alert must be updated in place"
    );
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
