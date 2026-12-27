//! The check's bounds and retention: windows pinned past log retention, paginated and bounded
//! partition scans, error isolation and backoff, repeated rechecks, and stale open windows.

use super::*;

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
    save(
        &s.c,
        "f-sec",
        "||only-t1.example^\n||always-ok.example^\n||t1-tag.example^\n",
    )
    .await;
    let b1_t1 = build(&s.c, "b1").await.unwrap();
    let (obj_t1, cfg_t1) = publish_next(&s, &obj_o).await;

    save(
        &s.c,
        "f-allow",
        "||only-t1.example^\n||always-ok.example^\n||t2-tag.example^\n",
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let ancient = Timestamp::now() - jiff::SignedDuration::from_hours(24 * 30);
    let ancient_s = picket_core::util::ts(&ancient);
    let aid_open = "d111111111111111";
    s.post(vec![
        ev(
            "boot-1",
            10,
            Timestamp::now() - jiff::SignedDuration::from_secs(30),
            "activation_started",
            json!({
                "attempt_id": aid_open,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10,
            }),
        ),
        ev(
            "boot-1",
            11,
            Timestamp::now() - jiff::SignedDuration::from_secs(30),
            "activation_failed",
            json!({
                "attempt_id": aid_open,
                "previous_object": obj_o,
                "target_object": obj_t1,
                "seq_start": 10,
                "seq_end": 11,
                "published": true,
                "stage": "fetch",
                "reason": "stuck revert",
            }),
        ),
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
            c.execute(
                "UPDATE edge_configs SET published_at = ?1, last_used_at = ?1",
                [&a2],
            )?;
            c.execute(
                "UPDATE bundle_versions SET published_at = ?1, last_used_at = NULL",
                [&a2],
            )?;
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
                    c.query_row(
                        "SELECT count(*) FROM bundle_versions WHERE head_id = ?1",
                        [ah],
                        |r| r.get(0),
                    )?,
                ))
            })
            .await
            .unwrap()
    };
    assert_eq!(
        t1_present,
        (1, 1, 1, 1),
        "open window keeps T1 pinned past log retention"
    );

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
        ev(
            "boot-1",
            60,
            now,
            "activation_started",
            json!({
                "attempt_id": aid_next,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 60,
                "mode": "after_degraded",
            }),
        ),
        q_with(
            &s,
            "boot-1",
            61,
            now,
            "p-old",
            "only-t1.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "only-t1.example", "kind": "subs", "stage": "query"}),
            Some(aid_next),
        ),
        ev(
            "boot-1",
            62,
            now,
            "activation_completed",
            json!({
                "attempt_id": aid_next,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 60,
                "seq_end": 62,
            }),
        ),
    ])
    .await;
    s.drain().await;
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 2, "{fb:?}");
    let next_alert = fb.iter().find(|a| a.2["attempt_id"] == aid_next).unwrap();
    assert_eq!(next_alert.2["mixed_state"], true);
    assert_eq!(next_alert.2["leftover_revisions"], json!([obj_t1]));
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
        batch.push(q_with(
            &s,
            "boot-1",
            seq,
            t0,
            "p-page",
            "ok.ads.example",
            "allow",
            Value::Null,
            Some(aid),
        ));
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
    assert_eq!(
        w_mid["status"], "pending",
        "must stay pending after page 1: {w_mid}"
    );
    assert_eq!(
        w_mid["checked_count"],
        i64::try_from(page_limit).unwrap(),
        "{w_mid}"
    );
    assert_eq!(w_mid["false_blocks"], 0, "{w_mid}");

    // Drain finishes the remaining 5 records and catches the sole violation on page 2!
    s.drain().await;
    let w_end = window_row(&s, aid).await;
    assert_eq!(w_end["status"], "checked", "{w_end}");
    assert_eq!(w_end["checked_count"], i64::try_from(total).unwrap(), "{w_end}");
    assert_eq!(
        w_end["determined_count"],
        i64::try_from(total).unwrap(),
        "{w_end}"
    );
    assert_eq!(w_end["false_blocks"], 1, "{w_end}");
    let fb = alerts_of_kind(&s, "transition_false_block").await;
    assert_eq!(fb.len(), 1, "{fb:?}");
    assert_eq!(fb[0].2["checked"], i64::try_from(total).unwrap());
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

    let (state_after_clean, count_after_clean, details_s): (String, i64, String) =
        s.c.state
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
    assert_eq!(
        state_after_clean, "resolved",
        "late clean query must not reopen resolved alert"
    );
    assert_eq!(
        count_after_clean, 12,
        "late clean query must not increment alert occurrences"
    );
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

    let (state_after_fb, count_after_fb): (String, i64) =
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
    assert_eq!(state_after_fb, "open");
    assert_eq!(count_after_fb, 13);
    let ev3 = evidence_of(&s, alert_id).await;
    assert_eq!(ev3["counts"]["client"]["tablet"], 13, "{ev3}");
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
        ev(
            "boot-iso",
            1,
            t_old,
            "activation_started",
            json!({
                "attempt_id": aid_bad,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1
            }),
        ),
        ev(
            "boot-iso",
            2,
            t_old,
            "activation_completed",
            json!({
                "attempt_id": aid_bad,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1,
                "seq_end": 2
            }),
        ),
        ev(
            "boot-iso",
            20,
            t_now,
            "activation_started",
            json!({
                "attempt_id": aid_good,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20
            }),
        ),
        q_good,
        ev(
            "boot-iso",
            22,
            t_now,
            "activation_completed",
            json!({
                "attempt_id": aid_good,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 20,
                "seq_end": 22
            }),
        ),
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

    let (bad_status, err_count, retry_after): (String, i64, Option<String>) =
        s.c.state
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
    assert_eq!(
        picket_core::logs::transition_check::drain(&s.c.state)
            .await
            .unwrap(),
        0
    );

    // Repair the corrupt partition and move `retry_after` a year on, as a clock that ran ahead for a moment
    // would have set it: it is no reason to wait. `aid_bad` checks cleanly and resets `error_count` / `retry_after`.
    std::fs::remove_file(&bad_path).unwrap();
    let past_retry = ts(now + jiff::SignedDuration::from_hours(24 * 365));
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
    let (bad_status2, err_count2, retry_after2): (String, i64, Option<String>) =
        s.c.state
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
        ev(
            "boot-u",
            20,
            t0,
            "activation_started",
            json!({
                "attempt_id": aid_b,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "mode": "after_degraded",
                "seq_start": 20
            }),
        ),
        make_fb(21, "fb.example"),
    ])
    .await;
    s.drain().await;

    // Second false block arrives in a later batch + closes B: exact count must be 2 in both DB
    // and announced UI event (never 1 + 1 drifted or stale).
    s.post(vec![
        make_fb(22, "fb.example"),
        ev(
            "boot-u",
            23,
            t0,
            "activation_completed",
            json!({
                "attempt_id": aid_b,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "seq_end": 23
            }),
        ),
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
    s.post(vec![ev(
        "boot-u",
        10,
        t0,
        "activation_started",
        json!({
            "attempt_id": aid_a,
            "previous_object": obj_o,
            "target_object": obj_t1,
            "seq_start": 10
        }),
    )])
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

    let pinned =
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(picket_core::logs::transition_check::pinned_revisions(c, &cutoff)?)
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
    let remaining: Vec<String> =
        s.c.state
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

    let staged_count: i64 =
        s.c.state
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

    s.post(vec![ev(
        "boot-pre",
        20,
        t_close,
        "activation_completed",
        json!({
            "attempt_id": aid_pre,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 20
        }),
    )])
    .await;

    let remaining_staged: i64 =
        s.c.state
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
    s.post(vec![ev(
        "boot-pre2",
        20,
        t_close,
        "activation_completed",
        json!({
            "attempt_id": aid_no_bounds,
            "previous_object": obj_o,
            "target_object": obj_t,
            "seq_start": 1,
            "seq_end": 20
        }),
    )])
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
            let hour = t_start.checked_add(jiff::SignedDuration::from_hours(h)).unwrap();
            let _ = store.open(&hour, true).unwrap().unwrap();
        }
    })
    .await
    .unwrap();

    let q_last = make_false_allow("boot-sparse", 100, now, aid_sparse);
    s.post(vec![
        ev(
            "boot-sparse",
            1,
            t_start,
            "activation_started",
            json!({
                "attempt_id": aid_sparse,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1
            }),
        ),
        q_last,
        ev(
            "boot-sparse",
            200,
            now,
            "activation_completed",
            json!({
                "attempt_id": aid_sparse,
                "previous_object": obj_o,
                "target_object": obj_t,
                "seq_start": 1,
                "seq_end": 200
            }),
        ),
    ])
    .await;

    // First single step visits MAX_PARTITIONS_PER_PAGE (48) empty partitions and persists scan_hour.
    let stepped1 = picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(stepped1, 1);
    let (st1, sh1): (String, Option<String>) =
        s.c.state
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
    assert_eq!(
        st1, "pending",
        "sparse window should paginate across partition batches"
    );
    assert!(sh1.is_some(), "first sparse page must persist scan_hour progress");

    // Second step resumes from scan_hour, visits remaining partitions, finds the violation in the
    // final hour, clears scan_hour, and marks the window checked.
    let stepped2 = picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(stepped2, 1);
    let (st2, sh2): (String, Option<String>) =
        s.c.state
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
