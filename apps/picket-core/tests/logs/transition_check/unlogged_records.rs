//! Records the query log doesn't keep (`transition_only`, decision record 0043): replayed from their
//! own partition table under `none` and `blocked_and_problems`, never in `events` or the query log,
//! dropped once their window is final and checked (a window with false blocks keeps its blocked
//! records, and one whose start is late keeps its records until final), and bounded per window.

use super::*;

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
    let mut r = q_with(
        s,
        boot,
        seq,
        at,
        profile,
        qname,
        decision,
        reason,
        Some(attempt_id),
    );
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
/// blocking through b1 and logging only blocked and problem queries.
async fn two_revisions(s: &Setup, pid: &str) -> (String, String) {
    put_entity(
        &s.c,
        "profiles",
        pid,
        json!({"id": pid, "name": pid, "block": ["b1"], "query_log": "blocked_and_problems"}),
    )
    .await;
    let (obj_o, _) = publish_now(s).await;
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||extra.example^\n",
    )
    .await;
    build(&s.c, "b1").await.expect("b1 T");
    let (obj_t, _) = publish_next(s, &obj_o).await;
    (obj_o, obj_t)
}

fn window_events(boot: &str, start: u64, end: u64, t0: Timestamp, aid: &str, o: &str, t: &str) -> [Value; 2] {
    [
        ev(
            boot,
            start,
            t0,
            "activation_started",
            json!({"attempt_id": aid, "previous_object": o, "target_object": t, "seq_start": start}),
        ),
        ev(
            boot,
            end,
            t0 + jiff::SignedDuration::from_millis(50),
            "activation_completed",
            json!({"attempt_id": aid, "previous_object": o, "target_object": t, "seq_start": start, "seq_end": end}),
        ),
    ]
}

/// #32 (decision record 0043): with `query_log: blocked_and_problems` the edge sends a window's
/// allowed queries as `transition` records. Core replays them, so a false allow raises `transition_false_allow`
/// (its evidence copies the record), but keeps them only in the partition's `transition_only`
/// table: never `events`, so never the query log, and the rows go once the window is checked. A
/// late record re-opens the window, is checked under a fresh rowid, and goes in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_queries_are_replayed_from_records_the_log_never_keeps() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "3333333333333333";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 30, 33, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(
            &s,
            "boot-1",
            31,
            ms(4),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        t_only(
            &s,
            "boot-1",
            32,
            ms(6),
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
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
    for gone in [
        "allow_coverage_zero",
        "allow_coverage_zero_profiles",
        "logging_off_profiles",
    ] {
        assert!(details.get(gone).is_none(), "{gone}: {details}");
    }
    assert_eq!(evidence_rules_count(&s).await, 0);
    let ev_view = evidence_of(&s, *alert_id).await;
    let items = ev_view["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{ev_view}");
    assert_eq!(items[0]["qname"], "ads.example");
    assert_eq!(items[0]["seq"], 31);

    // Checked: the rows go; nothing reached the query log.
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        0,
        "dropped once checked"
    );
    let (st, logs) = get(&s.c, "/logs?profile=p-allows").await;
    assert_eq!(st, 200, "{logs}");
    assert_eq!(logs["items"].as_array().map(Vec::len), Some(0), "{logs}");
    let (st, devices) = get(&s.c, "/devices?profile=p-allows").await;
    assert_eq!(st, 200, "{devices}");
    assert_eq!(devices["items"].as_array().map(Vec::len), Some(0), "{devices}");

    // A late record: the window is checked again, the new row (a fresh rowid past the cursor,
    // though the rows before it were deleted) is replayed and then dropped.
    s.post(vec![t_only(
        &s,
        "boot-1",
        34,
        ms(8),
        "p-allows",
        "ads.example",
        "allow",
        Value::Null,
        aid,
    )])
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
    s.post(vec![t_only(
        &s,
        "boot-1",
        34,
        ms(8),
        "p-allows",
        "ads.example",
        "allow",
        Value::Null,
        aid,
    )])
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
    let (obj_o, obj_t) = two_revisions(&s, "p-bap").await;
    let t0 = in_one_hour();
    let aid = "bbbbbbbbbbbbbbbb";
    let [start, end] = window_events("boot-1", 10, 13, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        q_with(
            &s,
            "boot-1",
            11,
            t0,
            "p-bap",
            "x.tracker.example",
            "block",
            json!({"step": 3, "bundle": "b1", "key": "tracker.example", "kind": "subs", "stage": "query"}),
            Some(aid),
        ),
        t_only(
            &s,
            "boot-1",
            12,
            t0,
            "p-bap",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "4444444444444444";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 40, 45, t0, aid, &obj_o, &obj_t);
    let first_two = vec![
        t_only(
            &s,
            "boot-1",
            41,
            ms(1),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        t_only(
            &s,
            "boot-1",
            42,
            ms(2),
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
    ];
    // Before the window exists (its start in a later batch): counted on its query bounds.
    s.post(first_two.clone()).await;
    // The same batch again takes no room.
    s.post(first_two).await;
    let third = t_only(
        &s,
        "boot-1",
        43,
        ms(3),
        "p-allows",
        "more.example",
        "allow",
        Value::Null,
        aid,
    );
    s.post(vec![third.clone()]).await;
    s.post(vec![third]).await;
    s.post(vec![
        start,
        t_only(
            &s,
            "boot-1",
            44,
            ms(4),
            "p-allows",
            "last.example",
            "allow",
            Value::Null,
            aid,
        ),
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "5555555555555555";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    s.post(vec![
        t_only(
            &s,
            "boot-1",
            51,
            ms(4),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        ev(
            "boot-1",
            52,
            ms(8),
            "activation_completed",
            json!({"attempt_id": aid, "target_object": obj_t, "seq_start": 50, "seq_end": 52}),
        ),
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["false_allows"], 0, "{w}");
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 1, "not final: kept");

    s.post(vec![ev(
        "boot-1",
        50,
        t0,
        "activation_started",
        json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 50}),
    )])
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "6666666666666666";
    let [start, end] = window_events("boot-1", 60, 62, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(
            &s,
            "boot-1",
            61,
            t0,
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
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
    let path =
        s.c.dir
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
    picket_core::logs::transition_check::run_pending(&s.c.state)
        .await
        .unwrap();
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        0,
        "dropped on the next turn"
    );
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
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
        t_only(
            &s,
            "boot-1",
            71,
            t0,
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        t_only(
            &s,
            "boot-1",
            72,
            t0,
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
        ev("boot-1", 79, t0, "page_file_refetched", json!({})),
        end,
    ])
    .await;
    let n: i64 = s
        .scalar_core("SELECT count(*) FROM edge_events WHERE seq IN (70, 78)")
        .await;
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "8888888888888888";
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
        t_only(
            &s,
            "boot-1",
            81,
            ms(1),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        t_only(
            &s,
            "boot-1",
            82,
            ms(2),
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
    ])
    .await;
    assert_eq!(part_rows(&s, t0, "transition_only", aid), 2);
    let bounds: i64 = s
        .scalar_core(&format!(
            "SELECT count(*) FROM activation_query_bounds WHERE attempt_id = '{aid}'"
        ))
        .await;
    assert_eq!(bounds, 0, "core.db recorded nothing");
    refuse(false).await;
    let [start, end] = window_events("boot-1", 80, 84, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(
            &s,
            "boot-1",
            83,
            ms(3),
            "p-allows",
            "more.example",
            "allow",
            Value::Null,
            aid,
        ),
        end,
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["transition_only"], 3, "the partition's totals: {w}");
    assert_eq!(w["checked_count"], 3, "{w}");
    assert_eq!(w["false_allows"], 1, "{w}");
}

/// #32: once a final window's transition-only rows are set to go, its scan is never reset, so an
/// unexpected event that would reset it (a `start_from_disk` unstaged event naming it) can't
/// replay it without them and undo the alert it raised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_window_whose_records_went_keeps_its_verdicts() {
    let s = Setup::new(None).await;
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let t0 = in_one_hour();
    let aid = "9999999999999999";
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let [start, end] = window_events("boot-1", 90, 92, t0, aid, &obj_o, &obj_t);
    s.post(vec![
        start,
        t_only(
            &s,
            "boot-1",
            91,
            ms(4),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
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
    let (obj_o, obj_t) = two_revisions(&s, "p-allows").await;
    let h2 = in_one_hour();
    let h1 = h2 - jiff::SignedDuration::from_hours(1);
    let aid = "aaaaaaaaaaaa0001";
    let at = |t: Timestamp, n: i64| t + jiff::SignedDuration::from_millis(n);
    let trigger = |on: bool| {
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
    // Hour 1: stored, acked, but core.db counts nothing.
    trigger(true).await;
    s.post(vec![
        t_only(
            &s,
            "boot-1",
            101,
            at(h1, 1),
            "p-allows",
            "ads.example",
            "allow",
            Value::Null,
            aid,
        ),
        t_only(
            &s,
            "boot-1",
            102,
            at(h1, 2),
            "p-allows",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
    ])
    .await;
    trigger(false).await;
    assert_eq!(part_rows(&s, h1, "transition_only", aid), 2);
    // Hour 2: the window and two more records; nothing is written to hour 1 again.
    s.post(vec![
        ev("boot-1", 100, h1, "activation_started", json!({"attempt_id": aid, "previous_object": obj_o, "target_object": obj_t, "seq_start": 100})),
        t_only(&s, "boot-1", 103, at(h2, 1), "p-allows", "more.example", "allow", Value::Null, aid),
        t_only(&s, "boot-1", 104, at(h2, 2), "p-allows", "last.example", "allow", Value::Null, aid),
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
        t_only(
            &s,
            "boot-1",
            112,
            ms(4),
            "p-fb",
            "fine.example",
            "allow",
            Value::Null,
            aid,
        ),
        end,
    ])
    .await;
    s.drain().await;
    let w = window_row(&s, aid).await;
    assert_eq!(w["status"], "checked", "{w}");
    assert_eq!(w["false_blocks"], 1, "{w}");
    assert_eq!(
        part_rows(&s, t0, "transition_only", aid),
        1,
        "the blocked record stays"
    );
    let kept: String = s.part(
        t0,
        &format!("SELECT qname FROM transition_only WHERE attempt_id = '{aid}'"),
    );
    assert_eq!(kept, "ok.ads.example");
}

/// An unlogged (`query_log: none`) query blocked by a MAC-dependent `$client` rule in an older
/// leftover revision must be reclassified as mixed-state when a late activation report adds that
/// older revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlogged_mac_client_false_block_reclassifies_against_late_leftover_revision() {
    const MAC1: &str = "02:00:00:00:00:11";
    let s = Setup::new(None).await;
    manual_feed(&s.c, "f-allow", json!({"category": "privacy"})).await;
    save(&s.c, "f-allow", "||kids.example^\n").await;
    put_entity(
        &s.c,
        "bundles",
        "allow-b",
        json!({"id": "allow-b", "name": "allow-b", "purpose": "allow", "feeds": [{"feed": "f-allow"}]}),
    )
    .await;
    build(&s.c, "allow-b").await.unwrap();
    manual_feed(&s.c, "f-client", json!({"category": "security"})).await;
    save(
        &s.c,
        "f-client",
        &format!("||other.example^\n||kids.example^$client='{MAC1}'\n"),
    )
    .await;
    put_entity(
        &s.c,
        "bundles",
        "b-client",
        json!({"id": "b-client", "name": "b-client", "feeds": [{"feed": "f-client"}]}),
    )
    .await;
    build(&s.c, "b-client").await.unwrap();
    put_entity(
        &s.c,
        "profiles",
        "p-mac-none",
        json!({"id": "p-mac-none", "name": "p-mac-none", "allow": ["allow-b"], "block": ["b-client"], "query_log": "none"}),
    )
    .await;
    common::unifi::connect(&s.c, &s.edge.id).await;

    // O: explicitly allows kids.example at step 2 (ladder stop -> Allow).
    let (obj_o, cfg_o) = publish_now(&s).await;
    // T1 (the leftover revision): removes the allow so `||kids.example^$client='{MAC1}'` blocks.
    save(&s.c, "f-allow", "||unrelated.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t1, _) = publish_next(&s, &obj_o).await;
    // T2: restores the step-2 allow for kids.example.
    save(&s.c, "f-allow", "||kids.example^\n||extra-allow.example^\n").await;
    build(&s.c, "allow-b").await.unwrap();
    let (obj_t2, _) = publish_next(&s, &obj_t1).await;

    let t0 = in_one_hour();
    let ms = |n: i64| t0 + jiff::SignedDuration::from_millis(n);
    let aid_pred = "cccccccccccc0001";
    let aid_next = "cccccccccccc0002";
    let assignment = "d".repeat(64);
    let mut blocked = t_only(
        &s,
        "boot-1",
        21,
        ms(20),
        "p-mac-none",
        "kids.example",
        "block",
        json!({"step": 3, "bundle": "b-client", "key": "kids.example", "kind": "subs", "stage": "query"}),
        aid_next,
    );
    blocked["versions"] = json!({"config": short(&cfg_o), "bundles": {}});
    blocked["selected"] = json!("group_profile");
    blocked["assignment"] = json!(assignment);
    blocked["device_key"] = json!(format!("mac:{MAC1}"));

    // Window aid_next arrives first (O -> T2): neither O nor T2 blocks kids.example -> false block.
    s.post(vec![
        ev(
            "boot-1",
            20,
            ms(15),
            "activation_started",
            json!({
                "attempt_id": aid_next,
                "previous_object": obj_o,
                "target_object": obj_t2,
                "seq_start": 20,
                "mode": "after_degraded"
            }),
        ),
        blocked,
        ev(
            "boot-1",
            22,
            ms(30),
            "activation_completed",
            json!({"attempt_id": aid_next, "previous_object": obj_o, "target_object": obj_t2, "seq_start": 20, "seq_end": 22}),
        ),
    ])
    .await;
    s.drain().await;
    let w_before = window_row(&s, aid_next).await;
    assert_eq!(w_before["status"], "checked", "{w_before}");
    assert_eq!(w_before["false_blocks"], 1, "{w_before}");

    // Late predecessor report arrives and adds T1 as a leftover revision.
    s.post(vec![
        ev(
            "boot-1",
            10,
            t0,
            "activation_started",
            json!({"attempt_id": aid_pred, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10}),
        ),
        ev(
            "boot-1",
            12,
            ms(5),
            "activation_failed",
            json!({"attempt_id": aid_pred, "previous_object": obj_o, "target_object": obj_t1, "seq_start": 10, "seq_end": 12, "published": true}),
        ),
    ])
    .await;
    s.drain().await;

    let edge_id = s.edge.id.clone();
    let (mixed_flag, mixed_revs_s): (i64, String) =
        s.c.state
            .db
            .read(move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT mixed_state, mixed_state_revisions_json
                 FROM activation_windows WHERE edge_id = ?1 AND attempt_id = ?2",
                    params![edge_id, aid_next],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .await
            .unwrap();
    assert_eq!(
        mixed_flag, 1,
        "leftover reclassification must match MAC-dependent $client rule"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&mixed_revs_s).unwrap(),
        json!([obj_t1])
    );
}
