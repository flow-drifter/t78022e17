//! Cache generations (providers.md §4): a flush drops the old generation's verdicts and Blocks,
//! and a call or a scan spanning a flush changes nothing.

use super::*;

/// L4a — providers.md §4 Cache generation; core.md §7: a verdict of the old generation logged
/// after a flush committed is dropped, whatever the lookups runtime's snapshot still says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flush_drops_verdicts_of_the_old_generation_at_once() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    // Hold every reader, so the runtime's reload after the flush can't run yet.
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let (entered, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut joins = Vec::new();
    for _ in 0..4 {
        let st = s.c.state.clone();
        let g = gate.clone();
        let tx = entered.clone();
        joins.push(tokio::spawn(async move {
            st.db
                .read(move |_| {
                    tx.send(()).unwrap();
                    let (l, c) = &*g;
                    let mut open = l.lock().unwrap();
                    while !*open {
                        open = c.wait(open).unwrap();
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
        }));
    }
    for _ in 0..4 {
        rx.recv().await.unwrap();
    }
    let rec: picket_api::logs::LookupRecord =
        serde_json::from_value(s.late("q9", "old.example.org", "clean", &now_ts())).unwrap();
    let generation = picket_core::lookups::flush(&s.c.state, "q9", Actor::cli())
        .await
        .unwrap()
        .cache_generation;
    assert_ne!(generation, s.generation("q9"), "the runtime hasn't reloaded yet");
    let applied =
        picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, vec![], vec![rec])
            .await
            .unwrap()
            .expect("the edge key holds");
    {
        let (l, c) = &*gate;
        *l.lock().unwrap() = true;
        c.notify_all();
    }
    for j in joins {
        j.await.unwrap();
    }
    assert_eq!(
        applied.verdicts, 0,
        "an old-generation verdict was stored after the flush"
    );
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
}

/// L4b — core.md §7, providers.md §4: a flush discards the old generation's Blocks too, so an
/// answer that arrives after it raises no `category_answered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn category_answered_ignores_blocks_from_before_a_flush() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.post(vec![s.late("q9", "bad.flushed.example", "block", &now_ts())])
        .await;
    wait_for("the Block checked", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 1
    })
    .await;
    let generation = picket_core::lookups::flush(&s.c.state, "q9", Actor::cli())
        .await
        .unwrap()
        .cache_generation;
    wait_for("the runtime to see the flush", 10, || async {
        s.generation("q9") == generation
    })
    .await;
    s.post(vec![s.query("bad.flushed.example")]).await;
    // The answer's check against Blocks ran before the ack; a Block left to scan would be next.
    blocks_checked(&s.c).await;
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM alerts WHERE kind = 'category_answered'"
        )
        .await,
        0,
        "a Block of the flushed generation alerted"
    );
}

/// L4c — providers.md §4 ("a verdict carries the generation current when its call started, and
/// isn't stored if that side emptied the provider's cache after the call started"); core.md §7
/// Queue: a call that spans a flush stores nothing, and its item isn't settled by the dropped
/// result: the next attempt calls under the new generation. On the manual clock the dispatcher
/// looks at the row again only when the test wakes it, so the row is seen to survive the dropped
/// result before the next attempt runs, with no other admission for the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_spanning_a_flush_is_dropped_and_made_again() {
    use picket_core::queues::Completion;
    let name = "spanning.example.org";
    let time = picket_core::clock::ManualTime::new();
    let (s, entered, release) = held_lookup_at(false, Some(&time)).await;
    let old = s.generation("q9");
    let receipt = s.observe(s.query(name)).await.pop().unwrap();
    entered.notified().await;
    let generation = picket_core::lookups::flush(&s.c.state, "q9", Actor::cli())
        .await
        .unwrap()
        .cache_generation;
    assert_eq!(receipt.wait().await.unwrap(), Completion::Superseded);
    assert_ne!(generation, old);
    release.notify_one();
    s.c.state.lookups.wait_released("q9", name).await;
    // The flush ended the attempt but not its call, which holds q9's only slot until it returns:
    // a pass before then finds q9 full and dispatches nothing.
    wait_for("the dropped call to end", 10, || async {
        s.c.state.lookups.client("q9").is_some_and(|c| c.inflight() == 0)
    })
    .await;
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue WHERE provider_id = 'q9'").await,
        1,
        "the dropped result settled nothing"
    );
    assert_eq!(s.module.calls(), 1);
    // Past the reload delay: the next attempt calls under the new generation.
    s.c.state
        .lookups
        .simulate_clock_offset(jiff::SignedDuration::from_secs(2));
    picket_core::lookups::queue::turn(&s.c.state).await.unwrap();
    s.c.state.lookups.wait_released("q9", name).await;
    assert_eq!(s.module.calls(), 2);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    // A later admission is settled by that answer, in the new generation.
    let fresh = s.observe(s.query(name)).await.pop().unwrap();
    assert_eq!(fresh.generation(), generation);
    assert_eq!(fresh.wait().await.unwrap(), Completion::Done);
    assert_eq!(s.module.calls(), 2);
    let o2 = old.clone();
    let stale: i64 =
        s.c.state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT count(*) FROM lookup_verdicts WHERE generation = ?1",
                    [&o2],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
    assert_eq!(stale, 0, "nothing of the flushed generation is stored");
}

/// U3 — providers.md §4 Cache generation; core.md §7: a flush while a Block's scan of the
/// partitions runs deletes the Block, so the scan's commit raises nothing and marks no other
/// Block (Block ids are never reused); an undisturbed scan raises its alert with its evidence
/// rule (U2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flush_during_a_block_scan_raises_nothing() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    // Once: the hour can turn while the test runs.
    let now = Timestamp::now();
    let records = ["bad.scan.example", "bad.calm.example"].map(|name| {
        let mut r = s.query(name);
        r["ts"] = json!(ts_at(now));
        r
    });
    s.post(records.into()).await;
    // No background worker from here on: the test runs the Block checker's passes.
    stop_workers(&s.c).await;
    // Older partitions held exclusively stall the scan (each up to its busy timeout) after it
    // found the answer in its hour and before its commit.
    let store = picket_core::logs::LogStore::new(&s.c.state.data_dir);
    let mut held = Vec::new();
    for h in 1..=5 {
        let hour = picket_core::logs::partition::hour_start(&(now - jiff::SignedDuration::from_hours(h)));
        let part = store.open(&hour, true).unwrap().unwrap();
        part.conn
            .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE")
            .unwrap();
        held.push(part);
    }
    insert_block(&s.c, "bad.scan.example", &s.generation("q9")).await;
    let st = s.c.state.clone();
    let job = tokio::spawn(async move { picket_core::lookups::answered::pass(&st).await.unwrap() });
    wait_for("the Block claimed", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 1",
        )
        .await
            == 1
    })
    .await;
    let next = picket_core::lookups::flush(&s.c.state, "q9", Actor::cli())
        .await
        .unwrap()
        .cache_generation;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_blocks").await, 0);
    insert_block(&s.c, "bad.new.example", &next).await;
    for p in &held {
        p.conn.execute_batch("ROLLBACK").unwrap();
    }
    drop(held);
    job.await.unwrap();
    let alerts = "SELECT count(*) FROM alerts WHERE kind = 'category_answered'";
    assert_eq!(
        q::<i64>(&s.c, alerts).await,
        0,
        "the flushed Block raised nothing"
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT answers_checked FROM lookup_blocks WHERE name = 'bad.new.example'"
        )
        .await,
        0,
        "the new Block is still unchecked"
    );
    // Undisturbed: the new generation's Block for an answered name alerts, with its rule.
    insert_block(&s.c, "bad.calm.example", &next).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();
    assert_eq!(q::<i64>(&s.c, alerts).await, 1);
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM alert_evidence_rules").await,
        1,
        "its rule came with it"
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2"
        )
        .await,
        2
    );
}

/// A batch sent with a key that is no longer the edge's (replaced, or the edge deleted, after
/// its earlier steps committed) stores no lookup verdict: the check runs in the writer
/// transaction that would store it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_ingest_from_a_replaced_key_stores_nothing() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    let rec: picket_api::logs::LookupRecord =
        serde_json::from_value(s.late("q9", "old-key.example.org", "block", &now_ts())).unwrap();
    let old_key = picket_api::ids::fingerprint_spki(b"the edge's previous key");
    let applied =
        picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &old_key, vec![], vec![rec.clone()])
            .await
            .unwrap();
    assert!(applied.is_none(), "a replaced key's batch was applied");
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 0);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_blocks").await, 0);
    let applied =
        picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, vec![], vec![rec])
            .await
            .unwrap()
            .expect("the edge key holds");
    assert_eq!(applied.verdicts, 1);
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_verdicts").await, 1);
}
