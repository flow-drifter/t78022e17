//! `category_answered` (core.md §7, §9): provider Blocks meeting answers in either order, each
//! answer counted once, evidence kept with the alert, and `check` records (decision record 0042).

use super::*;

/// `category_answered` from provider Blocks (core.md §7, §9): Block before the answer and after
/// it, a TTL-0 Block, a profile whose `traffic_alerts.lookup_providers` is `[]`, a cache hit of a known Block
/// checked once, and a name without a registrable domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn category_answered_fires_in_either_order() {
    let s = Setup::new(
        http_json(json!({"cache": {"block_ttl_s": 0}})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    s.c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(json!({"id": "quiet", "name": "Quiet", "traffic_alerts": { "lookup_providers": [] }})),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    // Block first (TTL 0: no live verdict, but the Block is kept), then the answer.
    s.post(vec![s.late("q9", "evil.example.com", "block", &now_ts())])
        .await;
    wait_for("the Block checked", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 1
    })
    .await;
    assert_eq!(
        q::<Option<String>>(&s.c, "SELECT verdict FROM lookup_verdicts").await,
        None
    );
    s.post(vec![s.query("evil.example.com")]).await;
    let key = &s.ans_key("example.com");
    let count_of = |k: &str| {
        let k = k.to_string();
        let st = s.c.state.clone();
        async move {
            st.alerts
                .get_by_key(&k)
                .await
                .unwrap()
                .map(|a| a.count)
                .unwrap_or(0)
        }
    };
    wait_for("the alert from the answer", 10, || async {
        count_of(key).await == 1
    })
    .await;
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    // C3 (core.md §9 record `edge?`): the edge whose answer raised it.
    assert_eq!(a.edge.as_deref(), Some(s.edge.id.as_str()));
    assert_eq!(a.details["provider"], "q9");
    assert_eq!(a.details["reason"], "blocked");
    assert_eq!(a.details["add_to_manual_block"]["line"], "||example.com^");
    // Answer first, then the Block (from core's own lookup this time: an async attachment).
    let mut ans = s.query("bad.other.org");
    ans["profile"] = json!("kids");
    s.post(vec![ans]).await;
    s.post(vec![s.late("q9", "bad.other.org", "block", &now_ts())])
        .await;
    wait_for("the alert from the Block", 10, || async {
        count_of(&s.ans_key("other.org")).await == 1
    })
    .await;
    // Raised by the Block's scan: the edge of the answer it found.
    let a =
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("other.org"))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(a.edge.as_deref(), Some(s.edge.id.as_str()));
    // Evidence: each alert's answer is copied by the shared capture (off the ingest path).
    wait_for("the evidence copies", 10, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM alert_evidence").await >= 2
    })
    .await;
    // The same Block again (an edge's cache hit, same obtained_at): not checked again.
    let at = q::<String>(
        &s.c,
        "SELECT obtained_at FROM lookup_blocks WHERE name = 'bad.other.org'",
    )
    .await;
    let mut hit = s.query("bad.other.org");
    hit["decision"] = json!("block");
    hit["lookups"] = json!([{"provider": "q9", "verdict": "block", "reason": "blocked", "cached": true,
                             "obtained_at": at, "gen": s.generation("q9"), "ms": 0, "timed_out": false, "retry": false}]);
    s.post(vec![hit]).await;
    // The ingest is done at the ack; a Block it stored would be scanned by the Block checker.
    blocks_checked(&s.c).await;
    assert_eq!(count_of(&s.ans_key("other.org")).await, 1);
    // A profile that alerts on no provider raises nothing.
    s.post(vec![s.late("q9", "bad.quiet.net", "block", &now_ts())])
        .await;
    let mut quiet = s.query("bad.quiet.net");
    quiet["profile"] = json!("quiet");
    s.post(vec![quiet]).await;
    // The answer's own check ran before the ack; the Block's scan is what remains.
    blocks_checked(&s.c).await;
    assert_eq!(count_of(&s.ans_key("quiet.net")).await, 0);
    // A name with no registrable domain keys on the full name.
    s.post(vec![s.late("q9", "bad-host", "block", &now_ts())]).await;
    s.post(vec![s.query("bad-host")]).await;
    wait_for("the full-name key", 10, || async {
        count_of(&s.ans_key("bad-host")).await == 1
    })
    .await;
}

/// `category_answered` from the other Block sources (core.md §7): an edge's sync lookup (a
/// `lookups[]` item) before the answer, and core's own async lookup after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn category_answered_from_sync_and_async_blocks() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    let count_of = |k: String| {
        let st = s.c.state.clone();
        async move {
            st.alerts
                .get_by_key(&k)
                .await
                .unwrap()
                .map(|a| a.count)
                .unwrap_or(0)
        }
    };
    // An edge's sync lookup blocked the name for one client …
    let mut blocked = s.query("bad.sync.example");
    blocked["decision"] = json!("block");
    blocked["reason"] = json!({"step": 4, "kind": "lookup", "stage": "query", "provider": "q9"});
    blocked["lookups"] = json!([{"provider": "q9", "verdict": "block", "reason": "risk >= 7", "cached": false,
        "obtained_at": now_ts(), "gen": s.generation("q9"), "ms": 40, "timed_out": false, "retry": false}]);
    s.post(vec![blocked]).await;
    wait_for("the sync Block checked", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE name = 'bad.sync.example' AND answers_checked = 2",
        )
        .await
            == 1
    })
    .await;
    // … and another got an answer later.
    let mut answered = s.query("bad.sync.example");
    answered["source_addr"] = json!("192.168.1.141");
    s.post(vec![answered]).await;
    wait_for("the alert", 10, || async {
        count_of(s.ans_key("sync.example")).await == 1
    })
    .await;
    // Core's async lookup finds the Block after the answer.
    s.post(vec![s.query("bad.async.example")]).await;
    wait_for("the alert from core's own lookup", 20, || async {
        count_of(s.ans_key("async.example")).await == 1
    })
    .await;
    let a =
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("async.example"))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(a.details["block_source"], "core");
}

/// U2 — core.md §9 Evidence; README §2 Restarts: a provider's `category_answered` raised by an
/// arriving answer gets its evidence rule, with its backfill, in the transaction that raises it
/// and marks the record applied, so a stop right after the commit (no worker runs) still leaves
/// the rule; a resend then adds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_alerts_store_their_evidence_rule_with_the_alert() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.post(vec![s.late("q9", "bad.evidence.example", "block", &now_ts())])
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
    // No worker runs from here on.
    stop_workers(&s.c).await;
    let query: picket_api::logs::QueryRecord =
        serde_json::from_value(s.query("bad.evidence.example")).unwrap();
    let info = picket_core::lookups::ingest::QueryInfo::of(&query, false);
    picket_core::lookups::ingest::apply(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        vec![info.clone()],
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    let key = &s.ans_key("evidence.example");
    assert_eq!(alert_count(&s.c, key).await, 1);
    let rules = "SELECT count(*) FROM alert_evidence_rules r JOIN alerts a ON a.id = r.alert_id
                 WHERE a.kind = 'category_answered'";
    assert_eq!(q::<i64>(&s.c, rules).await, 1, "the rule came with the alert");
    picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, vec![info], vec![])
        .await
        .unwrap()
        .expect("the edge key holds");
    assert_eq!(alert_count(&s.c, key).await, 1, "a resend adds nothing");
    assert_eq!(q::<i64>(&s.c, rules).await, 1);
}

/// U4 — README §2 Restarts and Bounded; edge.md §11 (at-least-once delivery): a batch whose
/// records span many boots is applied once; its resend after a lost ack adds nothing (no boot of
/// the batch is forgotten).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_spanning_many_boots_is_applied_once() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.post(vec![s.late("q9", "bad.replay.example", "block", &now_ts())])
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
    let batch: Vec<Value> = (0..100)
        .map(|i| {
            let mut v = s.query("bad.replay.example");
            v["boot"] = json!(format!("crashloop{i:03}"));
            v
        })
        .collect();
    s.post(batch.clone()).await;
    let key = &s.ans_key("replay.example");
    assert_eq!(alert_count(&s.c, key).await, 100);
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_ingested").await,
        100,
        "every boot of the batch is kept"
    );
    s.post(batch).await;
    assert_eq!(alert_count(&s.c, key).await, 100, "a resend adds nothing");
}

/// Writes a real answer for `qname` (edge `edge`, boot `b1`, seq `seq`) straight into its
/// partition, as log ingest does before its lookup step runs, and returns the record.
fn answer_in_partition(c: &Core, edge: &str, seq: u64, qname: &str) -> picket_api::logs::QueryRecord {
    answer_at(c, edge, seq, qname, &now_ts())
}

/// How many of this process's open descriptors refer to one of `paths` (Linux:
/// `/proc/self/fd`). A Block's scan opens the partitions one at a time, newest first, so this
/// shows how far it got.
fn opened(paths: &[std::path::PathBuf]) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|l| paths.contains(l))
        .count()
}

/// [`answer_in_partition`] at time `ts`.
fn answer_at(c: &Core, edge: &str, seq: u64, qname: &str, ts: &str) -> picket_api::logs::QueryRecord {
    let rec: picket_api::logs::QueryRecord =
        serde_json::from_value(common::edge::query("b1", seq, ts, qname, None)).unwrap();
    let store = picket_core::logs::LogStore::new(&c.state.data_dir);
    let hour = picket_core::logs::partition::hour_start(&rec.h.ts);
    let part = store.open(&hour, true).unwrap().unwrap();
    let seq = i64::try_from(seq).unwrap();
    part.insert(
        "events",
        &[
            ("edge_id", &edge),
            ("boot", &"b1"),
            ("seq", &seq),
            ("ts", &ts),
            ("profile", &"kids"),
            ("client_ip", &rec.source_addr),
            ("device", &rec.device),
            ("qname", &qname),
            ("qtype", &"A"),
            ("rcode", &"NOERROR"),
            ("decision", &"allow"),
        ],
        false,
    )
    .unwrap();
    rec
}

/// W3 — core.md §7 `category_answered`, §9 Dedupe: each answer counts once in its alert. A
/// second Block row for the name (another source, a later `obtained_at`) scans the same answers
/// and adds nothing; a new answer still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_answer_counts_once_across_block_rows() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    // Re-scans: three answers, then two Block rows for the name.
    s.post(vec![
        s.query("bad.count.example"),
        s.query("bad.count.example"),
        s.query("bad.count.example"),
    ])
    .await;
    let key = &s.ans_key("count.example");
    let t1 = ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(2));
    s.post(vec![s.late("q9", "bad.count.example", "block", &t1)])
        .await;
    wait_for("the first Block checked", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 1
    })
    .await;
    assert_eq!(alert_count(&s.c, key).await, 3);
    let t2 = ts_at(Timestamp::now() - jiff::SignedDuration::from_hours(1));
    s.post(vec![s.late("q9", "bad.count.example", "block", &t2)])
        .await;
    wait_for("the second Block checked", 20, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await
            == 2
    })
    .await;
    assert_eq!(
        alert_count(&s.c, key).await,
        3,
        "a re-scan counts no answer again"
    );
    // A new answer still counts.
    s.post(vec![s.query("bad.count.example")]).await;
    wait_for("the new answer counted", 20, || async {
        alert_count(&s.c, key).await == 4
    })
    .await;
}

/// An answer raises the alert of every provider that blocked its name, however many newer Blocks
/// another provider has stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_providers_newer_blocks_hide_no_other_providers_block() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::with_time(
        vec![named_provider("q9", json!({})), named_provider("q8", json!({}))],
        json!({"id": "kids", "name": "Kids", "traffic_alerts": {"lookup_providers": ["q9", "q8"]}}),
        by_name(),
        Some(&time),
        true,
    )
    .await;
    let now = time.now();
    let at = |mins: i64| ts_at(now - jiff::SignedDuration::from_mins(mins));
    let mut blocks = vec![s.late("q8", "bad.hidden.example", "block", &at(60))];
    blocks.extend((1..=20).map(|m| s.late("q9", "bad.hidden.example", "block", &at(m))));
    s.post(blocks).await;
    blocks_checked(&s.c).await;
    let mut answer = s.query("bad.hidden.example");
    answer["profile"] = json!("kids");
    s.post(vec![answer]).await;
    let q9 = s.ans_key("hidden.example");
    let q8 = q9.replace(":q9:", ":q8:");
    for (key, obtained) in [(q9, at(1)), (q8, at(60))] {
        let a =
            s.c.state
                .alerts
                .get_by_key(&key)
                .await
                .unwrap()
                .expect("its alert");
        assert_eq!(a.count, 1, "{key}");
        assert_eq!(
            a.details["obtained_at"],
            json!(obtained),
            "{key}: its newest Block"
        );
    }
}

/// W3 — core.md §7 `category_answered`, §9 Dedupe: an answer the Block's scan counted, whose own
/// lookup step runs after the scan, counts once; so does one the ingest counted while the scan,
/// which had read it, was still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_counts_once_whether_the_scan_or_the_ingest_sees_it_first() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    // No background worker from here on: the test orders the scan and the ingest.
    stop_workers(&s.c).await;
    let generation = s.generation("q9");
    let info = |r: &picket_api::logs::QueryRecord| picket_core::lookups::ingest::QueryInfo::of(r, false);

    // The scan counts the answer, then the answer's own lookup step runs.
    let key = &s.ans_key("after.example");
    insert_block(&s.c, "bad.after.example", &generation).await;
    let rec = answer_in_partition(&s.c, &s.edge.id, 9001, "bad.after.example");
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();
    assert_eq!(alert_count(&s.c, key).await, 1);
    picket_core::lookups::ingest::apply(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        vec![info(&rec)],
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    assert_eq!(
        alert_count(&s.c, key).await,
        1,
        "the ingest adds the scan's answer again"
    );

    // The scan reads the answer and stalls (older partitions held exclusively, each up to its
    // busy timeout); the answer's lookup step runs while the Block is claimed.
    let key = &s.ans_key("during.example");
    let store = picket_core::logs::LogStore::new(&s.c.state.data_dir);
    let mut held = Vec::new();
    for h in 1..=3 {
        let hour = picket_core::logs::partition::hour_start(
            &(Timestamp::now() - jiff::SignedDuration::from_hours(h)),
        );
        let part = store.open(&hour, true).unwrap().unwrap();
        part.conn
            .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE")
            .unwrap();
        held.push(part);
    }
    insert_block(&s.c, "bad.during.example", &generation).await;
    let rec = answer_in_partition(&s.c, &s.edge.id, 9002, "bad.during.example");
    let st = s.c.state.clone();
    let job = tokio::spawn(async move { picket_core::lookups::answered::pass(&st).await.unwrap() });
    wait_for("the Block claimed", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE name = 'bad.during.example' AND answers_checked = 1",
        )
        .await
            == 1
    })
    .await;
    picket_core::lookups::ingest::apply(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        vec![info(&rec)],
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    assert_eq!(alert_count(&s.c, key).await, 1, "the ingest counts it");
    for p in &held {
        p.conn.execute_batch("ROLLBACK").unwrap();
    }
    drop(held);
    job.await.unwrap();
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT answers_checked FROM lookup_blocks WHERE name = 'bad.during.example'"
        )
        .await,
        2
    );
    assert_eq!(alert_count(&s.c, key).await, 1, "the scan adds it again");
}

/// core.md §7 `category_answered`, §9 Dedupe (README §2 Bounded): 300 answers with one
/// timestamp, all counted, leave the newest 200 identities; a later Block row's scan orders its
/// answers as the ledger keeps them (time, then edge, boot and seq), so it reads only identities
/// still kept and counts none again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_with_equal_times_are_counted_once() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    // No background worker from here on: the test orders the scans and the ingest.
    stop_workers(&s.c).await;
    let generation = s.generation("q9");
    let (name, key) = ("bad.equal.example", &s.ans_key("equal.example"));
    insert_block(&s.c, name, &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();
    let ts = now_ts();
    let infos: Vec<_> = (1..=300)
        .map(|seq| {
            let rec = answer_at(&s.c, &s.edge.id, seq, name, &ts);
            picket_core::lookups::ingest::QueryInfo::of(&rec, false)
        })
        .collect();
    picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, infos, vec![])
        .await
        .unwrap()
        .expect("the edge key holds");
    assert_eq!(alert_count(&s.c, key).await, 300);
    insert_block(&s.c, name, &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();
    assert_eq!(
        alert_count(&s.c, key).await,
        300,
        "every answer was counted already"
    );
}

/// core.md §7 `category_answered`, §9 Dedupe (README §2 Bounded): a Block's scan reads 99
/// counted answers and stalls (older partitions held exclusively, each up to its busy timeout);
/// meanwhile 201 newer answers arrive and are counted, past the 200 identities kept per name. The
/// identities the running scan holds are kept until it commits, so it counts none of them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_scan_keeps_the_counted_answers_it_holds() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    stop_workers(&s.c).await;
    let generation = s.generation("q9");
    let (name, key) = ("bad.racing.example", &s.ans_key("racing.example"));
    let info = |r: &picket_api::logs::QueryRecord| picket_core::lookups::ingest::QueryInfo::of(r, false);
    insert_block(&s.c, name, &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();
    let infos: Vec<_> = (1..=99)
        .map(|seq| info(&answer_in_partition(&s.c, &s.edge.id, seq, name)))
        .collect();
    picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, infos, vec![])
        .await
        .unwrap()
        .expect("the edge key holds");
    assert_eq!(alert_count(&s.c, key).await, 99);
    let store = picket_core::logs::LogStore::new(&s.c.state.data_dir);
    let mut held = Vec::new();
    // The scan opens the held partitions only once it has read the current hour.
    let mut held_paths = Vec::new();
    for h in 1..=5 {
        let hour = picket_core::logs::partition::hour_start(
            &(Timestamp::now() - jiff::SignedDuration::from_hours(h)),
        );
        let part = store.open(&hour, true).unwrap().unwrap();
        part.conn
            .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE")
            .unwrap();
        held.push(part);
        held_paths.push(std::fs::canonicalize(store.path_for(&hour)).unwrap());
    }
    let ours = opened(&held_paths);
    insert_block(&s.c, name, &generation).await;
    let st = s.c.state.clone();
    let scan = tokio::spawn(async move { picket_core::lookups::answered::pass(&st).await.unwrap() });
    wait_for("the Block claimed", 10, || async {
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 1",
        )
        .await
            == 1
    })
    .await;
    // The scan has read the current hour (answers 1–99) and waits on the held partitions: it
    // has one of them open.
    common::wait::poll("the scan to reach the held partitions", || async {
        opened(&held_paths) > ours
    })
    .await;
    let infos: Vec<_> = (100..=300)
        .map(|seq| info(&answer_in_partition(&s.c, &s.edge.id, seq, name)))
        .collect();
    picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, infos, vec![])
        .await
        .unwrap()
        .expect("the edge key holds");
    assert_eq!(alert_count(&s.c, key).await, 300);
    for p in &held {
        p.conn.execute_batch("ROLLBACK").unwrap();
    }
    drop(held);
    scan.await.unwrap();
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM lookup_blocks WHERE answers_checked = 2",
        )
        .await,
        2,
        "the scan finished"
    );
    assert_eq!(
        alert_count(&s.c, key).await,
        300,
        "the scan's answers were counted before it read them"
    );
}

/// The default profile alerts on no provider (it alerts on every `security` provider unset), so
/// only the test's profiles do.
async fn quiet_default_profile(c: &Core) {
    let mut p = c.state.config.model().await.unwrap().profiles["default"].clone();
    p.traffic_alerts.lookup_providers = Some(vec![]);
    c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Update("default".into(), serde_json::to_value(&p).unwrap()),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    // Answers meet the alerting profiles in the lookups runtime's model, which reloads on its own.
    assert!(
        c.state.lookups.reloaded(&c.state, Duration::from_secs(10)).await,
        "the lookups runtime saw the default profile's change"
    );
}

impl Setup {
    /// A `check` record of profile `kids` (decision record 0042).
    fn check(&self, qname: &str, late: bool, answer: bool, retry: &[&str]) -> Value {
        json!({"t": "check", "ts": now_ts(), "boot": "b1", "seq": self.next(), "profile": "kids",
               "qname": qname, "qtype": "A", "late": late, "answer": answer, "retry": retry})
    }

    async fn alert_count(&self, key: &str) -> i64 {
        self.c
            .state
            .alerts
            .get_by_key(key)
            .await
            .unwrap()
            .map(|a| a.count)
            .unwrap_or(0)
    }
}

/// #186 (decision record 0042): a profile with `query_log: blocked_and_problems` and an async
/// attachment gets its
/// checks derived into the edge's config (nothing to configure; the default profile gets none):
/// the query types of the provider's scope, and answers (it attaches
/// a security provider). Its `check` records queue core's lookups and are stored nowhere
/// searchable (no partition, no `log_records` or `queries_by_transport`, their own `log_checks`).
/// The Block core's lookup brings raises `category_answered` for the answer noted without a
/// record, without evidence (no record holds it); a resend adds
/// nothing (nor to `log_checks`), and a later answer counts against the Block as it arrives.
/// Each wait below is on the batch's ack, after which its lookup effects are committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_records_feed_lookups_and_alerts_without_storing_queries() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        by_name(),
    )
    .await;
    quiet_default_profile(&s.c).await;
    let id = s.edge.id.clone();
    wait_for("the edge's config to name kids' checks", 10, || async {
        s.c.state.edges.publisher.current(&id).is_some_and(|p| {
            let c = &p.config.checks;
            c.get("kids")
                .is_some_and(|k| k.allowed_late == ["A", "AAAA", "CNAME", "HTTPS"] && k.answers && !k.retries)
                && !c.contains_key("default")
        })
    })
    .await;
    wait_for("the lookups runtime to see the quiet default", 10, || async {
        s.c.state.lookups.model().profiles["default"]
            .traffic_alerts
            .lookup_providers
            == Some(vec![])
    })
    .await;

    let first = vec![s.check("bad.example.org", true, true, &[])];
    s.post(first.clone()).await;
    let key = "category_answered:provider:q9:unrecorded:bad.example.org";
    // The alert commits with the Block; the lookup's row goes once its result is stored.
    wait_for(
        "the alert from core's own Block, and its row settled",
        20,
        || async {
            s.alert_count(key).await == 1 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
        },
    )
    .await;
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT source FROM lookup_verdicts WHERE name = 'bad.example.org'"
        )
        .await,
        "core"
    );
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.edge.as_deref(), Some(id.as_str()));
    assert_eq!(a.details["unrecorded_answers"], 1);
    assert_eq!(a.details["evidence_retained"], false);
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM alert_evidence_rules").await,
        0,
        "no rule for an answer no record holds"
    );
    // Stored nowhere searchable, counted on its own.
    assert_eq!(counter(&s.c, "log_checks", &[("edge", id.as_str())]), 1.0);
    assert_eq!(counter(&s.c, "log_records", &[]), 0.0);
    assert_eq!(counter(&s.c, "queries_by_transport", &[]), 0.0);
    assert_eq!(s.module.calls(), 1);

    // A resend (the same records) adds nothing: once acked, no row is queued (so no lookup can
    // follow), the alert stands and the record isn't counted again.
    s.post(first).await;
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(s.alert_count(key).await, 1);
    assert_eq!(s.module.calls(), 1);
    assert_eq!(counter(&s.c, "log_checks", &[("edge", id.as_str())]), 1.0);
    // A later answer counts against the Block as it arrives (in the batch's transaction); a name
    // that isn't late (allowed by an allow bundle, say) queues nothing.
    s.post(vec![
        s.check("bad.example.org", true, true, &[]),
        s.check("other.example.net", false, true, &[]),
    ])
    .await;
    assert_eq!(s.alert_count(key).await, 2, "the second answer counted");
    assert_eq!(q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await, 0);
    assert_eq!(s.module.calls(), 1, "no lookup for the answer that isn't late");
    assert_eq!(counter(&s.c, "log_checks", &[("edge", id.as_str())]), 3.0);
}

/// #186 (decision record 0042): an answer from a `check` record meets a Block not yet claimed by
/// the Block scan (in the same batch: a late answer); the answer of a retry a `check` record asks
/// for is noted without a record, and the late answer that settles the retry raises for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_answers_meet_unclaimed_blocks_and_late_answers() {
    let s = Setup::new(
        http_json(json!({"after_answer_timeout_ms": 100})),
        json!({"id": "kids", "name": "Kids", "query_log": "none", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    quiet_default_profile(&s.c).await;
    let id = s.edge.id.clone();
    wait_for("the edge's config to name kids' checks", 10, || async {
        s.c.state.edges.publisher.current(&id).is_some_and(|p| {
            p.config
                .checks
                .get("kids")
                .is_some_and(|k| k.retries && k.answers && k.allowed_late.is_empty())
        })
    })
    .await;
    // The late Block and the answer in one batch: the Block is unclaimed when the answer is
    // checked, and no scan would find the answer.
    s.post(vec![
        s.late("q9", "evil.one.org", "block", &now_ts()),
        s.check("evil.one.org", false, true, &[]),
    ])
    .await;
    wait_for("the alert from the unclaimed Block", 10, || async {
        s.alert_count("category_answered:provider:q9:unrecorded:evil.one.org")
            .await
            == 1
    })
    .await;
    // A failed sync lookup answered anyway (fail open): the retry is queued and the answer
    // noted, and the late Block (another batch) raises for it.
    s.post(vec![s.check("evil.two.org", false, true, &["q9"])]).await;
    assert_eq!(
        q::<String>(
            &s.c,
            "SELECT reason FROM lookup_queue WHERE name = 'evil.two.org'"
        )
        .await,
        "retry"
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_unrecorded WHERE name = 'evil.two.org'"
        )
        .await,
        1,
        "the answer is noted"
    );
    s.post(vec![s.late("q9", "evil.two.org", "block", &now_ts())])
        .await;
    wait_for("the alert from the row", 10, || async {
        s.alert_count("category_answered:provider:q9:unrecorded:evil.two.org")
            .await
            == 1
    })
    .await;
    let a =
        s.c.state
            .alerts
            .get_by_key("category_answered:provider:q9:unrecorded:evil.two.org")
            .await
            .unwrap()
            .unwrap();
    assert_eq!(a.details["unrecorded_answers"], 1);
    assert_eq!(a.details["block_source"], json!(id));
    wait_for("the settled retry", 20, || async {
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.module.calls(), 0, "the late answers settled every retry");
}

/// #186 (decision record 0042): a sync-only attachment (no retries, no re-checks) queues
/// nothing for a `check` record's answer, which is noted all the same; the edge's late answer
/// with the provider's Block (a log batch: one caller of `store::record`) raises for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_record_meets_a_sync_attachments_later_block() {
    let s = Setup::new(
        http_json(json!({"retries": false})),
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems", "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
        by_name(),
    )
    .await;
    quiet_default_profile(&s.c).await;
    let id = s.edge.id.clone();
    wait_for("the edge's config to name kids' checks", 10, || async {
        s.c.state.edges.publisher.current(&id).is_some_and(|p| {
            p.config
                .checks
                .get("kids")
                .is_some_and(|k| k.answers && !k.retries && k.allowed_late.is_empty())
        })
    })
    .await;
    s.post(vec![s.check("evil.three.org", false, true, &[])]).await;
    assert_eq!(
        q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await,
        0,
        "nothing to queue"
    );
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count FROM lookup_unrecorded WHERE name = 'evil.three.org'"
        )
        .await,
        1
    );
    let key = "category_answered:provider:q9:unrecorded:evil.three.org";
    assert_eq!(s.alert_count(key).await, 0, "no Block yet");
    s.post(vec![s.late("q9", "evil.three.org", "block", &now_ts())])
        .await;
    assert_eq!(s.alert_count(key).await, 1, "raised in the Block's transaction");
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["unrecorded_answers"], 1);
    assert_eq!(a.edge.as_deref(), Some(id.as_str()));
    // Another Block row of the name counts the same answer no more.
    s.post(vec![s.late("q9", "evil.three.org", "block", &now_ts())])
        .await;
    assert_eq!(s.alert_count(key).await, 1);
    assert_eq!(s.module.calls(), 0);
}

/// #186 (decision record 0042): an async lookup finds a name clean first (a Clean that isn't
/// kept, `clean_ttl_s` 0) and its queue row goes; a later query of the name is looked up again
/// and core's lookup (the other caller of `store::record`) finds it bad: that Block raises for
/// both answers noted without a record, the one from before the Clean included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_record_meets_a_block_after_a_clean() {
    let module = ScriptedModule::new("http_json", |_cfg, _name, n| {
        Box::pin(async move {
            let verdict = if n == 0 {
                Verdict::Clean
            } else {
                Verdict::Block {
                    score: Some(9.0),
                    reason: "risk >= 7".into(),
                }
            };
            Ok(Answer {
                verdict,
                detail: None,
            })
        })
    });
    let s = Setup::new(
        http_json(json!({"cache": {"clean_ttl_s": 0}})),
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems", "lookup_providers": [{"provider": "q9", "timing": "after_answer"}]}),
        module,
    )
    .await;
    quiet_default_profile(&s.c).await;
    let id = s.edge.id.clone();
    wait_for("the edge's config to name kids' checks", 10, || async {
        s.c.state
            .edges
            .publisher
            .current(&id)
            .is_some_and(|p| p.config.checks.get("kids").is_some_and(|k| k.answers))
    })
    .await;
    let key = "category_answered:provider:q9:unrecorded:flip.example.org";
    s.post(vec![s.check("flip.example.org", true, true, &[])]).await;
    wait_for("core's first lookup (Clean) to settle its row", 20, || async {
        s.module.calls() == 1 && q::<i64>(&s.c, "SELECT count(*) FROM lookup_queue").await == 0
    })
    .await;
    assert_eq!(s.alert_count(key).await, 0);
    s.post(vec![s.check("flip.example.org", true, true, &[])]).await;
    wait_for("the alert from core's second lookup (Block)", 20, || async {
        s.alert_count(key).await == 2
    })
    .await;
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["unrecorded_answers"], 2);
    assert_eq!(a.details["block_source"], "core");
    assert_eq!(s.module.calls(), 2);
}

/// #186 (decision record 0042): a profile that only alerts on a provider (named in its
/// `traffic_alerts.lookup_providers`, not attached) sends its answers, and a Block of that provider
/// brought by another profile's lookup raises for them; an unset list with nothing attached
/// sends none (the render tests cover that).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_record_alerts_on_a_provider_the_profile_only_names() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems", "traffic_alerts": { "lookup_providers": ["q9"] }}),
        by_name(),
    )
    .await;
    quiet_default_profile(&s.c).await;
    let id = s.edge.id.clone();
    wait_for("the edge's config to name kids' checks", 10, || async {
        s.c.state.edges.publisher.current(&id).is_some_and(|p| {
            p.config
                .checks
                .get("kids")
                .is_some_and(|k| k.answers && !k.retries && k.allowed_late.is_empty())
        })
    })
    .await;
    s.post(vec![s.check("evil.four.org", false, true, &[])]).await;
    // q9's Block from a sync lookup of the default profile (its late answer).
    let mut other = s.late("q9", "evil.four.org", "block", &now_ts());
    other["profile"] = json!("default");
    s.post(vec![other]).await;
    let key = "category_answered:provider:q9:unrecorded:evil.four.org";
    assert_eq!(s.alert_count(key).await, 1);
    let a = s.c.state.alerts.get_by_key(key).await.unwrap().unwrap();
    assert_eq!(a.details["unrecorded_answers"], 1);
    assert_eq!(
        a.details["evidence_retained"], false,
        "kids keeps no record of it"
    );
}

/// #729: a provider's Block meets each device's answers on its own. Two devices sharing one
/// display name (the first an edge's, seen twice) and a profile that logs no
/// allowed query answer one name: the device alerts count their own answers, name the oldest one
/// newly
/// counted (`answered_at`, record, device key), keep that record's context and copy only their own
/// device's records; the answer no record holds stays in an alert of its own with no device,
/// context or evidence. The same holds when the answers come first and the Block's scan finds
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_alerts_each_device_and_keep_unrecorded_answers_apart() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    s.c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(
                json!({"id": "nolog", "name": "No log", "query_log": "blocked_and_problems",
                              "traffic_alerts": {"lookup_providers": ["q9"]}}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, Duration::from_secs(10))
            .await,
        "the lookups runtime saw the profile"
    );
    let t0 = Timestamp::now() - jiff::SignedDuration::from_mins(5);
    let at = |secs: i64| common::logs::ts(t0 + jiff::SignedDuration::from_secs(secs));
    // The first device: an edge's, by its MAC; the second: an address of its own.
    let first = |qname: &str, secs: i64| {
        let mut q = common::edge::query("b1", s.next(), &at(secs), qname, None);
        q["mac"] = json!("aa:00:00:00:00:0a");
        q["network"] = json!("lan");
        q["device_key"] = json!("mac:aa:00:00:00:00:0a");
        q
    };
    let second = |qname: &str, secs: i64| {
        let mut q = common::edge::query("b1", s.next(), &at(secs), qname, None);
        q["source_addr"] = json!("192.168.1.141");
        q["device_key"] = json!("addr:192.168.1.141");
        q
    };
    let edge = s.edge.id.clone();
    let key = |device: &str, domain: &str| {
        picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Provider("q9"),
            Some((&edge, &format!("{edge}/{device}"))),
            domain,
        )
    };
    let unrecorded = |domain: &str| {
        picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Provider("q9"),
            None,
            domain,
        )
    };
    let alert = |k: String| {
        let st = s.c.state.clone();
        async move { st.alerts.get_by_key(&k).await.unwrap() }
    };

    // The Block first, then the answers: each device's arrive in one batch.
    s.post(vec![s.late("q9", "bad.first.example", "block", &now_ts())])
        .await;
    blocks_checked(&s.c).await;
    let check = json!({"t": "check", "ts": at(3), "boot": "b1", "seq": s.next(), "profile": "nolog",
                       "qname": "bad.first.example", "qtype": "A", "late": false, "answer": true, "retry": []});
    s.post(vec![
        first("bad.first.example", 1),
        second("bad.first.example", 2),
        first("bad.first.example", 4),
        check,
    ])
    .await;
    let a = alert(key("mac:aa:00:00:00:00:0a", "first.example"))
        .await
        .expect("the first device's alert");
    assert_eq!(a.count, 2, "its own two answers");
    assert_eq!(a.details["answered_at"], json!(at(1)), "its oldest answer");
    assert_eq!(a.details["device_key"], "mac:aa:00:00:00:00:0a");
    assert_eq!(a.details["evidence_retained"], true);
    assert_eq!(a.edge.as_deref(), Some(edge.as_str()));
    let b = alert(key("addr:192.168.1.141", "first.example"))
        .await
        .expect("the second device's alert");
    assert_eq!(b.count, 1);
    assert_eq!(b.details["answered_at"], json!(at(2)));
    assert_eq!(b.details["source_addr"], "192.168.1.141");
    let u = alert(unrecorded("bad.first.example"))
        .await
        .expect("the answer no record holds");
    assert_eq!(u.count, 1);
    assert_eq!(u.details["unrecorded_answers"], 1);
    assert_eq!(u.details["evidence_retained"], false);
    assert!(u.details.get("device").is_none() && u.details.get("answered_at").is_none());
    assert_eq!(
        q::<i64>(
            &s.c,
            "SELECT count(*) FROM alerts WHERE kind = 'category_answered'"
        )
        .await,
        3
    );
    // Context: the first device's first answer; none for the others.
    let (st, v) = common::bundles::get(&s.c, &format!("/alerts/{}", a.id)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["device_context"]["at"], json!(at(1)));
    assert_eq!(v["device_context"]["device_key"], "mac:aa:00:00:00:00:0a");
    for id in [b.id, u.id] {
        let (_, v) = common::bundles::get(&s.c, &format!("/alerts/{id}")).await;
        assert!(v["device_context"].is_null(), "{v}");
    }
    // Evidence: each device's own records only; none for the answer no record holds.
    let c = &s.c;
    let copies = |id: i64| async move {
        q::<i64>(
            c,
            &format!("SELECT count(*) FROM alert_evidence WHERE alert_id = {id}"),
        )
        .await
    };
    wait_for("each device's evidence", 20, || async {
        copies(a.id).await == 2 && copies(b.id).await == 1
    })
    .await;
    assert_eq!(copies(u.id).await, 0);
    assert_eq!(
        q::<i64>(
            &s.c,
            &format!(
                "SELECT count(*) FROM alert_evidence_rules WHERE alert_id = {}",
                u.id
            )
        )
        .await,
        0
    );

    // The answers first, then the Block: its scan raises one alert per device.
    s.post(vec![
        first("bad.second.example", 5),
        second("bad.second.example", 6),
    ])
    .await;
    s.post(vec![s.late("q9", "bad.second.example", "block", &now_ts())])
        .await;
    blocks_checked(&s.c).await;
    for (device, secs) in [("mac:aa:00:00:00:00:0a", 5), ("addr:192.168.1.141", 6)] {
        let a = alert(key(device, "second.example"))
            .await
            .unwrap_or_else(|| panic!("{device}'s alert from the scan"));
        assert_eq!(a.count, 1, "{device}");
        assert_eq!(a.details["answered_at"], json!(at(secs)), "{device}");
    }
    assert!(alert(unrecorded("bad.second.example")).await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrecorded_names_under_one_domain_local_and_private_reverse_answers_and_long_names() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids", "traffic_alerts": {"lookup_providers": ["q9"]}}),
        by_name(),
    )
    .await;
    s.c.state
        .config
        .apply(
            EntityKind::Profile,
            Op::Create(
                json!({"id": "nolog", "name": "No log", "query_log": "blocked_and_problems",
                              "traffic_alerts": {"lookup_providers": ["q9"]}}),
            ),
            Actor::cli(),
            None,
        )
        .await
        .unwrap();
    assert!(
        s.c.state
            .lookups
            .reloaded(&s.c.state, Duration::from_secs(10))
            .await
    );
    let at = |secs: i64| common::logs::ts(Timestamp::now() - jiff::SignedDuration::from_secs(secs));

    // 1. Unrecorded answers for distinct names under one domain get separate alerts.
    s.post(vec![
        s.late("q9", "a.shared.example", "block", &now_ts()),
        s.late("q9", "b.shared.example", "block", &now_ts()),
    ])
    .await;
    blocks_checked(&s.c).await;
    s.post(vec![
        json!({"t": "check", "ts": at(5), "boot": "b1", "seq": s.next(), "profile": "nolog",
               "qname": "a.shared.example", "qtype": "A", "late": false, "answer": true, "retry": []}),
        json!({"t": "check", "ts": at(4), "boot": "b1", "seq": s.next(), "profile": "nolog",
               "qname": "b.shared.example", "qtype": "A", "late": false, "answer": true, "retry": []}),
    ])
    .await;
    let key_a = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Provider("q9"),
        None,
        "a.shared.example",
    );
    let key_b = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Provider("q9"),
        None,
        "b.shared.example",
    );
    assert_ne!(key_a, key_b);
    let alert_a =
        s.c.state
            .alerts
            .get_by_key(&key_a)
            .await
            .unwrap()
            .expect("a alert");
    let alert_b =
        s.c.state
            .alerts
            .get_by_key(&key_b)
            .await
            .unwrap()
            .expect("b alert");
    assert_eq!(alert_a.count, 1);
    assert_eq!(alert_b.count, 1);

    // 2. Local step-0 answers and private reverse PTR answers are excluded from answered-name scan.
    let mut local_q = common::edge::query("b1", s.next(), &at(3), "printer.local.example", None);
    local_q["profile"] = json!("kids");
    local_q["reason"] = json!({"step": 0, "kind": "local", "stage": "query"});
    let mut rev_q = common::edge::query("b1", s.next(), &at(3), "1.0.168.192.in-addr.arpa", None);
    rev_q["profile"] = json!("kids");
    rev_q["qtype"] = json!("PTR");
    s.post(vec![local_q, rev_q]).await;
    s.post(vec![
        s.late("q9", "printer.local.example", "block", &now_ts()),
        s.late("q9", "1.0.168.192.in-addr.arpa", "block", &now_ts()),
    ])
    .await;
    blocks_checked(&s.c).await;
    let local_alerts: i64 = q(
        &s.c,
        "SELECT count(*) FROM alerts WHERE kind = 'category_answered'
           AND (dedupe_key LIKE '%printer.local.example%' OR dedupe_key LIKE '%in-addr.arpa%')",
    )
    .await;
    assert_eq!(
        local_alerts, 0,
        "local step-0 and private reverse answers must not raise"
    );

    // 3. Extremely long escaped binary-label name (> 900 bytes, valid <=63-octet DNS labels)
    // still raises an alert when blocked.
    let seg = "\\001".repeat(58);
    let long_name = format!("{seg}.{seg}.{seg}.{seg}.long.example");
    assert!(long_name.len() > 900);
    let mut long_q = common::edge::query("b1", s.next(), &at(2), &long_name, None);
    long_q["profile"] = json!("kids");
    long_q["device"] = json!("d".repeat(200));
    s.post(vec![long_q]).await;
    s.post(vec![s.late("q9", &long_name, "block", &now_ts())]).await;
    blocks_checked(&s.c).await;
    let edge = s.edge.id.clone();
    let group = "d".repeat(200);
    let long_key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Provider("q9"),
        Some((&edge, &group)),
        &long_name,
    );
    let long_alert =
        s.c.state
            .alerts
            .get_by_key(&long_key)
            .await
            .unwrap()
            .expect("long binary-label name must still raise alert");
    assert_eq!(long_alert.count, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_alert_store_does_not_count_refused_answer_alerts() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    stop_workers(&s.c).await;
    let generation = s.generation("q9");
    let name = "bad.capped.example";
    insert_block(&s.c, name, &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();

    // Fill the category_answered per-kind cap so Alerts::raise_in refuses the new alert.
    s.c.state
        .db
        .write(|c| {
            c.execute(
                "WITH RECURSIVE seq(n) AS (
                     SELECT 1 UNION ALL SELECT n + 1 FROM seq WHERE n < ?1
                 )
                 INSERT INTO alerts(
                     type, severity, kind, dedupe_key, title, details_json,
                     first_seen, last_seen, count, state
                 )
                 SELECT
                     'security', 'warning', 'category_answered',
                     'category_answered:cap-' || n, 'cap', '{}',
                     '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 'resolved'
                 FROM seq",
                [picket_core::alerts::MAX_PER_KIND],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    let rec = answer_in_partition(&s.c, &s.edge.id, 1, name);
    let info = picket_core::lookups::ingest::QueryInfo::of(&rec, false);
    let applied =
        picket_core::lookups::ingest::apply(&s.c.state, &s.edge.id, &s.edge.fingerprint, vec![info], vec![])
            .await
            .unwrap()
            .expect("the edge key holds");
    assert_eq!(
        applied.alerts, 0,
        "refused alert must not increment applied.alerts"
    );
    assert_eq!(s.c.state.alerts.dropped(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_to_store_query_does_not_raise_answer_alert() {
    let s = Setup::new(
        http_json(json!({})),
        json!({"id": "kids", "name": "Kids"}),
        by_name(),
    )
    .await;
    let generation = s.generation("q9");
    let name = "bad.unstored.example";
    insert_block(&s.c, name, &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();

    // Direct apply with stored = false raises no alert.
    let q_rec: picket_api::logs::QueryRecord = serde_json::from_value(s.query(name)).unwrap();
    let mut unstored = picket_core::lookups::ingest::QueryInfo::of(&q_rec, false);
    unstored.stored = false;
    let applied = picket_core::lookups::ingest::apply(
        &s.c.state,
        &s.edge.id,
        &s.edge.fingerprint,
        vec![unstored],
        vec![],
    )
    .await
    .unwrap()
    .expect("the edge key holds");
    assert_eq!(applied.alerts, 0);
    assert!(
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("unstored.example"))
            .await
            .unwrap()
            .is_none()
    );

    // End-to-end log ingest: force seq 500 to fail partition storage while seq 501 stores.
    let now = Timestamp::now();
    let hour = picket_core::logs::partition::hour_start(&now);
    let store = picket_core::logs::LogStore::new(&s.c.state.data_dir);
    let part = store.open(&hour, true).unwrap().unwrap();
    part.conn
        .execute_batch(
            "CREATE TRIGGER fail_seq_500 BEFORE INSERT ON events WHEN NEW.seq = 500
             BEGIN SELECT RAISE(ABORT, 'injected store failure'); END;",
        )
        .unwrap();
    drop(part);

    let mut q_fail = s.query("bad.failonly.example");
    q_fail["seq"] = json!(500);
    q_fail["ts"] = json!(picket_api::time::format_micros(&now));
    insert_block(&s.c, "bad.failonly.example", &generation).await;
    picket_core::lookups::answered::pass(&s.c.state).await.unwrap();

    let mut q_ok = s.query(name);
    q_ok["seq"] = json!(501);
    q_ok["ts"] = json!(picket_api::time::format_micros(&now));

    let resp = s.edge.post_logs(&[q_fail, q_ok.clone()]).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let part = store.open(&hour, false).unwrap().unwrap();
    let stored_500: i64 = part
        .conn
        .query_row("SELECT count(*) FROM events WHERE seq = 500", [], |r| r.get(0))
        .unwrap();
    let stored_501: i64 = part
        .conn
        .query_row("SELECT count(*) FROM events WHERE seq = 501", [], |r| r.get(0))
        .unwrap();
    drop(part);
    assert_eq!(stored_500, 0, "seq 500 must fail to store");
    assert_eq!(stored_501, 1, "seq 501 must store");

    // No alert linking to the unstored query; alert raised for the stored query.
    assert!(
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("failonly.example"))
            .await
            .unwrap()
            .is_none(),
        "must not raise alert linking to a query that failed to reach storage"
    );
    let ok_alert =
        s.c.state
            .alerts
            .get_by_key(&s.ans_key("unstored.example"))
            .await
            .unwrap()
            .expect("stored query must raise alert");
    assert_eq!(ok_alert.count, 1);

    // Resending the stored query as a duplicate stays idempotent and keeps stored = true.
    let resp2 = s.edge.post_logs(&[q_ok]).await;
    assert_eq!(resp2.status(), 200, "{}", resp2.text().await.unwrap());
    assert_eq!(s.alert_count(&s.ans_key("unstored.example")).await, 1);
}
