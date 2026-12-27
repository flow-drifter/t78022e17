//! Run retention (storage.md §3–§4): what an unfinished run leaves, the runs a bundle version
//! records, closed entries' ages, recorded sweeps and bounded `policy_drops`.

use super::*;

/// F3, F2: a run stopped before its final transaction has published nothing, so retention
/// there finds nothing of it; a crash or a dropped job leaves the last finished set, with only
/// the run's registration to forget; and a finished run is never forgotten.
#[tokio::test(flavor = "multi_thread")]
async fn retention_around_an_unfinished_run_and_what_it_leaves() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "u", "name": "U", "provider": "manual", "format": "plain"}),
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/u/file")
        .header("content-type", "text/plain")
        .body("a.example\nb.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 1", || async {
        runs(&c, "u").await == 1 && !c.state.feeds.is_busy("u")
    })
    .await;
    assert_eq!(open_keys(&c, "u").len(), 2);
    // Retention may drop what was closed long ago: make the clock irrelevant.
    common::feeds::age_entries(&c, "u", "2020-01-01T00:00:00.000000Z").await;
    exec(
        &c,
        "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z', confirmed_at = NULL",
    )
    .await;
    let before = common::feeds::stored(&c, "u");
    for round in 0..2 {
        let blob = store_blob(&c, "u", b"b.example\nc.example\n").await;
        let mut job = download_job(&c, "u", blob).await;
        // Up to its final transaction: the run's segment, which closes a.example, is written.
        step_to_final(&mut job).await;
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: the open run published nothing"
        );
        retention_pass(&c).await;
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: retention finds nothing of an open run"
        );
        if round == 0 {
            // A crash: the next start forgets the open run.
            std::mem::forget(job);
            picket_core::feeds::store::forget_open_runs(&c.state.db)
                .await
                .unwrap();
        } else {
            // A dropped job: its guard forgets the run.
            drop(job);
            wait_until("the run to be forgotten", || async {
                q_i64(&c, "SELECT count(*) FROM feed_runs_open WHERE feed_id = ?1", "u").await == 0
            })
            .await;
        }
        assert_eq!(
            common::feeds::stored(&c, "u"),
            before,
            "round {round}: the last finished set"
        );
        assert_eq!(runs(&c, "u").await, 1);
    }
    // A finished run is never forgotten, whoever asks (F2): the check is made inside the writer.
    let r = ui(&c, Method::PUT, "/feeds/u/file")
        .base_version(&get_json(&c, "/feeds/u/file").await["version"])
        .header("content-type", "text/plain")
        .body("b.example\nd.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 2", || async {
        runs(&c, "u").await == 2 && !c.state.feeds.is_busy("u")
    })
    .await;
    let after = open_keys(&c, "u");
    let last = run_list(&c, "u").await.last().unwrap().0;
    assert!(
        !picket_core::feeds::store::forget_run(&c.state.db, last)
            .await
            .unwrap()
    );
    assert_eq!(runs(&c, "u").await, 2);
    assert_eq!(open_keys(&c, "u"), after, "the stored run's changes stay");
}

/// F7: a bundle version that records a run of a feed whose id holds `_` keeps that run.
#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_recorded_runs_of_feed_ids_with_underscores() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "my_feed", "name": "R", "provider": "manual", "format": "plain"}),
    )
    .await;
    let v1: Value = ui(&c, Method::PUT, "/feeds/my_feed/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    wait_until("run 1", || async {
        runs(&c, "my_feed").await == 1 && !c.state.feeds.is_busy("my_feed")
    })
    .await;
    let r = ui(&c, Method::PUT, "/feeds/my_feed/file")
        .base_version(&v1["version"])
        .header("content-type", "text/plain")
        .body("b.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("run 2", || async {
        runs(&c, "my_feed").await == 2 && !c.state.feeds.is_busy("my_feed")
    })
    .await;
    let run1 = q_i64(&c, "SELECT min(id) FROM feed_runs WHERE feed_id = ?1", "my_feed").await;
    common::feeds::age_entries(&c, "my_feed", "2020-01-01T00:00:00.000000Z").await;
    exec(
        &c,
        &format!(
            "UPDATE feed_runs SET downloaded_at = '2020-01-01T00:00:00.000000Z', confirmed_at = '2020-01-01T00:00:00.000000Z' WHERE feed_id = 'my_feed';
             INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
               VALUES ('b', 'h', '{{}}', '{{\"my_feed\":{run1}}}', 'd', '', '2020-01-01T00:00:00.000000Z', 1, 0);"
        ),
    )
    .await;
    retention_pass(&c).await;
    assert_eq!(
        runs(&c, "my_feed").await,
        2,
        "run {run1} is recorded by a bundle version"
    );
    // The entries live at run 1 stay too (a.example, closed by run 2).
    let a = common::feeds::stored(&c, "my_feed")
        .iter()
        .filter(|r| r.key == "example.a")
        .count();
    assert_eq!(a, 1);
}

/// F6: entries a recorded run needs stay, and those of another feed that nothing needs go in
/// the same pass.
#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_what_a_recorded_run_needs_and_drops_the_rest() {
    use picket_core::feeds::testkit;
    use picket_core::store::record::RunRef;
    let c = core_with(None, None).await;
    for id in ["p", "q"] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "manual", "format": "plain"}),
        )
        .await;
    }
    // 25,000 closed entries of `p` that a bundle version recording run 10 needs (closed by run
    // 11), and one entry of `q` that may go.
    let old = "2020-01-01T00:00:00.000000Z"
        .parse::<Timestamp>()
        .unwrap()
        .as_microsecond();
    let run = |id: u64| RunRef { id, at: old };
    let p: Vec<_> = (1..=25_000u64)
        .map(|i| {
            let mut r = testkit::name(i, &format!("p{i}.example"), run(1));
            r.removed = Some(run(11));
            r
        })
        .collect();
    testkit::put(&c.state, "p", Some(11), p).await.unwrap();
    let mut q = testkit::name(30_000, "q.example", run(1));
    q.removed = Some(run(12));
    testkit::put(&c.state, "q", Some(12), vec![q]).await.unwrap();
    exec(
        &c,
        "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
           VALUES ('b', 'h', '{}', '{\"p\":10}', 'd', '', '2020-01-01T00:00:00.000000Z', 1, 0);",
    )
    .await;
    retention_pass(&c).await;
    assert_eq!(common::feeds::stored(&c, "q").len(), 0, "q's entry goes");
    assert_eq!(common::feeds::stored(&c, "p").len(), 25_000, "p's entries stay");
}

/// The ids of a feed's runs as the runs endpoint lists them, oldest first.
async fn listed_runs(c: &Core, feed: &str) -> Vec<i64> {
    let v = get_json(c, &format!("/feeds/{feed}/runs?limit=100")).await;
    let mut ids: Vec<i64> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    ids.sort_unstable();
    ids
}

/// #171: an entry's age is the time of the run that closed it, which the entry carries. Under a
/// single `retention.short_term` window, runs age by their download time first while closed entries
/// carry their confirmation time (decision 0021): once earlier runs' download timestamps pass the
/// window, retention drops the row of the run that closed `b.example` and keeps the entry until
/// its own closing age passes 30 days.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_entry_keeps_its_age_without_its_closing_runs_row() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "retention": {"short_term": "30d"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "h", "name": "H", "provider": "manual", "format": "plain"}),
    )
    .await;
    let saves = [
        "a.example\nb.example\n",
        "a.example\n",
        "a.example\nc.example\n",
        "a.example\nc.example\nd.example\n",
    ];
    let mut version: Option<String> = None;
    for (n, text) in saves.iter().enumerate() {
        let r = ui(&c, Method::PUT, "/feeds/h/file")
            .base_version(&version)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the save's run", || async {
            runs(&c, "h").await == n as i64 + 1 && !c.state.feeds.is_busy("h")
        })
        .await;
    }
    let ids = listed_runs(&c, "h").await;
    assert_eq!(ids.len(), 4);
    let b = || {
        common::feeds::stored(&c, "h")
            .into_iter()
            .filter(|r| r.key == "example.b")
            .collect::<Vec<_>>()
    };
    let closer = b()[0].removed_run.unwrap() as i64;
    assert_eq!(closer, ids[1], "the second save closed b.example");

    // Simulate earlier runs whose download timestamp preceded confirmation (e.g. a held download),
    // so the closing `feed_runs` row ages out before the entry's 30-day closing age.
    let older_download = picket_core::util::ts(
        &time
            .now()
            .checked_sub(jiff::SignedDuration::from_hours(24 * 29))
            .unwrap(),
    );
    let newest = ids[3];
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_runs SET downloaded_at = ?1 WHERE feed_id = 'h' AND id < ?2",
                rusqlite::params![older_download, newest],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    time.step_wall(jiff::SignedDuration::from_hours(48));
    retention_pass(&c).await;
    retention_pass(&c).await;
    assert_eq!(b().len(), 1, "b.example is two days old");
    assert_eq!(
        listed_runs(&c, "h").await,
        vec![ids[3]],
        "the newest run stays; the one that closed b.example is not needed to date it"
    );

    time.step_wall(jiff::SignedDuration::from_hours(24 * 30));
    c.state.clock.last_step();
    time.advance(Duration::from_secs(3600));
    retention_pass(&c).await;
    assert_eq!(b().len(), 0, "past its 30 days, b.example goes");
    assert_eq!(listed_runs(&c, "h").await, vec![ids[3]]);
    assert_eq!(
        open_keys(&c, "h"),
        vec!["dns:example.a", "dns:example.c", "dns:example.d"]
    );
}

/// #188: a recorded expiry sweep keeps the applied run before it, whose parameters name the
/// format the rows open at the sweep were read in (`logs::replay`). With runs kept a day, two
/// days on the first save stays beside the sweep a build recorded, though a later save is the
/// feed's latest applied run.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_sweep_keeps_the_applied_run_before_it() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "retention": {"short_term": "1d"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "h", "name": "H", "provider": "manual", "format": "plain"}),
    )
    .await;
    let mut version: Option<String> = None;
    let mut save = async |n: i64, text: &str| {
        let r = ui(&c, Method::PUT, "/feeds/h/file")
            .base_version(&version)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the save's run", || async {
            runs(&c, "h").await == n && !c.state.feeds.is_busy("h")
        })
        .await;
    };
    save(1, "a.example\n").await;
    // A sweep after the first save, and a build that recorded it.
    let sweep = c
        .state
        .db
        .write(|db| {
            let tx = db.transaction()?;
            tx.execute("INSERT INTO feed_run_ids(feed_id, at) VALUES ('h', '2000-01-01T00:00:00Z')", [])?;
            let id = tx.last_insert_rowid();
            tx.execute("DELETE FROM feed_run_ids WHERE id = ?1", [id])?;
            tx.execute(
                "INSERT INTO feed_runs(id, feed_id, status, kind, params_json) VALUES (?1, 'h', 'expired', 'expire', '{}')",
                [id],
            )?;
            tx.execute(
                "INSERT INTO bundle_builds(bundle_id, incarnation, feed_runs_json) VALUES ('swept', 0, json_object('h', ?1))",
                [id],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(id)
        })
        .await
        .unwrap();
    save(3, "a.example\nb.example\n").await;
    let run_ids = async || {
        c.state
            .db
            .read(|db| {
                let mut st = db.prepare("SELECT id FROM feed_runs WHERE feed_id = 'h' ORDER BY id")?;
                Ok::<_, anyhow::Error>(
                    st.query_map([], |r| r.get::<_, i64>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                )
            })
            .await
            .unwrap()
    };
    let ids = run_ids().await;
    assert_eq!(ids.len(), 3);
    assert_eq!(ids[1], sweep);
    time.step_wall(jiff::SignedDuration::from_hours(48));
    retention_pass(&c).await;
    assert_eq!(
        run_ids().await,
        ids,
        "the first save stays for the sweep a build recorded; the newest stays"
    );
}

/// F8: `policy_drops` is bounded: resolved rows age out, and a feed keeps at most
/// `MAX_DROPS_PER_FEED` rows.
#[tokio::test(flavor = "multi_thread")]
async fn policy_drops_are_bounded() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "pd", "name": "PD", "provider": "manual", "format": "hosts", "rule_policy": {"redirects": "drop"}}),
    )
    .await;
    let per = picket_core::feeds::ingest::MAX_DROPS_PER_RUN;
    let mut version: Option<String> = None;
    for (n, p) in ["a", "b", "c"].iter().enumerate() {
        let text: String = (0..per).map(|i| format!("192.0.2.1 {p}{i}.example\n")).collect();
        let r = ui(&c, Method::PUT, "/feeds/pd/file")
            .base_version(&version)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value = r.json().await.unwrap();
        version = v["version"].as_str().map(String::from);
        wait_until("the run", || async {
            runs(&c, "pd").await == n as i64 + 1 && !c.state.feeds.is_busy("pd")
        })
        .await;
    }
    let total = q_i64(&c, "SELECT count(*) FROM policy_drops WHERE feed_id = ?1", "pd").await;
    assert_eq!(
        total,
        picket_core::feeds::ingest::MAX_DROPS_PER_FEED,
        "capped per feed"
    );
    let open = q_i64(
        &c,
        "SELECT count(*) FROM policy_drops WHERE feed_id = ?1 AND status = 'open'",
        "pd",
    )
    .await;
    assert_eq!(open, per as i64, "the latest run's rules stay open");
    let oldest = q_i64(
        &c,
        "SELECT count(*) FROM policy_drops WHERE feed_id = ?1 AND raw LIKE '% a%'",
        "pd",
    )
    .await;
    assert_eq!(oldest, 0, "the oldest resolved rows went first");
    // Resolved rows age out with the resolved-warnings window.
    exec(
        &c,
        "UPDATE policy_drops SET resolved_at = '2020-01-01T00:00:00.000000Z' WHERE status = 'resolved'",
    )
    .await;
    retention_pass(&c).await;
    let left = q_i64(&c, "SELECT count(*) FROM policy_drops WHERE feed_id = ?1", "pd").await;
    assert_eq!(left, per as i64);
}

/// Deleted feeds' runs (#139): feeds whose runs are all pinned don't hide one with work, one step
/// deletes at most one budget of rows across them, and the applied run whose parameters name the
/// format of a recorded expiry sweep's entries stays with it.
#[tokio::test(flavor = "multi_thread")]
async fn deleted_feeds_retention_is_bounded_and_keeps_a_recorded_sweeps_format() {
    use picket_core::retention::RetentionHook;
    let c = core_with(None, None).await;
    // Dated in the future, so only the deleted feeds' retention takes them.
    let at = "9999-01-01T00:00:00.000000Z";
    let mut sql = String::new();
    let mut pins = serde_json::Map::new();
    // 16 deleted feeds with nothing to delete: a bundle version records each one's only run.
    for i in 0..16 {
        let (id, feed) = (100 + i, format!("a{i:02}#1"));
        sql += &format!(
            "INSERT INTO feed_runs(id, feed_id, updated_at, status) VALUES ({id}, '{feed}', '{at}', 'accepted');"
        );
        pins.insert(feed, json!(id));
    }
    // A recorded expiry sweep and the applied run before it, whose parameters name its format,
    // after an older run that may go.
    sql += &format!(
        "INSERT INTO feed_runs(id, feed_id, updated_at, status) VALUES (199, 'b#1', '{at}', 'accepted');
         INSERT INTO feed_runs(id, feed_id, updated_at, status, params_json)
           VALUES (200, 'b#1', '{at}', 'accepted', '{{}}');
         INSERT INTO feed_runs(id, feed_id, updated_at, status) VALUES (201, 'b#1', '{at}', 'entries_expired');"
    );
    pins.insert("b#1".into(), json!(201));
    // A deleted feed with more runs than one step's budget.
    sql += &format!(
        "WITH RECURSIVE n(i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM n WHERE i < 7000)
         INSERT INTO feed_runs(id, feed_id, updated_at, status) SELECT i, 'z#1', '{at}', 'accepted' FROM n;
         INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash, definition_json, published_at, compiler, incarnation)
           VALUES ('b', 'h', '{{}}', '{}', 'd', '', '{at}', 1, 0);",
        Value::Object(pins)
    );
    let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
    let cx = picket_core::retention::RetentionCx::of(&c.state);
    // Drain initial store maintenance (such as first-run key-set scrubs on the settled system
    // bundles) so the two steps below measure only the bounded deletion of the synthetic runs.
    while hook.step(&cx).await.unwrap() == Step::More {}
    exec(&c, &sql).await;
    // Only the runs inserted here, all dated `at`: core records its system feeds' runs meanwhile.
    let all = || q_i64(&c, "SELECT count(*) FROM feed_runs WHERE updated_at = ?1", at);
    assert_eq!(all().await, 16 + 3 + 6001);
    assert_eq!(hook.step(&cx).await.unwrap(), Step::More);
    assert_eq!(
        all().await,
        16 + 3 + 6001 - 5000,
        "one step deletes one budget of rows"
    );
    assert_eq!(hook.step(&cx).await.unwrap(), Step::Done);
    assert_eq!(
        q_i64(&c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1", "z#1").await,
        0
    );
    assert_eq!(
        all().await,
        18,
        "the recorded runs and the sweep's applied run stay"
    );
    assert_eq!(
        q_i64(&c, "SELECT min(id) FROM feed_runs WHERE feed_id = ?1", "b#1").await,
        200,
        "the sweep's feed lost only its older run"
    );
}
