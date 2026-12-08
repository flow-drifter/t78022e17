//! A feed's store files (#149): deltas merged and folded, damaged files found by the scrub or a
//! run, and rebuilds replaying downloads and imports.

use super::*;

/// #149: a store keeps at most eight deltas. The run that leaves more queues their merge (or
/// the fold, when the deltas have grown to a quarter of the base), without waiting for the
/// hourly retention, and the feed reads the same afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_feeds_deltas_are_merged_without_waiting_for_retention() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "mg", "name": "MG", "provider": "manual", "format": "plain"}),
    )
    .await;
    // Ten runs, each changing one line: a base and nine deltas.
    for n in 0..10 {
        save_and_run(&c, "mg", n + 1, format!("{}x{n}.example\n", names("k", 200))).await;
    }
    let segments = || {
        picket_core::feeds::testkit::view(&c.state, "mg")
            .unwrap()
            .segs
            .len()
    };
    wait_until("the merge", || async { segments() <= 2 }).await;
    let open = open_keys(&c, "mg");
    assert_eq!(open.len(), 201);
    assert!(open.contains(&"dns:example.x9".to_string()), "{open:?}");
    assert_eq!(
        common::feeds::closed_entries(&c, "mg"),
        9,
        "the lines that left stay for replay: their runs are inside the window"
    );
    assert_replayable(&c, "mg");
    let listed = get_json(&c, "/feeds/mg/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 201);
    // The next run joins against the merged store.
    save_and_run(&c, "mg", 11, format!("{}x10.example\n", names("k", 200))).await;
    let open = open_keys(&c, "mg");
    assert_eq!(open.len(), 201);
    assert!(open.contains(&"dns:example.x10".to_string()), "{open:?}");
    assert_eq!(common::feeds::closed_entries(&c, "mg"), 10);
}

/// #149: a run that publishes while a fold of its feed is between two steps keeps its delta
/// after the fold's new base: the fold replaces exactly the segments it read.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_publishes_during_a_fold() {
    use picket_core::feeds::{maintain, testkit};
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "fd", "name": "FD", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "fd", 1, names("a", 300)).await;
    // Ten lines leave and 150 come: a delta past a quarter of the base, so a fold is due.
    let second = format!("{}{}", names("a", 290), names("b", 150));
    save_and_run(&c, "fd", 2, second.clone()).await;
    let before = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(before.segs.len(), 2);
    // One step of the fold: it has read part of the store and published nothing.
    assert!(
        maintain::step_with(&picket_core::feeds::maintain::MaintainCx::of(&c.state), 50)
            .await
            .unwrap()
    );
    assert_eq!(testkit::view(&c.state, "fd").unwrap().segs.len(), 2);
    save_and_run(&c, "fd", 3, format!("{second}late.example\n")).await;
    let during = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(during.segs.len(), 3);
    while maintain::step_with(&picket_core::feeds::maintain::MaintainCx::of(&c.state), 50)
        .await
        .unwrap()
    {}
    let after = testkit::view(&c.state, "fd").unwrap();
    assert_eq!(after.segs.len(), 2, "the fold's base, then the run's delta");
    assert!(
        !std::sync::Arc::ptr_eq(&after.segs[0], &before.segs[0]),
        "the fold's base replaced the segments it read"
    );
    assert!(
        std::sync::Arc::ptr_eq(&after.segs[1], &during.segs[2]),
        "the delta published meanwhile stays, as it is"
    );
    assert_eq!(after.head_run, runs_max(&c, "fd").await);
    let open = open_keys(&c, "fd");
    assert_eq!(open.len(), 441);
    assert!(open.contains(&"dns:example.late".to_string()));
    assert_eq!(
        common::feeds::closed_entries(&c, "fd"),
        10,
        "the lines that left stay: their run is inside the window"
    );
    assert_replayable(&c, "fd");
    let listed = get_json(&c, "/feeds/fd/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 441);
    assert_eq!(get_json(&c, "/feeds/fd/export-size").await["entries"], 441);
}

/// The id of the feed's newest run.
async fn runs_max(c: &Core, feed: &str) -> u64 {
    q_i64(c, "SELECT max(id) FROM feed_runs WHERE feed_id = ?1", feed).await as u64
}

/// #149: the scrub finds a store file that no longer matches its hash, and the feed is rebuilt
/// from the blocks that still read and its kept download. Entries the files still gave keep
/// their ids and first-seen times, the lost ones come back as new, the history before the
/// rebuild is gone, and the run and its alert say what was read.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_feed_is_found_by_the_scrub_and_rebuilt() {
    use picket_core::feeds::testkit;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    create_feed(
        &c,
        json!({"id": "rb", "name": "RB", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "rb", 1, names("a", 4000)).await;
    // Ten lines leave and ten come: a base and a delta.
    let second = format!("{}{}", names("a", 3990), names("b", 10));
    save_and_run(&c, "rb", 2, second.clone()).await;
    let before = common::feeds::stored(&c, "rb");
    let view = testkit::view(&c.state, "rb").unwrap();
    assert_eq!(view.segs.len(), 2);
    let dir = view.segs[0].path().parent().unwrap().to_path_buf();
    // The scrub's first pass sees the two files, written whole just now: each is read through
    // a week on, by core's clock.
    retention_pass(&c).await;
    common::feeds::damage_file(view.segs[0].path());
    drop(view);

    // The scrub reads each segment through once a week. By then the first save's run and
    // file are past their windows and go.
    time.step_wall(jiff::SignedDuration::from_hours(24 * 8));
    retention_pass(&c).await;
    wait_until("the rebuild", || async {
        newest_run(&c, "rb").await["kind"] == "rebuild" && !c.state.feeds.is_busy("rb")
    })
    .await;

    let after = common::feeds::stored(&c, "rb");
    assert!(after.iter().all(|r| r.is_open()), "closed history is not kept");
    let mut keys: Vec<&str> = after.iter().map(|r| r.key.as_str()).collect();
    keys.sort_unstable();
    let mut want: Vec<String> = (0..3990)
        .map(|i| format!("example.a{i}"))
        .chain((0..10).map(|i| format!("example.b{i}")))
        .collect();
    want.sort_unstable();
    assert_eq!(keys, want);
    // What the files still gave is what it was; the rest is new.
    let kept: Vec<_> = after
        .iter()
        .filter_map(|r| before.iter().find(|b| b.id == r.id).map(|b| (b, r)))
        .collect();
    assert!(
        kept.len() > 2000 && kept.len() < 4000,
        "{} entries read back",
        kept.len()
    );
    for (b, r) in &kept {
        assert_eq!(
            (&b.key, &b.first_seen_at, b.first_run),
            (&r.key, &r.first_seen_at, r.first_run)
        );
    }
    let run = newest_run(&c, "rb").await;
    assert_eq!(
        (run["kind"].as_str(), run["status"].as_str()),
        (Some("rebuild"), Some("accepted")),
        "{run}"
    );
    let lost = 4000 - kept.len() as u64;
    assert_eq!(run["added"]["dns"], lost, "{run}");
    assert_eq!(run["total"]["dns"], 4000, "{run}");
    let found = &run["parse"]["rebuild"];
    assert_eq!(found["entries_before"], 4000, "{run}");
    assert_eq!(found["entries_read"], kept.len() as u64, "{run}");
    assert_eq!(found["downloads"], 1, "the feed's newest file: {run}");
    assert!(
        found["records_read"].as_u64().unwrap() < found["records_expected"].as_u64().unwrap(),
        "{run}"
    );
    let rebuilt = run["id"].as_u64().unwrap();
    for r in after.iter().filter(|r| !before.iter().any(|b| b.id == r.id)) {
        assert_eq!(r.first_run, rebuilt, "{}", r.key);
    }
    assert_eq!(alert_state(&c, "feed_rebuilt:rb").await.as_deref(), Some("open"));

    // The store: one base, readable from the rebuild on; the damaged files are gone.
    let view = testkit::view(&c.state, "rb").unwrap();
    assert_eq!(view.segs.len(), 1);
    assert_eq!((view.head_run, view.floor_run), (rebuilt, rebuilt));
    assert!(!c.state.entries.registry().is_damaged(view.dir));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    drop(view);
    let listed = get_json(&c, "/feeds/rb/entries?limit=500").await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 500);
    assert_eq!(get_json(&c, "/feeds/rb/export-size").await["entries"], 4000);

    // The feed runs on.
    let stored = runs(&c, "rb").await;
    save_and_run(&c, "rb", stored + 1, format!("{second}next.example\n")).await;
    assert_eq!(open_keys(&c, "rb").len(), 4001);
    assert_eq!(testkit::view(&c.state, "rb").unwrap().segs.len(), 2);
    assert_replayable(&c, "rb");
}

/// #149: a run joins its file with every block of the feed's files, so it is the first to meet
/// a damaged one. The store is marked there and then and the feed is rebuilt, without waiting
/// for the scrub to come by. The run that met the damage published nothing; the file it read
/// runs again when the rebuild ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_that_meets_a_damaged_file_starts_the_rebuild() {
    use picket_core::feeds::testkit;
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "jd", "name": "JD", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "jd", 1, names("a", 4000)).await;
    let view = testkit::view(&c.state, "jd").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    drop(view);

    let version = get_json(&c, "/feeds/jd/file").await["version"].clone();
    let r = ui(&c, Method::PUT, "/feeds/jd/file")
        .base_version(&version)
        .header("content-type", "text/plain")
        .body(format!("{}{}", names("a", 3990), names("b", 10)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // The first save's run, the rebuild, and the second save's run after it.
    wait_until("the save's run after the rebuild", || async {
        runs(&c, "jd").await == 3 && !c.state.feeds.is_busy("jd")
    })
    .await;
    let v = get_json(&c, "/feeds/jd/runs?limit=10").await;
    let mut got: Vec<(u64, &str, &str)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["id"].as_u64().unwrap(),
                r["kind"].as_str().unwrap(),
                r["status"].as_str().unwrap(),
            )
        })
        .collect();
    got.sort_unstable();
    let got: Vec<(&str, &str)> = got.iter().map(|r| (r.1, r.2)).collect();
    assert_eq!(
        got,
        [
            ("save", "accepted"),
            ("rebuild", "accepted"),
            ("save", "accepted")
        ],
        "{v}"
    );
    assert!(c.state.entries.registry().damaged().is_empty());
    let keys = common::feeds::open_entry_keys(&c, "jd");
    assert_eq!(keys.len(), 4000);
    assert!(keys.contains(&"dns:example.b9".to_string()) && !keys.contains(&"dns:example.a3990".to_string()));
}

/// #149: a rebuild reads the feed's newest file again; its source did not list it again. An
/// entry of an aggregating feed that the file holds was last seen at the run that read the file
/// from its source, as before the damage, and not at the rebuild.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_when_an_aggregated_entry_was_last_seen() {
    use picket_core::feeds::testkit;
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "ag", "name": "AG", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    save_and_run(&c, "ag", 1, names("a", 4000)).await;
    // Ten names leave the file (they stay, last seen at the first run) and ten come.
    save_and_run(&c, "ag", 2, format!("{}{}", names("a", 3990), names("b", 10))).await;
    let before = common::feeds::stored(&c, "ag");
    let listed = before
        .iter()
        .find(|r| r.key == "example.b0")
        .unwrap()
        .last_seen_run;
    let view = testkit::view(&c.state, "ag").unwrap();
    common::feeds::damage_file(view.segs[0].path());
    let dir = view.dir;
    drop(view);
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(dir, "a test damaged its base")
    );
    wait_until("the rebuild", || async {
        newest_run(&c, "ag").await["kind"] == "rebuild" && !c.state.feeds.is_busy("ag")
    })
    .await;
    let rebuilt = newest_run(&c, "ag").await["id"].as_u64().unwrap();
    assert!(rebuilt > listed);

    let after = common::feeds::stored(&c, "ag");
    assert_eq!(after.iter().filter(|r| r.is_open()).count(), 4010);
    let mut read_back = 0;
    for r in &after {
        let in_file = !r.key.starts_with("example.a399");
        match before.iter().find(|b| b.id == r.id) {
            Some(b) => {
                read_back += 1;
                assert_eq!(
                    (r.last_seen_run, &r.last_seen_at),
                    (b.last_seen_run, &b.last_seen_at),
                    "{}",
                    r.key
                );
            }
            // Lost with its block and read from the file again: new at the rebuild, and seen
            // when the file was last read from its source.
            None if in_file => {
                assert_eq!((r.first_run, r.last_seen_run), (rebuilt, listed), "{}", r.key);
                assert!(r.first_seen_at <= r.last_seen_at, "{}", r.key);
            }
            None => assert_eq!(r.first_run, rebuilt, "{}", r.key),
        }
    }
    assert!(
        read_back > 2000 && read_back < 4010,
        "{read_back} entries read back"
    );
}

/// Replaying an older source listing during a rebuild must not mark aggregate entries added or
/// refreshed by a later import as dropped, whether recovery salvages them or replays their blobs.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_post_listing_imports_undropped() {
    use picket_core::feeds::testkit;
    let response = Arc::new(Mutex::new(Reply::status(404)));
    let reply = response.clone();
    let srv = TestServer::start(&[HOST], move |_: &Seen| reply.lock().unwrap().clone()).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = json!({
        "id": "ag-imp",
        "name": "AG Import",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/list.txt")},
        "format": "plain",
        "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}},
        "update_gates": {"max_parse_error_ratio": 1.0, "max_change_ratio": 1.0, "reject_drop_ratio": 1.0}
    });
    create_feed(&c, def.clone()).await;

    let download = |text: &'static str, want_runs: i64| {
        let c = &c;
        let response = &response;
        async move {
            *response.lock().unwrap() = Reply::ok(text);
            check_now(c, "ag-imp").await;
            wait_until("the download", || async {
                runs(c, "ag-imp").await == want_runs && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
            *response.lock().unwrap() = Reply::status(404);
        }
    };
    let import = |text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, "/feeds/ag-imp/import?mode=merge")
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, "ag-imp").await == want_runs && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
        }
    };
    let rebuild = |want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, "ag-imp").unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, "ag-imp").await == want_runs
                    && newest_run(c, "ag-imp").await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy("ag-imp")
            })
            .await;
        }
    };
    let entry = |name: &str| {
        let key = picket_rules::name::reverse_dotted(name);
        common::feeds::stored(&c, "ag-imp")
            .into_iter()
            .find(|r| r.is_open() && r.key == key)
            .unwrap_or_else(|| panic!("missing open entry {name}"))
    };
    let dropped = |name: &str| entry(name).dropped_at;

    // Run 1: initial listing. Run 2: drops `gone.example` and `refreshed.example`.
    download("keep.example\ngone.example\nrefreshed.example\n", 1).await;
    download("keep.example\n", 2).await;
    assert!(dropped("keep.example").is_none());
    assert!(dropped("gone.example").is_some());
    assert!(dropped("refreshed.example").is_some());

    // Run 3: post-listing import adds `later.example` and refreshes `refreshed.example` and `keep.example`.
    import("keep.example\nlater.example\nrefreshed.example\n", 3).await;
    let import3_id = newest_run(&c, "ag-imp").await["id"].as_u64().unwrap();
    let before_keep = entry("keep.example");
    let before_later = entry("later.example");
    let before_refreshed = entry("refreshed.example");
    assert_eq!(before_keep.last_seen_run, import3_id);
    assert_eq!(before_later.last_seen_run, import3_id);
    assert_eq!(before_refreshed.last_seen_run, import3_id);
    assert!(before_keep.dropped_at.is_none());
    assert!(dropped("gone.example").is_some());
    assert!(before_refreshed.dropped_at.is_none());
    assert!(before_later.dropped_at.is_none());

    // Case A: partial segment loss (base lost, import delta intact).
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    assert!(view.segs.len() >= 2);
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(4).await;
    assert!(dropped("keep.example").is_none(), "listed entry stays undropped");
    assert!(
        dropped("gone.example").is_some(),
        "un-refreshed entry stays dropped"
    );
    assert!(
        dropped("later.example").is_none(),
        "salvaged post-listing import must not be marked dropped"
    );
    assert!(
        dropped("refreshed.example").is_none(),
        "salvaged refreshed entry must not be marked dropped"
    );
    assert_eq!(
        (
            entry("keep.example").last_seen_run,
            entry("keep.example").last_seen_at.as_str()
        ),
        (before_keep.last_seen_run, before_keep.last_seen_at.as_str()),
        "intact post-listing import must keep its last-seen metadata"
    );
    assert_eq!(
        (
            entry("later.example").last_seen_run,
            entry("later.example").last_seen_at.as_str()
        ),
        (before_later.last_seen_run, before_later.last_seen_at.as_str())
    );
    assert_eq!(
        (
            entry("refreshed.example").last_seen_run,
            entry("refreshed.example").last_seen_at.as_str()
        ),
        (
            before_refreshed.last_seen_run,
            before_refreshed.last_seen_at.as_str()
        )
    );

    // Case B: full segment loss (salvage empty; recovery relies on replayed blobs), followed by a
    // second consecutive rebuild to confirm recovered post-listing entries stay stable.
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(5).await;
    assert!(dropped("keep.example").is_none());
    assert!(dropped("gone.example").is_some());
    assert!(
        dropped("later.example").is_none(),
        "replayed post-listing import must stay undropped"
    );
    assert!(
        dropped("refreshed.example").is_none(),
        "post-listing import must clear dropped on replay"
    );
    for (name, before) in [
        ("keep.example", &before_keep),
        ("later.example", &before_later),
        ("refreshed.example", &before_refreshed),
    ] {
        let r = entry(name);
        assert_eq!(
            (r.last_seen_run, &r.last_seen_at),
            (before.last_seen_run, &before.last_seen_at),
            "{name} full-loss last_seen"
        );
        assert!(r.first_seen_at <= r.last_seen_at, "{name} timestamps");
    }
    let after_full_later = entry("later.example");
    rebuild(6).await;
    assert!(dropped("gone.example").is_some());
    assert!(dropped("later.example").is_none());
    assert!(dropped("refreshed.example").is_none());
    assert_eq!(
        (
            entry("later.example").last_seen_run,
            entry("later.example").last_seen_at
        ),
        (after_full_later.last_seen_run, after_full_later.last_seen_at)
    );

    // Case C: post-listing import re-imports the exact bytes of an earlier full replacement.
    let rep_body = "keep.example\nreimported.example\n";
    download(rep_body, 7).await;
    // Switch policy so Run 8 is a full replacement of `rep_body` (`replay_from = 8`),
    // drop `reimported.example` on Run 9, then re-import `rep_body` on Run 10.
    def["format_options"] = json!({"strict_hostnames": true});
    update_feed(&c, "ag-imp", def).await;
    wait_until("the replacement reingest", || async {
        runs(&c, "ag-imp").await == 8 && !c.state.feeds.is_busy("ag-imp")
    })
    .await;
    download("keep.example\n", 9).await;
    assert!(dropped("reimported.example").is_some());
    import(rep_body, 10).await;
    assert!(dropped("reimported.example").is_none());

    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(11).await;
    assert!(dropped("keep.example").is_none());
    assert!(
        dropped("reimported.example").is_none(),
        "post-listing import matching the replacement blob must still refresh on replay"
    );
    assert_eq!(testkit::view(&c.state, "ag-imp").unwrap().dropped_min, [None; 3]);

    // Case D: importing identical bytes to the newest listing preserves the import's last-seen
    // run and timestamp across both partial and full segment loss.
    download("same.example\n", 12).await;
    import("same.example\n", 13).await;
    let same_import_id = newest_run(&c, "ag-imp").await["id"].as_u64().unwrap();
    let before_same = entry("same.example");
    assert_eq!(before_same.last_seen_run, same_import_id);
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(14).await;
    assert_eq!(
        (
            entry("same.example").last_seen_run,
            entry("same.example").last_seen_at.as_str()
        ),
        (before_same.last_seen_run, before_same.last_seen_at.as_str()),
        "identical-blob post-listing import must keep its last-seen metadata on partial rebuild"
    );
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(15).await;
    assert_eq!(
        (
            entry("same.example").last_seen_run,
            entry("same.example").last_seen_at.as_str()
        ),
        (before_same.last_seen_run, before_same.last_seen_at.as_str()),
        "identical-blob post-listing import must restore its exact last-seen metadata on full rebuild"
    );

    // Case E: salvaged post-listing import survives rebuild undropped even after its blob is pruned.
    import("blobless.example\n", 16).await;
    assert!(dropped("blobless.example").is_none());
    let blobless_run = newest_run(&c, "ag-imp").await["id"].as_i64().unwrap();
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [blobless_run])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let view = testkit::view(&c.state, "ag-imp").unwrap();
    std::fs::remove_file(view.segs[0].path()).unwrap();
    drop(view);
    rebuild(17).await;
    assert!(
        dropped("blobless.example").is_none(),
        "salvaged post-listing import must stay undropped even when its blob was pruned"
    );
}

/// Rebuilding an import-only plain feed replays each accepted import with the `domains_as`
/// option it was accepted under and preserves its `first_seen_at`, `last_seen_run`, and
/// `last_seen_at` timestamps across both partial and full segment loss.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_preserves_each_imports_domains_as_flags() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let srv = TestServer::start(&[HOST], |_: &Seen| Reply::status(404)).await;
    let c = core_with(Some(&srv), None).await;
    let mut def = json!({
        "id": "ag-dom",
        "name": "AG DomainsAs",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/missing.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, def.clone()).await;

    let import = |text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, "/feeds/ag-dom/import?mode=merge")
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, "ag-dom").await == want_runs && !c.state.feeds.is_busy("ag-dom")
            })
            .await;
        }
    };
    let rebuild = |want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, "ag-dom").unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, "ag-dom").await == want_runs
                    && newest_run(c, "ag-dom").await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy("ag-dom")
            })
            .await;
        }
    };
    let open_snapshot = || {
        let mut got: Vec<(String, u16, String, u64, String)> = common::feeds::stored(&c, "ag-dom")
            .into_iter()
            .filter(|r| r.is_open())
            .map(|r| (r.key, r.flags, r.first_seen_at, r.last_seen_run, r.last_seen_at))
            .collect();
        got.sort_unstable();
        got
    };

    import("one.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    // Re-importing the identical blob advances `last_seen_*` while keeping the earlier `first_seen_at`.
    import("one.example\n", 2).await;
    let one_last_run = newest_run(&c, "ag-dom").await["id"].as_u64().unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;

    def["format_options"] = json!({"domains_as": "subdomains"});
    update_feed(&c, "ag-dom", def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the domains_as edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("two.example\n", 3).await;
    let two_last_run = newest_run(&c, "ag-dom").await["id"].as_u64().unwrap();

    let before = open_snapshot();
    assert_eq!(before.len(), 2);
    assert_eq!(before[0].0, "example.one");
    assert_eq!(before[0].1, Flags::B_EXACT.bits());
    assert_eq!(before[0].3, one_last_run);
    assert!(
        before[0].2 < before[0].4,
        "repeated import should keep first_seen_at earlier than last_seen_at: {:?}",
        before[0]
    );
    assert_eq!(before[1].0, "example.two");
    assert_eq!(before[1].1, (Flags::B_EXACT | Flags::B_SUBS).bits());
    assert_eq!(before[1].3, two_last_run);
    assert_eq!(before[1].2, before[1].4);

    // Partial rebuild (both segments intact, forced rebuild) preserves flags and timestamps.
    rebuild(4).await;
    assert_eq!(open_snapshot(), before);

    // Full segment loss replays each import with its own `domains_as` flags and exact timestamps,
    // even after an earlier `rebuild` run row exists in `feed_runs`.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let view = testkit::view(&c.state, "ag-dom").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild(5).await;
    assert_eq!(open_snapshot(), before);
}

/// Imports spanning different `format` or `domains_as` settings mark the accepted view as mixed
/// so the next full download or re-ingest replaces all entries and advances `replay_from`.
#[tokio::test(flavor = "multi_thread")]
async fn mixed_format_imports_are_reconciled_by_next_full_download_and_reingest() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let dl_body: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let dl_body_srv = dl_body.clone();
    let srv = TestServer::start(&[HOST], move |req: &Seen| match req.path.as_str() {
        "/mix.txt" => match dl_body_srv.lock().unwrap().clone() {
            Some(body) => Reply::ok(body),
            None => Reply::status(404),
        },
        "/re.txt" => Reply::ok("||a.example^\n"),
        _ => Reply::status(404),
    })
    .await;
    let c = core_with(Some(&srv), None).await;

    let import = |feed: &'static str, text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, &format!("/feeds/{feed}/import?mode=merge"))
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, feed).await == want_runs && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let open_rules = |feed: &str| {
        let mut got: Vec<(String, u16)> = common::feeds::stored(&c, feed)
            .into_iter()
            .filter(|r| r.is_open())
            .map(|r| (r.key, r.flags))
            .collect();
        got.sort_unstable();
        got
    };

    // Part A: mixed `domains_as` on an import-only feed is reconciled by the next full download.
    let mut def = json!({
        "id": "ag-mix-dl",
        "name": "AG Mixed Download",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/mix.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact", "strict_hostnames": true},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, def.clone()).await;

    import("ag-mix-dl", "one.example\nshared.example\n", 1).await;
    def["format_options"] = json!({"domains_as": "subdomains", "strict_hostnames": true});
    update_feed(&c, "ag-mix-dl", def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the domains_as edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("ag-mix-dl", "two.example\nshared.example\n", 2).await;

    let exact = Flags::B_EXACT.bits();
    let subs = (Flags::B_EXACT | Flags::B_SUBS).bits();
    assert_eq!(
        open_rules("ag-mix-dl"),
        vec![
            ("example.one".to_string(), exact),
            ("example.shared".to_string(), exact),
            ("example.shared".to_string(), subs),
            ("example.two".to_string(), subs),
        ]
    );
    // Mixing only `domains_as` must not clear `strict_hostnames` on export, and must surface
    // `mixed_format_settings: true` in both export forms while refusing silent broadening on re-import.
    let raw_export = client()
        .get(common::feeds::url(&c, "/feeds/ag-mix-dl/export"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let export: Value = serde_json::from_slice(&raw_export).unwrap();
    let (_, _, file_export, _) = visible(&c, "ag-mix-dl").await;
    assert_eq!(export["feed"]["format_options"]["strict_hostnames"], true);
    assert_eq!(export["feed"]["mixed_format_settings"], true);
    assert!(
        file_export.contains("! mixed_format_settings: true\n"),
        "file export must flag mixed format settings: {file_export}"
    );
    let r = ui(&c, Method::POST, "/feeds/import?id=mixed-json-copy")
        .header("content-type", "application/json")
        .body(raw_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_json = r.text().await.unwrap();
    assert!(err_json.contains("mixed_format_settings"), "{err_json}");
    let r = ui(&c, Method::POST, "/feeds/import?id=mixed-file-copy")
        .header("content-type", "text/plain")
        .body(file_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_file = r.text().await.unwrap();
    assert!(err_file.contains("mixed_format_settings"), "{err_file}");

    // Another import under the new setting and a rebuild must preserve the mixed marker.
    import("ag-mix-dl", "three.example\n", 3).await;
    let dir = testkit::view(&c.state, "ag-mix-dl").unwrap().dir;
    assert!(c.state.entries.registry().mark_damaged(dir, "test mixed rebuild"));
    wait_until("the mixed rebuild", || async {
        runs(&c, "ag-mix-dl").await == 4
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;

    *dl_body.lock().unwrap() = Some("two.example\nshared.example\n".into());
    check_now(&c, "ag-mix-dl").await;
    wait_until("the reconciling download", || async {
        runs(&c, "ag-mix-dl").await == 5 && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    let reconciled = vec![
        ("example.shared".to_string(), subs),
        ("example.two".to_string(), subs),
    ];
    assert_eq!(
        open_rules("ag-mix-dl"),
        reconciled,
        "full download must replace earlier exact-mode imports"
    );
    // Once reconciled, export clears `mixed_format_settings` and round-trips exact `(key, flags)`.
    let raw_clean_export = client()
        .get(common::feeds::url(&c, "/feeds/ag-mix-dl/export"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let clean_export: Value = serde_json::from_slice(&raw_clean_export).unwrap();
    assert!(clean_export["feed"].get("mixed_format_settings").is_none());
    let r = ui(&c, Method::POST, "/feeds/import?id=reconciled-copy")
        .header("content-type", "application/json")
        .body(raw_clean_export)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    wait_until("reconciled export copy", || async {
        runs(&c, "reconciled-copy").await == 1 && !c.state.feeds.is_busy("reconciled-copy")
    })
    .await;
    assert_eq!(open_rules("reconciled-copy"), reconciled);

    // Losing only the replacement delta (salvaging older exact segments) must still close them
    // via `replayed_replacement`, and a full-loss rebuild must not resurrect pre-replacement
    // imports either.
    *dl_body.lock().unwrap() = None;
    let view = testkit::view(&c.state, "ag-mix-dl").unwrap();
    assert!(view.segs.len() > 1);
    std::fs::remove_file(view.segs.last().unwrap().path()).unwrap();
    let dir = view.dir;
    drop(view);
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(dir, "test replacement delta loss")
    );
    wait_until("the partial post-reconcile rebuild", || async {
        runs(&c, "ag-mix-dl").await == 6
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(open_rules("ag-mix-dl"), reconciled);

    let view = testkit::view(&c.state, "ag-mix-dl").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    let dir = view.dir;
    drop(view);
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(dir, "test full post-reconcile rebuild")
    );
    wait_until("the full post-reconcile rebuild", || async {
        runs(&c, "ag-mix-dl").await == 7
            && newest_run(&c, "ag-mix-dl").await["kind"] == "rebuild"
            && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(open_rules("ag-mix-dl"), reconciled);

    // Once reconciled, subsequent same-setting imports aggregate normally across downloads.
    import("ag-mix-dl", "keep.example\n", 8).await;
    *dl_body.lock().unwrap() = Some("two.example\nshared.example\nnext.example\n".into());
    check_now(&c, "ag-mix-dl").await;
    wait_until("the post-reconcile aggregate download", || async {
        runs(&c, "ag-mix-dl").await == 9 && !c.state.feeds.is_busy("ag-mix-dl")
    })
    .await;
    assert_eq!(
        open_rules("ag-mix-dl"),
        vec![
            ("example.keep".to_string(), subs),
            ("example.next".to_string(), subs),
            ("example.shared".to_string(), subs),
            ("example.two".to_string(), subs),
        ]
    );

    // Part B: `mixed_format_settings` itself triggers `blob_to_reingest` even when the source
    // run, latest accepted import, and current feed definition all share identical format settings.
    let mut re_def = json!({
        "id": "ag-mix-re",
        "name": "AG Mixed Reingest",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/re.txt")},
        "format": "adblock",
        "format_options": {},
        "modes": {"dns": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0, "min_entries": 1}
    });
    create_feed(&c, re_def.clone()).await;
    first_run(&c, "ag-mix-re").await;
    assert_eq!(open_rules("ag-mix-re"), vec![("example.a".to_string(), subs)]);

    re_def["format"] = json!("plain");
    re_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "ag-mix-re", re_def.clone()).await;
    wait_until("the rejected plain reingest", || async {
        runs(&c, "ag-mix-re").await == 2
            && newest_run(&c, "ag-mix-re").await["gate"] == "parse_errors"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;

    import("ag-mix-re", "b.example\n", 3).await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![("example.a".to_string(), subs), ("example.b".to_string(), exact)]
    );

    // Revert format to `adblock` while gating re-ingest with `min_entries: 2`, then import an
    // `adblock` rule so source D1, latest accepted import Run 5, and `def` all read alike;
    // only `mixed_format_settings` on Run 5 distinguishes the mixed view.
    re_def["format"] = json!("adblock");
    re_def["format_options"] = json!({});
    re_def["update_gates"] = json!({"max_parse_error_ratio": 0.0, "min_entries": 2});
    update_feed(&c, "ag-mix-re", re_def.clone()).await;
    wait_until("the entries-gated adblock reingest", || async {
        runs(&c, "ag-mix-re").await == 4
            && newest_run(&c, "ag-mix-re").await["gate"] == "entries"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;

    import("ag-mix-re", "||c.example^\n", 5).await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![
            ("example.a".to_string(), subs),
            ("example.b".to_string(), exact),
            ("example.c".to_string(), subs),
        ]
    );

    // Lower `min_entries` back to 1 (format unchanged) and trigger a rebuild so `after_rebuild`
    // runs `maybe_reingest`: `blob_to_reingest` must trigger solely because of `mixed_format_settings`.
    re_def["update_gates"] = json!({"max_parse_error_ratio": 0.0, "min_entries": 1});
    update_feed(&c, "ag-mix-re", re_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the gate edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    let dir = testkit::view(&c.state, "ag-mix-re").unwrap().dir;
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(dir, "trigger after_rebuild reingest")
    );
    wait_until("the reconciling reingest after rebuild", || async {
        runs(&c, "ag-mix-re").await == 7
            && newest_run(&c, "ag-mix-re").await["kind"] == "reingest"
            && newest_run(&c, "ag-mix-re").await["status"] == "accepted"
            && !c.state.feeds.is_busy("ag-mix-re")
    })
    .await;
    assert_eq!(
        open_rules("ag-mix-re"),
        vec![("example.a".to_string(), subs)],
        "mixed_format_settings alone must trigger blob_to_reingest and close mismatched imports"
    );
}

/// Covers rebuild edge cases identified in review:
/// 1. Imports skipped under `replace` mode neither backdate intact entries nor resurrect rules.
/// 2. Missing newest source blob never promotes an older source download to `Listing::Full`.
/// 3. Dropped-and-refreshed imports keep original `first_seen_at` without expiry and adopt the
///    new `first_seen_at` after expiry closes the entry.
/// 4. No-op/empty imports and post-expiry empty stores do not spuriously mark a view mixed.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_respects_import_eligibility_missing_head_blob_and_pre_listing_lifetime() {
    use picket_core::feeds::testkit;
    use picket_rules::flags::Flags;

    let dl_bodies: Arc<Mutex<std::collections::HashMap<String, Option<String>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let dl_srv = dl_bodies.clone();
    let srv = TestServer::start(&[HOST], move |req: &Seen| {
        match dl_srv.lock().unwrap().get(&req.path).and_then(|v| v.clone()) {
            Some(body) => Reply::ok(body),
            None => Reply::status(404),
        }
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    c.state.clock.pin(true);

    let set_body = |path: &str, body: Option<&str>| {
        dl_bodies
            .lock()
            .unwrap()
            .insert(path.to_string(), body.map(str::to_string));
    };
    let import = |feed: &'static str, text: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let r = ui(c, Method::POST, &format!("/feeds/{feed}/import?mode=merge"))
                .header("content-type", "text/plain")
                .body(text)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            wait_until("the import", || async {
                runs(c, feed).await == want_runs && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let rebuild = |feed: &'static str, want_runs: i64| {
        let c = &c;
        async move {
            let dir = testkit::view(&c.state, feed).unwrap().dir;
            assert!(c.state.entries.registry().mark_damaged(dir, "test rebuild"));
            wait_until("the rebuild", || async {
                runs(c, feed).await == want_runs
                    && newest_run(c, feed).await["kind"] == "rebuild"
                    && !c.state.feeds.is_busy(feed)
            })
            .await;
        }
    };
    let open_snapshot = |feed: &str| {
        let mut got: Vec<(String, u16, String, u64, String, Option<String>)> =
            common::feeds::stored(&c, feed)
                .into_iter()
                .filter(|r| r.is_open())
                .map(|r| {
                    (
                        r.key,
                        r.flags,
                        r.first_seen_at,
                        r.last_seen_run,
                        r.last_seen_at,
                        r.dropped_at,
                    )
                })
                .collect();
        got.sort_unstable();
        got
    };

    // 1. Import skipped under `replace` mode must neither backdate nor resurrect on rebuild.
    let mut elig_def = json!({
        "id": "ag-elig",
        "name": "AG Eligibility",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/elig.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "replace"}}
    });
    create_feed(&c, elig_def.clone()).await;
    import("ag-elig", "x.example\n", 1).await;
    import("ag-elig", "skipped.example\n", 2).await;
    assert!(open_snapshot("ag-elig").is_empty());

    elig_def["modes"] = json!({"dns": {"mode": "aggregate"}});
    update_feed(&c, "ag-elig", elig_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("the mode edit", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("ag-elig", "x.example\n", 3).await;
    let before_elig = open_snapshot("ag-elig");
    assert_eq!(before_elig.len(), 1);
    assert_eq!(before_elig[0].0, "example.x");
    assert_eq!(before_elig[0].2, before_elig[0].4, "first_seen must equal Run 3");

    // Intact forced rebuild must not backdate `x.example` to Run 1 or resurrect `skipped.example`.
    rebuild("ag-elig", 4).await;
    assert_eq!(open_snapshot("ag-elig"), before_elig);
    // Total segment loss must match too.
    let view = testkit::view(&c.state, "ag-elig").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("ag-elig", 5).await;
    assert_eq!(open_snapshot("ag-elig"), before_elig);

    // 2. Missing newest source blob must not promote an older source download to `Full`.
    for (id, mode) in [("miss-agg", "aggregate"), ("miss-rep", "replace")] {
        let path = format!("/{id}.txt");
        set_body(&path, Some("d1.example\n"));
        create_feed(
            &c,
            json!({
                "id": id,
                "name": id,
                "provider": "http",
                "provider_config": {"url": format!("https://{HOST}{path}")},
                "format": "plain",
                "format_options": {"domains_as": "exact"},
                "modes": {"dns": {"mode": mode}}
            }),
        )
        .await;
        first_run(&c, id).await;
        set_body(&path, Some("d2.example\n"));
        check_now(&c, id).await;
        wait_until("second download", || async {
            runs(&c, id).await == 2 && !c.state.feeds.is_busy(id)
        })
        .await;
        let d2_id = newest_run(&c, id).await["id"].as_i64().unwrap();
        let before = open_snapshot(id);
        set_body(&path, None);
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [d2_id])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        rebuild(id, 3).await;
        assert_eq!(
            open_snapshot(id),
            before,
            "{id}: missing newest source blob must not promote D1 to Full"
        );
    }

    // 3a. Dropped-and-refreshed entry WITHOUT expiry keeps original `first_seen_at` on full loss.
    create_feed(
        &c,
        json!({
            "id": "life-no-exp",
            "name": "Life No Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/life1.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-no-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/life1.txt", Some("y.example\n"));
    check_now(&c, "life-no-exp").await;
    wait_until("listing drops x", || async {
        runs(&c, "life-no-exp").await == 2 && !c.state.feeds.is_busy("life-no-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-no-exp", "x.example\n", 3).await;
    let before_no_exp = open_snapshot("life-no-exp");
    let x_no_exp = before_no_exp.iter().find(|r| r.0 == "example.x").unwrap();
    assert!(x_no_exp.2 < x_no_exp.4 && x_no_exp.5.is_none());
    set_body("/life1.txt", None);
    let view = testkit::view(&c.state, "life-no-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-no-exp", 4).await;
    assert_eq!(
        open_snapshot("life-no-exp"),
        before_no_exp,
        "drop-and-refresh without expiry must preserve original first_seen_at across full loss"
    );

    // 3b. Dropped, EXPIRED, then re-imported entry gets the new `first_seen_at` on full loss.
    create_feed(
        &c,
        json!({
            "id": "life-exp",
            "name": "Life Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/life2.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/life2.txt", Some("y.example\n"));
    check_now(&c, "life-exp").await;
    wait_until("listing drops x", || async {
        runs(&c, "life-exp").await == 2 && !c.state.feeds.is_busy("life-exp")
    })
    .await;
    common::feeds::age_dropped(&c, "life-exp", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry closes x", || async {
        runs(&c, "life-exp").await == 3 && !c.state.feeds.is_busy("life-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-exp", "x.example\n", 4).await;
    let before_exp = open_snapshot("life-exp");
    let x_exp = before_exp.iter().find(|r| r.0 == "example.x").unwrap();
    assert_eq!(
        x_exp.2, x_exp.4,
        "re-import after expiry starts a new first_seen_at"
    );
    set_body("/life2.txt", None);
    let view = testkit::view(&c.state, "life-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-exp", 5).await;
    let after_exp = open_snapshot("life-exp");
    assert_eq!(
        after_exp.iter().find(|r| r.0 == "example.x"),
        Some(x_exp),
        "re-import after expiry must keep the post-expiry first_seen_at across full loss"
    );
    assert!(after_exp.iter().any(|r| r.0 == "example.y" && r.5.is_none()));

    // 4a. An empty import under setting B must not mark an A-only view mixed.
    let mut noop_def = json!({
        "id": "noop-mix",
        "name": "Noop Mix",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/noop.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate"}}
    });
    create_feed(&c, noop_def.clone()).await;
    import("noop-mix", "a.example\n", 1).await;
    noop_def["format_options"] = json!({"domains_as": "subdomains"});
    update_feed(&c, "noop-mix", noop_def.clone()).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edit to subdomains", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    import("noop-mix", "", 2).await;
    let (_, export, _, _) = visible(&c, "noop-mix").await;
    assert!(export["feed"].get("mixed_format_settings").is_none());
    assert_eq!(export["feed"]["format_options"]["domains_as"], "exact");
    noop_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "noop-mix", noop_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edit back to exact", || async {
        c.state.feeds.config_seen().get() >= gen_after
    })
    .await;
    set_body("/noop.txt", Some("b.example\n"));
    check_now(&c, "noop-mix").await;
    wait_until("exact download after noop import", || async {
        runs(&c, "noop-mix").await == 3 && !c.state.feeds.is_busy("noop-mix")
    })
    .await;
    let exact = Flags::B_EXACT.bits();
    let mut keys: Vec<(String, u16)> = common::feeds::stored(&c, "noop-mix")
        .into_iter()
        .filter(|r| r.is_open())
        .map(|r| (r.key, r.flags))
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![("example.a".to_string(), exact), ("example.b".to_string(), exact)],
        "empty import under B must not cause a later A download to wipe A aggregate entries"
    );

    // 4b. Importing under setting B after `Expire` emptied the store must not mark mixed even
    // when `latest_applied` still records the pre-expiry non-zero total.
    let mut exp_def = json!({
        "id": "exp-empty",
        "name": "Expire Empty",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/exp-empty.txt")},
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}},
        "update_gates": {"min_entries": 0}
    });
    create_feed(&c, exp_def.clone()).await;
    import("exp-empty", "old.example\n", 1).await;
    set_body("/exp-empty.txt", Some("! empty\n"));
    check_now(&c, "exp-empty").await;
    wait_until("empty listing drops old", || async {
        runs(&c, "exp-empty").await == 2
            && newest_run(&c, "exp-empty").await["status"] == "accepted"
            && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    set_body("/exp-empty.txt", None);
    common::feeds::age_dropped(&c, "exp-empty", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry empties store", || async {
        runs(&c, "exp-empty").await == 3 && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    assert!(open_snapshot("exp-empty").is_empty());
    // Gate the empty source re-ingest so `latest_applied` remains Run 2 (`exact`, total = 1)
    // while the live store has `open = 0`.
    exp_def["format_options"] = json!({"domains_as": "subdomains"});
    exp_def["update_gates"] = json!({"min_entries": 1});
    update_feed(&c, "exp-empty", exp_def).await;
    wait_until("gated empty reingest rejects", || async {
        runs(&c, "exp-empty").await == 4
            && newest_run(&c, "exp-empty").await["gate"] == "entries"
            && !c.state.feeds.is_busy("exp-empty")
    })
    .await;
    import("exp-empty", "fresh.example\n", 5).await;
    let (_, export, _, _) = visible(&c, "exp-empty").await;
    assert!(export["feed"].get("mixed_format_settings").is_none());

    // 5a. A no-op Plain import after a rejected MISP -> Plain edit preserves the MISP list type.
    set_body(
        "/misp-noop.json",
        Some(r#"{"name":"cidr","type":"cidr","list":["203.0.113.0/24"]}"#),
    );
    let mut misp_def = json!({
        "id": "misp-noop",
        "name": "MISP Noop",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/misp-noop.json")},
        "format": "misp-warninglist",
        "modes": {"ip": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0}
    });
    create_feed(&c, misp_def.clone()).await;
    first_run(&c, "misp-noop").await;
    misp_def["format"] = json!("plain");
    misp_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "misp-noop", misp_def).await;
    wait_until("rejected plain reingest of MISP blob", || async {
        runs(&c, "misp-noop").await == 2
            && newest_run(&c, "misp-noop").await["gate"] == "parse_errors"
            && !c.state.feeds.is_busy("misp-noop")
    })
    .await;
    import("misp-noop", "", 3).await;
    let (_, export, _, _) = visible(&c, "misp-noop").await;
    assert_eq!(export["feed"]["format"], "misp-warninglist");
    assert_eq!(export["feed"]["misp_type"], "cidr");

    // 5b. Missing newest source blob must prevent `blob_to_reingest` from falling back to an
    // older D1 blob (whether for a settings change or mixed-settings reconciliation).
    set_body("/old-src.txt", Some("||d1.example^\n"));
    let mut old_src_def = json!({
        "id": "mix-old-src",
        "name": "Mix Old Source",
        "provider": "http",
        "provider_config": {"url": format!("https://{HOST}/old-src.txt")},
        "format": "adblock",
        "format_options": {},
        "modes": {"dns": {"mode": "aggregate"}},
        "update_gates": {"max_parse_error_ratio": 0.0}
    });
    create_feed(&c, old_src_def.clone()).await;
    first_run(&c, "mix-old-src").await;
    set_body("/old-src.txt", Some("||d1.example^\n||d2.example^\n"));
    check_now(&c, "mix-old-src").await;
    wait_until("D2 accepted", || async {
        runs(&c, "mix-old-src").await == 2 && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    let d2_id = newest_run(&c, "mix-old-src").await["id"].as_i64().unwrap();
    set_body("/old-src.txt", None);
    // Clear D2's blob so only D1 still has a stored blob.
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE feed_runs SET blob = NULL WHERE id = ?1", [d2_id])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    old_src_def["format"] = json!("plain");
    old_src_def["format_options"] = json!({"domains_as": "exact"});
    update_feed(&c, "mix-old-src", old_src_def.clone()).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("edited to plain without falling back to D1", || async {
        c.state.feeds.config_seen().get() >= gen_after && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    assert_eq!(runs(&c, "mix-old-src").await, 2);
    import("mix-old-src", "imp.example\n", 3).await;
    // Return to `adblock` with `strict_hostnames: true` (differing from D1's params too):
    // D2's blob is missing, so re-ingest must still not fall back to D1 and wipe `d2.example`.
    old_src_def["format"] = json!("adblock");
    old_src_def["format_options"] = json!({"strict_hostnames": true});
    update_feed(&c, "mix-old-src", old_src_def).await;
    let gen_after = *c.state.config.subscribe().borrow();
    wait_until("reverted to adblock", || async {
        c.state.feeds.config_seen().get() >= gen_after && !c.state.feeds.is_busy("mix-old-src")
    })
    .await;
    assert_eq!(runs(&c, "mix-old-src").await, 3);
    assert!(
        open_snapshot("mix-old-src").iter().any(|r| r.0 == "example.d2"),
        "D2 entry must not be wiped by older D1 blob"
    );

    // 5c. Pre-listing `first_seen_at` survives when the listing repeats an import's identical blob,
    // and resets when an expiry closed an earlier lifetime of the same blob.
    create_feed(
        &c,
        json!({
            "id": "life-same-blob",
            "name": "Life Same Blob",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/same-blob.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-same-blob", "x.example\n", 1).await;
    let t1_first = open_snapshot("life-same-blob")[0].2.clone();
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/same-blob.txt", Some("x.example\n"));
    check_now(&c, "life-same-blob").await;
    wait_until("identical listing", || async {
        runs(&c, "life-same-blob").await == 2 && !c.state.feeds.is_busy("life-same-blob")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-same-blob", "x.example\n", 3).await;
    let before_same = open_snapshot("life-same-blob");
    assert_eq!(before_same[0].2, t1_first);
    set_body("/same-blob.txt", None);
    let view = testkit::view(&c.state, "life-same-blob").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-same-blob", 4).await;
    assert_eq!(
        open_snapshot("life-same-blob"),
        before_same,
        "listing repeating an earlier import blob must still preserve the first import's first_seen_at"
    );

    // Pre-listing expiry resets `first_seen_at` even when the same blob is re-imported before
    // a later listing and refreshed after it.
    create_feed(
        &c,
        json!({
            "id": "life-pre-exp",
            "name": "Life Pre Expire",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/pre-exp.txt")},
            "format": "plain",
            "format_options": {"domains_as": "exact"},
            "modes": {"dns": {"mode": "aggregate", "expire_after": "1h"}}
        }),
    )
    .await;
    import("life-pre-exp", "x.example\n", 1).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/pre-exp.txt", Some("y1.example\n"));
    check_now(&c, "life-pre-exp").await;
    wait_until("first listing drops x", || async {
        runs(&c, "life-pre-exp").await == 2 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    common::feeds::age_dropped(&c, "life-pre-exp", "2020-01-01T00:00:00.000000Z").await;
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("expiry closes first lifetime of x", || async {
        runs(&c, "life-pre-exp").await == 3 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-pre-exp", "x.example\n", 4).await;
    let t4_first = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap()
        .2;
    tokio::time::sleep(Duration::from_millis(5)).await;
    set_body("/pre-exp.txt", Some("y2.example\n"));
    check_now(&c, "life-pre-exp").await;
    wait_until("second listing drops x", || async {
        runs(&c, "life-pre-exp").await == 5 && !c.state.feeds.is_busy("life-pre-exp")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    import("life-pre-exp", "x.example\n", 6).await;
    let x_before_pre_exp = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap();
    assert_eq!(x_before_pre_exp.2, t4_first);
    assert!(x_before_pre_exp.2 < x_before_pre_exp.4);
    set_body("/pre-exp.txt", None);
    let view = testkit::view(&c.state, "life-pre-exp").unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    drop(view);
    rebuild("life-pre-exp", 7).await;
    let x_after_pre_exp = open_snapshot("life-pre-exp")
        .into_iter()
        .find(|r| r.0 == "example.x")
        .unwrap();
    assert_eq!(
        x_after_pre_exp, x_before_pre_exp,
        "pre-listing expiry must reset first_seen_at to the surviving lifetime's import"
    );
}

/// #135 item 59: a rebuild checks a kept download's text against its hash before taking its
/// rules. A download whose text was changed (stored plain, or as valid gzip of other text) is
/// left out like an unreadable one: the rebuild publishes without it and its summary counts
/// it. With the genuine bytes back, the next rebuild gives the rules back.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_leaves_out_a_kept_download_that_fails_its_hash_check() {
    use std::io::Write;

    use picket_core::feeds::testkit;

    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(
        &c,
        json!({"id": "hashed", "name": "Hashed", "provider": "manual", "format": "plain"}),
    )
    .await;
    save_and_run(&c, "hashed", 1, "good1.example\ngood2.example\n".to_string()).await;
    let blob = newest_run(&c, "hashed").await["blob"]
        .as_str()
        .unwrap()
        .to_string();
    let gz = picket_core::blobs::gz_path(&c.state.data_dir, &blob).unwrap();
    let plain = picket_core::blobs::path(&c.state.data_dir, &blob).unwrap();
    let genuine = std::fs::read(&gz).unwrap();
    let gzip = |bytes: &[u8]| {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    };

    let rebuild = |n: i64| {
        let c = &c;
        async move {
            // The store's files are lost: only the kept download can give its rules back.
            let view = testkit::view(&c.state, "hashed").unwrap();
            for seg in &view.segs {
                std::fs::remove_file(seg.path()).unwrap();
            }
            assert!(
                c.state
                    .entries
                    .registry()
                    .mark_damaged(view.dir, "test: files lost")
            );
            wait_until("the rebuild", || async {
                runs(c, "hashed").await == n && !c.state.feeds.is_busy("hashed")
            })
            .await;
            assert!(!c.state.entries.registry().is_damaged(view.dir));
            newest_run(c, "hashed").await
        }
    };

    // Other text, stored plain.
    std::fs::remove_file(&gz).unwrap();
    std::fs::write(&plain, b"tampered.example\n").unwrap();
    let run = rebuild(2).await;
    assert_eq!(run["kind"], "rebuild");
    assert_eq!(run["parse"]["rebuild"]["downloads"], 0, "{run}");
    assert_eq!(run["parse"]["rebuild"]["downloads_skipped"], 1, "{run}");
    assert!(open_keys(&c, "hashed").is_empty());

    // Other text, as valid gzip.
    std::fs::remove_file(&plain).unwrap();
    std::fs::write(&gz, gzip(b"tampered.example\n")).unwrap();
    let run = rebuild(3).await;
    assert_eq!(run["parse"]["rebuild"]["downloads_skipped"], 1, "{run}");
    assert!(open_keys(&c, "hashed").is_empty());

    // The genuine bytes.
    std::fs::write(&gz, &genuine).unwrap();
    let run = rebuild(4).await;
    assert_eq!(run["parse"]["rebuild"]["downloads"], 1, "{run}");
    assert_eq!(run["parse"]["rebuild"]["downloads_skipped"], 0, "{run}");
    let mut keys = open_keys(&c, "hashed");
    keys.sort_unstable();
    assert_eq!(keys, ["dns:example.good1", "dns:example.good2"]);
}
