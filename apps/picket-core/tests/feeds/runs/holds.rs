//! Held runs (feeds.md §5): confirmations after a re-ingest, an expiry sweep or a format edit, the
//! gates a confirmation still meets, bounded comparisons, and a held download that can't be read.

use super::*;

/// F1, F12: a held run confirmed after a re-ingest is applied under a new, newer id (the
/// waiting row moves there, `source_run` keeps its old id), so the next re-ingest reads the
/// confirmed blob; a re-ingest while a run is held leaves `feed_held` open and the hold's start
/// as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_held_run_takes_a_new_id_after_a_reingest() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let held = newest_run(&c, "f").await;
    assert_eq!(held["status"], "held");
    let held_id = held["id"].as_i64().unwrap();
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("open"));
    let since_before: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = 'f'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(since_before.is_some());
    // An edit while held: a re-ingest of the applied blob A. The hold keeps waiting (F12).
    update_feed(&c, "f", feed_def("f", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "f").await >= 3 && !c.state.feeds.is_busy("f")
    })
    .await;
    assert_eq!(
        alert_state(&c, "feed_held:f").await.as_deref(),
        Some("open"),
        "a re-ingest accepts no version"
    );
    let since_after: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = 'f'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        since_after, since_before,
        "the confirm_after window doesn't restart"
    );
    assert_eq!(
        get_json(&c, "/feeds/f/status").await["pending_update"]["run"],
        held_id
    );
    let reingest_id = run_list(&c, "f").await.last().unwrap().0;
    // confirm_after passed; the source still serves B: confirmed, under a new id.
    age_hold(&c, "f").await;
    check_now(&c, "f").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("f") }).await;
    let list = run_list(&c, "f").await;
    let confirmed = list.last().unwrap().clone();
    assert!(confirmed.0 > reingest_id, "{list:?}");
    assert_eq!(
        (confirmed.1.as_str(), confirmed.2.as_str(), confirmed.3),
        ("accepted", "download", Some(held_id)),
        "{list:?}"
    );
    assert!(
        !list.iter().any(|r| r.0 == held_id),
        "the waiting row moved: {list:?}"
    );
    // The old id still finds it.
    let r = get_json(&c, &format!("/feeds/f/runs/{held_id}")).await;
    assert_eq!(r["run"]["id"], confirmed.0);
    assert_eq!(r["run"]["source_run"], held_id);
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("resolved"));
    assert!(open_keys(&c, "f").iter().all(|k| k.contains("example.b")));
    // The next edit re-ingests the latest applied blob: B, not the pre-hold A.
    update_feed(&c, "f", feed_def("f", "exact")).await;
    wait_until("the second re-ingest", || async {
        run_list(&c, "f").await.last().is_some_and(|r| r.0 > confirmed.0) && !c.state.feeds.is_busy("f")
    })
    .await;
    let keys = open_keys(&c, "f");
    assert!(
        keys.iter().all(|k| k.contains("example.b")),
        "{:?}",
        &keys[..3.min(keys.len())]
    );
    assert_replayable(&c, "f");
    // A revert to A is a change again (judged against B), not "unchanged".
    *body.lock().unwrap() = names("a", 50);
    check_now(&c, "f").await;
    assert_eq!(newest_run(&c, "f").await["status"], "held");
}

/// F1: an expiry sweep while a run is held, then the confirmation: run ids stay in the order
/// the runs changed entries.
#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_sweep_during_a_hold_keeps_run_ids_in_order() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    c.state.clock.pin(true);
    *body.lock().unwrap() = names("a", 50);
    let mut def = feed_def("s", "exact");
    def["modes"] = json!({"dns": {"mode": "aggregate", "expire_after": "1h"}});
    create_feed(&c, def).await;
    first_run(&c, "s").await;
    // a45..a49 go missing: kept (aggregate), marked dropped, then aged past expire_after.
    *body.lock().unwrap() = names("a", 45);
    check_now(&c, "s").await;
    common::feeds::age_dropped(&c, "s", "2020-01-01T00:00:00.000000Z").await;
    // A whole new list: held.
    *body.lock().unwrap() = names("c", 50);
    check_now(&c, "s").await;
    let held = newest_run(&c, "s").await;
    assert_eq!(held["status"], "held");
    let held_id = held["id"].as_i64().unwrap();
    // The hourly sweep closes the expired entries under a new run.
    picket_core::feeds::sweep_expired(&c.state);
    wait_until("the sweep", || async {
        run_list(&c, "s").await.iter().any(|r| r.1 == "entries_expired") && !c.state.feeds.is_busy("s")
    })
    .await;
    let sweep_id = run_list(&c, "s")
        .await
        .iter()
        .find(|r| r.1 == "entries_expired")
        .unwrap()
        .0;
    assert!(sweep_id > held_id);
    assert_eq!(
        alert_state(&c, "feed_held:s").await.as_deref(),
        Some("open"),
        "a sweep accepts no version"
    );
    age_hold(&c, "s").await;
    check_now(&c, "s").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("s") }).await;
    let list = run_list(&c, "s").await;
    let last = list.last().unwrap();
    assert!(last.0 > sweep_id, "{list:?}");
    assert_eq!((last.1.as_str(), last.3), ("accepted", Some(held_id)), "{list:?}");
    assert_replayable(&c, "s");
    let keys = open_keys(&c, "s");
    assert!(
        keys.iter().any(|k| k.contains("example.c")) && !keys.iter().any(|k| k.contains("example.a46")),
        "{keys:?}"
    );
}

/// F4: a confirmation judges the parse-error gate again with the current format; a held
/// adblock download read as `plain` is rejected, and the applied entries stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_judges_parse_errors_with_the_current_format() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let rules = |p: &str| {
        (0..50)
            .map(|i| format!("||{p}{i}.example^\n"))
            .collect::<String>()
    };
    *body.lock().unwrap() = rules("a");
    let def = |format: &str| {
        json!({"id": "ab", "name": "AB", "provider": "http", "provider_config": {"url": format!("https://{HOST}/ab.txt")},
               "format": format, "update_gates": {"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"}})
    };
    create_feed(&c, def("adblock")).await;
    first_run(&c, "ab").await;
    let applied = open_keys(&c, "ab");
    assert_eq!(applied.len(), 50);
    *body.lock().unwrap() = rules("b");
    check_now(&c, "ab").await;
    let held = newest_run(&c, "ab").await;
    assert_eq!(held["status"], "held");
    // As if a run with the edit under way had left it held: no re-gate judges it first.
    exec(
        &c,
        &format!(
            "UPDATE feed_runs SET params_json = json_set(params_json, '$.format', 'plain') WHERE id = {}",
            held["id"]
        ),
    )
    .await;
    // The format becomes plain: `||…^` lines are parse errors there.
    update_feed(&c, "ab", def("plain")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "ab").await >= 3 && !c.state.feeds.is_busy("ab")
    })
    .await;
    age_hold(&c, "ab").await;
    check_now(&c, "ab").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("ab") }).await;
    let r = get_json(&c, &format!("/feeds/ab/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("parse_errors")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "ab"), applied, "nothing applied");
    assert!(get_json(&c, "/feeds/ab/status").await["pending_update"]["status"] != "held");
}

/// A confirmation still counts for the drop gate: a held run that drops 99 % or more (held
/// before the gate existed, with its params already saying the gate is on, so no re-gate judges
/// it first) is rejected when the source keeps serving it, and the applied entries stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmation_is_rejected_by_the_drop_gate() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 200);
    let def = |update_gates: Value| {
        json!({"id": "d", "name": "D", "provider": "http", "provider_config": {"url": format!("https://{HOST}/d.txt")},
               "format": "plain", "update_gates": update_gates})
    };
    let base = json!({"max_change_ratio": 0.1, "min_change_allowance": 5, "confirm_after": "1h"});
    let mut off = base.clone();
    off["reject_drop_ratio"] = Value::Null;
    create_feed(&c, def(off)).await;
    first_run(&c, "d").await;
    let applied = open_keys(&c, "d");
    assert_eq!(applied.len(), 200);
    *body.lock().unwrap() = names("a", 1);
    check_now(&c, "d").await;
    let held = newest_run(&c, "d").await;
    assert_eq!(held["status"], "held", "{held}");
    // As if held before the upgrade: its params carry the default drop gate, as the feed's do.
    exec(
        &c,
        &format!(
            "UPDATE feed_runs SET params_json = json_set(params_json, '$.update_gates.reject_drop_ratio', 0.99) WHERE id = {}",
            held["id"]
        ),
    )
    .await;
    update_feed(&c, "d", def(base)).await;
    wait_until("the edit", || async { !c.state.feeds.is_busy("d") }).await;
    assert_eq!(newest_run(&c, "d").await["status"], "held", "no re-gate");
    age_hold(&c, "d").await;
    check_now(&c, "d").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("d") }).await;
    let r = get_json(&c, &format!("/feeds/d/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("drop")),
        "{r}"
    );
    assert_eq!(open_keys(&c, "d"), applied, "nothing applied");
    assert!(get_json(&c, "/feeds/d/status").await["pending_update"]["status"] != "held");
    assert_eq!(alert_state(&c, "feed_held:d").await.as_deref(), Some("open"));
}

/// F5: an unchanged result confirms only the held run whose blob the source serves: with A
/// applied (and re-ingested), B held, and the source back to A, B is never applied; it is
/// superseded and `feed_held` resolves.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_check_confirms_only_the_run_the_source_serves() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("u", "exact")).await;
    first_run(&c, "u").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "u").await;
    let held = newest_run(&c, "u").await;
    assert_eq!(held["status"], "held");
    update_feed(&c, "u", feed_def("u", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "u").await >= 3 && !c.state.feeds.is_busy("u")
    })
    .await;
    age_hold(&c, "u").await;
    // The source reverts to A: identical to the re-ingest's blob.
    *body.lock().unwrap() = names("a", 50);
    check_now(&c, "u").await;
    wait_until("the feed", || async { !c.state.feeds.is_busy("u") }).await;
    assert!(
        open_keys(&c, "u").iter().all(|k| k.contains("example.a")),
        "B must not be applied"
    );
    let r = get_json(&c, &format!("/feeds/u/runs/{}", held["id"])).await;
    assert_eq!(
        (r["run"]["status"].as_str(), r["run"]["gate"].as_str()),
        (Some("rejected"), Some("superseded")),
        "{r}"
    );
    assert_eq!(alert_state(&c, "feed_held:u").await.as_deref(), Some("resolved"));
    // Later unchanged checks confirm nothing either.
    check_now(&c, "u").await;
    assert!(open_keys(&c, "u").iter().all(|k| k.contains("example.a")));
    assert!(!run_list(&c, "u").await.iter().any(|r| r.1 == "held"));
}

/// feeds.md §5: the `http` Range rung never confirms a held run.
#[tokio::test(flavor = "multi_thread")]
async fn the_range_rung_never_confirms_a_held_run() {
    let body = Arc::new(Mutex::new(names("a", 50)));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        let text = b.lock().unwrap().clone();
        if s.header("range").is_some() {
            let mut r = Reply::ok(text[..4096.min(text.len())].to_string()).header(
                "content-range",
                &format!("bytes 0-{}/{}", 4095.min(text.len() - 1), text.len()),
            );
            r.status = 206;
            return r;
        }
        Reply::ok(text)
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("rg", "exact")).await;
    first_run(&c, "rg").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "rg").await;
    let held = newest_run(&c, "rg").await;
    assert_eq!(held["status"], "held");
    age_hold(&c, "rg").await;
    let n = runs(&c, "rg").await;
    check_now(&c, "rg").await;
    let last: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT method FROM feed_checks WHERE feed_id = 'rg' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(last, "range");
    assert_eq!(runs(&c, "rg").await, n);
    assert_eq!(
        newest_run(&c, "rg").await["status"],
        "held",
        "the Range rung confirms nothing"
    );
    assert!(open_keys(&c, "rg").iter().all(|k| k.contains("example.a")));
}

/// F13: an edit whose new parameters an in-flight run read, when that run ends held, still
/// re-ingests the applied blob (the comparison is with the latest applied run's parameters).
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_read_by_a_run_that_ends_held_still_reingests() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("e", "exact")).await;
    first_run(&c, "e").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "e").await;
    assert_eq!(newest_run(&c, "e").await["status"], "held");
    // As if the held run had read the edit while in flight: its parameters are the new ones.
    exec(
        &c,
        "UPDATE feed_runs SET params_json = json_set(params_json, '$.domains_as', 'subdomains') WHERE feed_id = 'e' AND status = 'held'",
    )
    .await;
    let n = runs(&c, "e").await;
    update_feed(&c, "e", feed_def("e", "subdomains")).await;
    wait_until("the re-ingest", || async {
        runs(&c, "e").await > n && !c.state.feeds.is_busy("e")
    })
    .await;
    let list = run_list(&c, "e").await;
    let last = list.last().unwrap();
    assert_eq!(
        (last.1.as_str(), last.2.as_str()),
        ("accepted", "reingest"),
        "{list:?}"
    );
    let p: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT json_extract(params_json, '$.domains_as') FROM feed_runs WHERE feed_id = 'e' AND status = 'accepted' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(p, "subdomains");
}

/// F14: the comparison with a held run (its blob parsed again) and the change counts run in
/// steps of their own, so a P0 delta can run between them.
#[tokio::test(flavor = "multi_thread")]
async fn the_held_comparison_runs_in_bounded_steps() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("st", "exact")).await;
    first_run(&c, "st").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "st").await;
    assert_eq!(newest_run(&c, "st").await["status"], "held");
    // A download within the held run's limit (one more name), driven step by step.
    let text = format!("{}extra.example\n", names("b", 50));
    let blob = store_blob(&c, "st", text.as_bytes()).await;
    let mut job = download_job(&c, "st", blob).await;
    let mut steps = 0;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 100);
    }
    // Setup, parse, gates, count vs applied, parse held, count vs held, finalize.
    assert!(steps >= 7, "{steps} steps");
    let r = newest_run(&c, "st").await;
    assert_eq!(
        r["status"], "held",
        "within the held run's limit, but confirm_after hasn't passed: {r}"
    );
    drop(job);
}

/// #235: a held download that cannot be read, or whose text fails its hash check, gives no
/// comparison. The new download neither confirms against it nor stops behind it: it holds
/// afresh, supersedes the old hold, and its own confirmation window starts now.
async fn held_blob_failure_starts_a_fresh_hold(damage: &str) {
    use std::io::Write;

    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("fallback", "exact")).await;
    first_run(&c, "fallback").await;
    let applied_keys = open_keys(&c, "fallback");
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "fallback").await;
    let held = newest_run(&c, "fallback").await;
    assert_eq!(held["status"], "held");
    age_hold(&c, "fallback").await;

    // Rules close enough to the candidate's to confirm it, if the hash went unchecked.
    let blob = held["blob"].as_str().unwrap();
    let gz = picket_core::blobs::gz_path(&c.state.data_dir, blob).unwrap();
    let candidate = format!("{}extra.example\n", names("b", 50));
    match damage {
        "plain_digest" => {
            std::fs::remove_file(&gz).unwrap();
            std::fs::write(
                picket_core::blobs::path(&c.state.data_dir, blob).unwrap(),
                &candidate,
            )
            .unwrap();
        }
        "gzip_digest" => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(candidate.as_bytes()).unwrap();
            std::fs::write(&gz, enc.finish().unwrap()).unwrap();
        }
        "invalid_gzip" => std::fs::write(&gz, b"damaged gzip").unwrap(),
        "missing" => std::fs::remove_file(&gz).unwrap(),
        _ => panic!("unknown damage: {damage}"),
    }
    let candidate_blob = blake3::hash(candidate.as_bytes()).to_hex().to_string();
    *body.lock().unwrap() = candidate;
    check_now(&c, "fallback").await;

    let fresh = newest_run(&c, "fallback").await;
    assert_eq!(fresh["status"], "held", "{fresh}");
    assert_eq!(fresh["gate"], "change_ratio");
    assert_eq!(fresh["blob"], candidate_blob);
    assert!(fresh["id"].as_i64().unwrap() > held["id"].as_i64().unwrap());
    assert_eq!(open_keys(&c, "fallback"), applied_keys);
    let old = get_json(&c, &format!("/feeds/fallback/runs/{}", held["id"])).await;
    assert_eq!(old["run"]["status"], "rejected");
    assert_eq!(
        alert_state(&c, "feed_held:fallback").await.as_deref(),
        Some("open")
    );

    // Its own window: not confirmed at once, confirmed once it has waited.
    check_now(&c, "fallback").await;
    assert_eq!(newest_run(&c, "fallback").await["status"], "held");
    age_hold(&c, "fallback").await;
    check_now(&c, "fallback").await;
    let confirmed = newest_run(&c, "fallback").await;
    assert_eq!(confirmed["status"], "accepted", "{confirmed}");
    assert_eq!(open_keys(&c, "fallback").len(), 51);
    assert_eq!(
        alert_state(&c, "feed_held:fallback").await.as_deref(),
        Some("resolved")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_plain_digest_mismatch_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("plain_digest").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_gzip_digest_mismatch_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("gzip_digest").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_held_gzip_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("invalid_gzip").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_held_blob_starts_a_fresh_hold() {
    held_blob_failure_starts_a_fresh_hold("missing").await;
}
