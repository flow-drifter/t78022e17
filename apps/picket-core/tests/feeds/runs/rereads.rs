//! An edit of how a feed's file is read judges the newest held or rejected download again, after
//! the accepted file and by the usual gates.

use super::replays::{put_bundle, start_again};
use super::*;

/// A feed whose gates let any change through but keep parse errors and entry counts.
fn def(id: &str, manual: bool, format: &str, options: Value, min_entries: u64) -> Value {
    let mut d = json!({"id": id, "name": id, "provider": "manual", "format": format, "format_options": options,
                       "update_gates": {"max_change_ratio": 1.0, "min_change_allowance": 1000, "reject_drop_ratio": null,
                                        "min_entries": min_entries, "confirm_after": "1h"}});
    if !manual {
        d["provider"] = json!("http");
        d["provider_config"] = json!({"url": format!("https://{HOST}/{id}.txt")});
    }
    d
}

/// A `plain` feed that matches names as `domains_as` says.
fn plain(id: &str, domains_as: &str, min_entries: u64) -> Value {
    def(id, false, "plain", json!({"domains_as": domains_as}), min_entries)
}

fn hosts(n: usize) -> String {
    (0..n).map(|i| format!("0.0.0.0 h{i}.example\n")).collect()
}

async fn idle(c: &Core, feed: &str) {
    common::settled(c).await;
    wait_until("the feed's runs", || async { !c.state.feeds.is_busy(feed) }).await;
}

/// The flags of every open entry: 1 matches the name only, 3 its subdomains too.
fn flags(c: &Core, feed: &str) -> Vec<(String, u16)> {
    common::feeds::stored(c, feed)
        .into_iter()
        .filter(picket_core::feeds::testkit::Row::is_open)
        .map(|r| (r.raw, r.flags))
        .collect()
}

/// The waiting download was judged again after an edit, and is still rejected.
async fn judged_again(c: &Core, feed: &str) {
    wait_until("the second judgement", || async {
        let status = get_json(c, &format!("/feeds/{feed}/status")).await;
        status["pending_update"]["last_judged"]["by"] == "settings_changed"
    })
    .await;
    idle(c, feed).await;
}

async fn gate(c: &Core, feed: &str) -> (String, String) {
    let r = newest_run(c, feed).await;
    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    (s(&r["status"]), s(&r["gate"]))
}

fn rejected(gate: &str) -> (String, String) {
    ("rejected".into(), gate.into())
}

/// The corrected format brings in the file it was rejected for, without another check or save.
#[tokio::test(flavor = "multi_thread")]
async fn a_corrected_format_reads_the_rejected_file() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = hosts(3);
    create_feed(&c, def("down", false, "plain", json!({}), 1)).await;
    first_run(&c, "down").await;
    create_feed(&c, def("hand", true, "plain", json!({}), 1)).await;
    save_and_run(&c, "hand", 1, hosts(3)).await;
    let checked = checks(&c, "down").await;
    for (f, manual) in [("down", false), ("hand", true)] {
        assert_eq!(gate(&c, f).await, rejected("parse_errors"));
        update_feed(&c, f, def(f, manual, "hosts", json!({}), 1)).await;
        wait_until("the rejected file", || async { open_keys(&c, f).len() == 3 }).await;
        idle(&c, f).await;
        assert_eq!(runs(&c, f).await, 1);
        let r = newest_run(&c, f).await;
        assert_eq!(
            (&r["status"], &r["resolution"]["by"]),
            (&json!("accepted"), &json!("settings_changed")),
            "{r}"
        );
        assert_replayable(&c, f);
    }
    assert_eq!(checks(&c, "down").await, checked);
}

/// An edit saved but not yet acted on when core stops is acted on at the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_reads_the_rejected_file_with_the_saved_format() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    create_feed(&c, def("hand", true, "plain", json!({}), 1)).await;
    save_and_run(&c, "hand", 1, hosts(3)).await;
    assert_eq!(gate(&c, "hand").await, rejected("parse_errors"));
    // Stored without the reload that follows a commit, as when core stops between the two.
    exec(&c, "UPDATE feeds SET format = 'hosts' WHERE id = 'hand'").await;
    let c = start_again(c, None, None).await;
    wait_until("the rejected file", || async { open_keys(&c, "hand").len() == 3 }).await;
}

/// The accepted file is read again first and the newer one after it, so the newer one's entries
/// stay. One that is refused again leaves the older file, read with the new settings.
#[tokio::test(flavor = "multi_thread")]
async fn the_newer_file_is_judged_after_the_accepted_one() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 5);
    create_feed(&c, plain("f", "exact", 5)).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 2);
    check_now(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("entries"));

    update_feed(&c, "f", plain("f", "subdomains", 5)).await;
    judged_again(&c, "f").await;
    idle(&c, "f").await;
    let open = flags(&c, "f");
    assert_eq!(open.len(), 5);
    assert!(
        open.iter().all(|(raw, f)| raw.starts_with('a') && *f == 3),
        "{open:?}"
    );

    update_feed(&c, "f", plain("f", "exact", 1)).await;
    wait_until("the newer file", || async { open_keys(&c, "f").len() == 2 }).await;
    idle(&c, "f").await;
    let open = flags(&c, "f");
    assert!(
        open.iter().all(|(raw, f)| raw.starts_with('b') && *f == 1),
        "{open:?}"
    );
    let list = run_list(&c, "f").await;
    let (last, before) = (&list[list.len() - 1], &list[list.len() - 2]);
    assert_eq!(
        (last.1.as_str(), last.2.as_str()),
        ("accepted", "download"),
        "{list:?}"
    );
    assert_eq!(
        (before.1.as_str(), before.2.as_str()),
        ("accepted", "reingest"),
        "{list:?}"
    );
    assert_replayable(&c, "f");
}

/// An edit that lets more through an allow bundle passes no newer file either: it is held for an
/// admin, whatever time passes.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_judged_again_still_needs_an_approval() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 5);
    create_feed(&c, plain("f", "exact", 5)).await;
    first_run(&c, "f").await;
    put_bundle(&c, "passes", "allow", &["f"]).await;
    idle(&c, "f").await;
    *body.lock().unwrap() = names("a", 2);
    check_now(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("entries"));
    let before = flags(&c, "f");

    update_feed(&c, "f", plain("f", "subdomains", 1)).await;
    wait_until("the hold", || async {
        get_json(&c, "/feeds/f/status").await["pending_update"]["gate"] == "parser_scope"
    })
    .await;
    idle(&c, "f").await;
    assert_eq!(flags(&c, "f"), before);
    age_hold(&c, "f").await;
    check_now(&c, "f").await;
    assert_eq!(flags(&c, "f"), before);

    let waiting = get_json(&c, "/feeds/f/status").await["pending_update"].clone();
    let r = ui(
        &c,
        Method::POST,
        &format!("/feeds/f/runs/{}/accept", waiting["run"]),
    )
    .json(&json!({"blob": waiting["blob"]}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the accepted file", || async { open_keys(&c, "f").len() == 2 }).await;
    assert!(flags(&c, "f").iter().all(|(_, f)| *f == 3));
}

/// A rejected file the source no longer serves is not judged again, whatever the edit: the
/// source, or the last save, is back at the older one.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_the_source_took_back_stays_out() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let by_hand = |domains_as: &str, errors: f64| {
        let mut d = def("hand", true, "plain", json!({"domains_as": domains_as}), 1);
        d["update_gates"]["max_parse_error_ratio"] = json!(errors);
        d
    };
    let bad = format!("{}{}", names("b", 2), "not a name\n".repeat(8));
    *body.lock().unwrap() = names("a", 5);
    create_feed(&c, plain("down", "exact", 5)).await;
    first_run(&c, "down").await;
    create_feed(&c, by_hand("exact", 0.1)).await;
    save_and_run(&c, "hand", 1, names("a", 5)).await;
    *body.lock().unwrap() = names("b", 2);
    check_now(&c, "down").await;
    save_and_run(&c, "hand", 2, bad).await;
    assert_eq!(gate(&c, "down").await, rejected("entries"));
    assert_eq!(gate(&c, "hand").await, rejected("parse_errors"));
    // Reads the accepted files again, so the older content is the newest run's.
    update_feed(&c, "down", plain("down", "subdomains", 5)).await;
    update_feed(&c, "hand", by_hand("subdomains", 0.1)).await;
    for f in ["down", "hand"] {
        judged_again(&c, f).await;
        assert!(flags(&c, f).iter().all(|(_, f)| *f == 3));
    }
    *body.lock().unwrap() = names("a", 5);
    check_now(&c, "down").await;
    // The runs so far: two saves and the re-ingest.
    save_and_run(&c, "hand", 4, names("a", 5)).await;

    update_feed(&c, "down", plain("down", "exact", 1)).await;
    update_feed(&c, "hand", by_hand("exact", 1.0)).await;
    for f in ["down", "hand"] {
        wait_until("the re-ingest", || async {
            flags(&c, f).iter().all(|(_, f)| *f == 1)
        })
        .await;
        idle(&c, f).await;
        let open = flags(&c, f);
        assert_eq!(open.len(), 5, "{open:?}");
        assert!(open.iter().all(|(raw, _)| raw.starts_with('a')), "{open:?}");
    }
}

/// A discarded file stays out when only its reading changes, also after a start.
#[tokio::test(flavor = "multi_thread")]
async fn a_discarded_file_stays_out() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let hand = |domains_as: &str| def("hand", true, "plain", json!({"domains_as": domains_as}), 1);
    create_feed(&c, hand("exact")).await;
    save_and_run(&c, "hand", 1, names("a", 2)).await;
    save_and_run(&c, "hand", 2, hosts(3)).await;
    let id = newest_run(&c, "hand").await["id"].clone();
    let r = ui(&c, Method::POST, &format!("/feeds/hand/runs/{id}/discard"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    update_feed(&c, "hand", hand("subdomains")).await;
    wait_until("the re-ingest", || async {
        flags(&c, "hand").iter().all(|(_, f)| *f == 3)
    })
    .await;
    idle(&c, "hand").await;
    let list = run_list(&c, "hand").await;
    let c = start_again(c, None, None).await;
    idle(&c, "hand").await;
    assert_eq!(run_list(&c, "hand").await, list);
    let r = get_json(&c, &format!("/feeds/hand/runs/{id}")).await["run"].clone();
    assert_eq!(r["resolution"]["how"], "discarded", "{r}");
}

/// A file rejected from an earlier source waits until the feed's new source serves it too.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_of_an_earlier_source_waits_for_the_new_one() {
    let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let u = up.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        if s.path.starts_with("/new") && !u.load(std::sync::atomic::Ordering::Acquire) {
            return Reply::status(500);
        }
        Reply::ok(hosts(3))
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, def("f", false, "plain", json!({}), 1)).await;
    first_run(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("parse_errors"));
    let mut moved = def("f", false, "hosts", json!({}), 1);
    moved["provider_config"]["url"] = json!(format!("https://{HOST}/new.txt"));
    update_feed(&c, "f", moved).await;
    check_now(&c, "f").await;
    idle(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("parse_errors"));
    up.store(true, std::sync::atomic::Ordering::Release);
    check_now(&c, "f").await;
    wait_until("the file", || async { open_keys(&c, "f").len() == 3 }).await;
    assert_eq!(gate(&c, "f").await.0, "accepted");
}

/// A discard ends when an edit of the gates holds the update again: it is then judged after any
/// edit, as before the discard.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_held_again_after_a_discard_is_judged_again() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    let id = newest_run(&c, "f").await["id"].clone();
    let r = ui(&c, Method::POST, &format!("/feeds/f/runs/{id}/discard"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mut gates = feed_def("f", "exact");
    gates["update_gates"]["min_change_allowance"] = json!(6);
    update_feed(&c, "f", gates.clone()).await;
    wait_until("the hold", || async {
        newest_run(&c, "f").await["status"] == "held"
    })
    .await;
    gates["format_options"]["domains_as"] = json!("subdomains");
    update_feed(&c, "f", gates).await;
    wait_for_held_subdomains(&c, "f").await;
}

/// A judgement that finds the accepted file not yet read with the feed's settings does nothing:
/// an edit came in between, and the newer file would be compared with the old reading.
#[tokio::test(flavor = "multi_thread")]
async fn a_judgement_waits_for_the_accepted_file() {
    use picket_core::feeds::ingest::{IngestJob, Work};
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 5);
    create_feed(&c, plain("f", "exact", 5)).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("b", 2);
    check_now(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("entries"));
    let list = run_list(&c, "f").await;
    let run_id = newest_run(&c, "f").await["id"].as_i64().unwrap();
    // Stored without its reload, as an edit is for a moment.
    exec(
        &c,
        "UPDATE feeds SET format_options_json = json_set(format_options_json, '$.domains_as', 'subdomains'),
            update_gates_json = json_set(update_gates_json, '$.min_entries', 1) WHERE id = 'f'",
    )
    .await;
    let guard = picket_core::feeds::JobGuard::new(c.state.clone(), "f");
    let mut job = IngestJob::new(c.state.clone(), "f", Work::Regate { run_id }, guard);
    assert_eq!(job.step().await.unwrap(), Step::Done);
    drop(job);
    assert_eq!(run_list(&c, "f").await, list);
    assert_eq!(open_keys(&c, "f").len(), 5);
}

/// Gates that refused both files are eased: the accepted file is read again first, so the newer
/// one is compared with the new reading and passes a change limit it would fail against the old.
#[tokio::test(flavor = "multi_thread")]
async fn a_gates_edit_reads_the_refused_accepted_file_first() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let strict = |domains_as: &str, min_entries: u64| {
        let mut d = plain("f", domains_as, min_entries);
        d["update_gates"]["max_change_ratio"] = json!(0.0);
        d["update_gates"]["min_change_allowance"] = json!(1);
        d
    };
    *body.lock().unwrap() = names("a", 5);
    create_feed(&c, strict("exact", 5)).await;
    first_run(&c, "f").await;
    *body.lock().unwrap() = names("a", 4);
    check_now(&c, "f").await;
    assert_eq!(gate(&c, "f").await, rejected("entries"));
    update_feed(&c, "f", strict("subdomains", 6)).await;
    judged_again(&c, "f").await;
    assert!(flags(&c, "f").iter().all(|(_, f)| *f == 1));

    update_feed(&c, "f", strict("subdomains", 4)).await;
    wait_until("the newer file", || async { open_keys(&c, "f").len() == 4 }).await;
    assert!(flags(&c, "f").iter().all(|(_, f)| *f == 3));
}

/// The alert of an edit whose run was rejected ends when the edit is undone, though no run follows. One
/// about a waiting update stays.
#[tokio::test(flavor = "multi_thread")]
async fn undoing_a_rejected_edit_ends_its_alert() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    let def = |format: &str| {
        let mut def = feed_def("f", "exact");
        def["format"] = json!(format);
        def["format_options"] = json!({});
        def
    };
    create_feed(&c, def("adblock")).await;
    first_run(&c, "f").await;
    let edit_and_undo = async || {
        update_feed(&c, "f", def("suricata")).await;
        wait_until("the edit's run", || async {
            let runs = run_list(&c, "f").await;
            runs.last()
                .is_some_and(|r| r.1 == "rejected" && r.2 == "reingest")
                && !c.state.feeds.is_busy("f")
        })
        .await;
        assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("open"));
        let seen = c.state.config.subscribe();
        update_feed(&c, "f", def("adblock")).await;
        wait_until("the undone edit", || async {
            c.state.feeds.config_seen().get() >= *seen.borrow() && !c.state.feeds.is_busy("f")
        })
        .await;
    };
    edit_and_undo().await;
    wait_until("the alert's end", || async {
        alert_state(&c, "feed_held:f").await.as_deref() == Some("resolved")
    })
    .await;
    assert_eq!(open_keys(&c, "f").len(), 50);

    *body.lock().unwrap() = names("b", 50);
    check_now(&c, "f").await;
    assert_eq!(newest_run(&c, "f").await["status"], "held");
    edit_and_undo().await;
    assert_eq!(alert_state(&c, "feed_held:f").await.as_deref(), Some("open"));
}
