//! Checks and their runs (feeds.md §1, §3, §5; feed-scheduling.md §4–§6): cron and `Expires`,
//! failures and back-off, rate limits and cooldowns, uploads, bounded parse steps and busy feeds.

use super::*;

/// F11: on a cron schedule, a list's `! Expires:` spaces full downloads from the download it
/// came with; a full download with identical content counts as a download.
#[tokio::test(flavor = "multi_thread")]
async fn cron_feeds_honour_expires_from_the_new_file() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = format!(
        "! Expires: 1 day\n{}",
        (0..10).map(|i| format!("||e{i}.example^\n")).collect::<String>()
    );
    create_feed(
        &c,
        json!({"id": "cr", "name": "CR", "provider": "http", "provider_config": {"url": format!("https://{HOST}/cr.txt")},
               "format": "adblock", "schedule": {"kind": "cron", "cron": "* * * * *", "jitter": "0s"}}),
    )
    .await;
    first_run(&c, "cr").await;
    let next = c.state.feeds.next_due("cr").unwrap();
    assert!(
        next > Timestamp::now() + jiff::SignedDuration::from_hours(23),
        "next check {next}"
    );
    // What a restart recomputes the floor from.
    assert_eq!(
        q_i64(&c, "SELECT expires_s FROM feed_state WHERE feed_id = ?1", "cr").await,
        86_400
    );
    let dl1 = q_i64(
        &c,
        "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND last_download_at IS NOT NULL",
        "cr",
    )
    .await;
    assert_eq!(dl1, 1);
    let at1: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_download_at FROM feed_state WHERE feed_id = 'cr'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    // "Check now": a full GET with the same content is unchanged, and a download. Its time is
    // read after the clock has moved past the first one's.
    wall_clock_past(&at1).await;
    check_now(&c, "cr").await;
    let at2: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_download_at FROM feed_state WHERE feed_id = 'cr'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(at2 > at1, "{at1} → {at2}");
    assert!(c.state.feeds.next_due("cr").unwrap() > Timestamp::now() + jiff::SignedDuration::from_hours(23));
}

/// Each change of a feed freezes how many changes it had before and in what time, by which a later silence is
/// judged: a feed that changed daily is missed sooner than one that did once.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_freezes_how_often_the_feed_changed() {
    let (srv, body) = list_server().await;
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let signed_in = json!({"web": {"tls": "off", "session_idle": "12h", "session_lifetime": "7d"}});
    let c = core_with_time(Some(&srv), Some(signed_in), Some(time.clone())).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("f", "exact")).await;
    first_run(&c, "f").await;
    let mut seen = vec![];
    for n in 51..54 {
        time.advance(std::time::Duration::from_secs(11 * 3600));
        *body.lock().unwrap() = names("a", n);
        check_now(&c, "f").await;
        let frozen = async |what: &str| {
            let sql = format!(
                "SELECT CAST(100 * json_extract(stale_ref_json, '$.{what}') AS INTEGER) FROM feed_state WHERE feed_id = ?1"
            );
            q_i64(&c, &sql, "f").await
        };
        seen.push((frozen("count").await, frozen("n").await));
    }
    assert!(seen.windows(2).all(|w| w[1].0 == w[0].0 + 100), "{seen:?}");
    // Per day of the more than one it was watched, not of the 60 days or of one.
    let (count, per_day) = seen[2];
    assert!(per_day < count && per_day > count / 2, "{seen:?}");
}

/// A feed that goes quiet is missed from its fifth change on, the last one included. Its source gives no times,
/// so a change is known only by the check that saw it.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_that_changed_five_times_is_missed() {
    let signed_in = json!({"web": {"tls": "off", "session_idle": "12h", "session_lifetime": "7d"}});
    for (changes, counted) in [(4, None), (5, Some(json!(5)))] {
        let (srv, body) = list_server().await;
        let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
        let c = core_with_time(Some(&srv), Some(signed_in.clone()), Some(time.clone())).await;
        *body.lock().unwrap() = names("a", 50);
        create_feed(&c, feed_def("f", "exact")).await;
        first_run(&c, "f").await;
        for n in 1..=changes + 8 {
            time.advance(std::time::Duration::from_secs(11 * 3600));
            *body.lock().unwrap() = names("a", 50 + n.min(changes));
            check_now(&c, "f").await;
        }
        let sql = "SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND t_change IS NULL";
        assert_eq!(q_i64(&c, sql, "f").await, changes as i64);
        let alert = c.state.alerts.get_by_key("feed_stale:f").await.unwrap();
        assert_eq!(
            alert.as_ref().map(|a| a.details["changes_in_60d"].clone()),
            counted
        );
        // Resolved by hand, it stays so while the feed is as quiet.
        let Some(raised) = alert else { continue };
        c.state.alerts.resolve_id(raised.id).await.unwrap();
        time.advance(std::time::Duration::from_secs(11 * 3600));
        check_now(&c, "f").await;
        let after = c.state.alerts.get(raised.id).await.unwrap().0;
        assert!(after.resolved_by_hand && after.count == 1, "{after:?}");
    }
}

/// The `! Expires:` of a file that isn't applied holds no check back; once it is accepted, it does.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_is_not_applied_sets_no_expires_floor() {
    let list = |prefix: &str, n: usize| {
        let rules: String = (0..n).map(|i| format!("||{prefix}{i}.example^\n")).collect();
        format!("! Expires: 14 days\n{rules}")
    };
    let (srv, body) = list_server().await;
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    *body.lock().unwrap() = names("a", 50);
    let mut def = feed_def("cr", "exact");
    def["format"] = json!("adblock");
    def["schedule"] = json!({"kind": "cron", "cron": "0 3 * * *", "jitter": "0s"});
    def["update_gates"]["min_entries"] = json!(10);
    create_feed(&c, def).await;
    first_run(&c, "cr").await;
    let next_cron: Timestamp = "2026-11-22T03:00:00Z".parse().unwrap();
    for (n, status) in [(5, "rejected"), (50, "held")] {
        *body.lock().unwrap() = list("b", n);
        check_now(&c, "cr").await;
        assert_eq!(newest_run(&c, "cr").await["status"], status);
        assert_eq!(c.state.feeds.next_due("cr"), Some(next_cron), "{status}");
        let expires = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND expires_s IS NOT NULL";
        assert_eq!(q_i64(&c, expires, "cr").await, 0, "{status}");
    }
    let held = newest_run(&c, "cr").await;
    let r = ui(&c, Method::POST, &format!("/feeds/cr/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the accept", || async { !c.state.feeds.is_busy("cr") }).await;
    assert_eq!(
        c.state.feeds.next_due("cr"),
        Some("2026-12-05T10:00:00Z".parse().unwrap())
    );
}

/// The old source's held update can be accepted after the feed reads another source, but its `! Expires:`
/// doesn't hold back the checks of that one.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_of_the_old_source_holds_no_check_of_the_new_one_back() {
    let list = |prefix: &str| {
        let rules: String = (0..50).map(|i| format!("||{prefix}{i}.example^\n")).collect();
        format!("! Expires: 14 days\n{rules}")
    };
    let body = Arc::new(Mutex::new(names("a", 50)));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| match s.path.contains("other") {
        true => Reply::status(404),
        false => Reply::ok(b.lock().unwrap().clone()),
    })
    .await;
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let mut def = feed_def("cr", "exact");
    def["format"] = json!("adblock");
    def["schedule"] = json!({"kind": "cron", "cron": "0 3 * * *", "jitter": "0s"});
    create_feed(&c, def.clone()).await;
    first_run(&c, "cr").await;
    *body.lock().unwrap() = list("b");
    check_now(&c, "cr").await;
    let held = newest_run(&c, "cr").await;
    assert_eq!(held["status"], "held");

    let before = checks(&c, "cr").await;
    def["provider_config"]["url"] = json!(format!("https://{HOST}/other.txt"));
    update_feed(&c, "cr", def).await;
    wait_until("the new source's first check", || async {
        checks(&c, "cr").await > before && !c.state.feeds.is_checking("cr")
    })
    .await;
    let r = ui(&c, Method::POST, &format!("/feeds/cr/runs/{}/accept", held["id"]))
        .json(&json!({"blob": held["blob"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "it is the administrator's choice");
    wait_until("the accept", || async { !c.state.feeds.is_busy("cr") }).await;
    assert_eq!(newest_run(&c, "cr").await["status"], "accepted");
    let next = c.state.feeds.next_due("cr").unwrap();
    assert!(next <= "2026-11-22T03:00:00Z".parse().unwrap(), "{next}");
    let expires = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND expires_s IS NOT NULL";
    assert_eq!(q_i64(&c, expires, "cr").await, 0);
}

/// F16: a failure before the provider is called is a recorded failed check that backs off; one
/// that can't be recorded backs off in memory.
#[tokio::test(flavor = "multi_thread")]
async fn failures_before_the_check_are_recorded_and_back_off() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 10);
    let r = ui(&c, Method::PUT, "/secrets/tok")
        .json(&json!({"value": "s3cret"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    create_feed(
        &c,
        json!({"id": "pre", "name": "Pre", "provider": "http", "format": "plain",
               "provider_config": {"url": format!("https://{HOST}/pre.txt"), "headers": {"x-token": "${secret:tok}"}}}),
    )
    .await;
    first_run(&c, "pre").await;
    // The secrets can't be read (a database error): a failed check, recorded.
    exec(&c, "ALTER TABLE secrets RENAME TO secrets_gone").await;
    check_now(&c, "pre").await;
    exec(&c, "ALTER TABLE secrets_gone RENAME TO secrets").await;
    let st = get_json(&c, "/feeds/pre/status").await;
    assert_eq!(st["failures"], 1, "{st}");
    let err: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT error FROM feed_checks WHERE feed_id = 'pre' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(err.is_some_and(|e| !e.contains("s3cret")));
    assert!(st["failing_since"].is_string());
    // Nothing can be recorded (the check history is gone): the backoff grows in memory.
    exec(&c, "ALTER TABLE feed_checks RENAME TO feed_checks_gone").await;
    let mut gaps = vec![];
    for _ in 0..2 {
        c.state.feeds.clear_last_check("pre");
        let t0 = Timestamp::now();
        picket_core::feeds::check::run(c.state.clone(), "pre".into(), picket_core::feeds::Cause::CheckNow)
            .await;
        gaps.push((c.state.feeds.next_due("pre").unwrap() - t0).as_secs());
    }
    exec(&c, "ALTER TABLE feed_checks_gone RENAME TO feed_checks").await;
    assert!(gaps[0] >= 55 && gaps[1] >= 115, "{gaps:?}");
}

/// The history of a new feed is read after its list, inside the check's light-lane job. Without it, the list
/// is taken all the same, and the next check reads the history: of the time before the first one, as the changes
/// since then are recorded by themselves.
#[tokio::test(flavor = "multi_thread")]
async fn a_history_that_comes_later_repeats_no_change() {
    let repo = Arc::new(Mutex::new(common::github::Repo::default()));
    let before = common::github::commit("2026-05-30T12:00:00Z", false);
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("list.txt", "||a.example^\n")]);
        r.commits = vec![before.clone()];
    }
    // The history asks for the branch's head again.
    let heads = std::sync::atomic::AtomicUsize::new(0);
    let of_server = repo.clone();
    let srv = TestServer::start(common::github::HOSTS, move |s: &Seen| {
        let head = picket_git::testkit::asked(&s.body).is_none();
        if head && heads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            return Reply::status(429).header("retry-after", "600");
        }
        common::github::handle(&of_server.lock().unwrap(), s)
    })
    .await;
    // Far from the host's clock, so a time read from that one shows.
    let time = picket_core::clock::ManualTime::starting_at("2026-06-01T12:00:00Z".parse().unwrap());
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    // A provider whose stored listing selects list.txt: its feed exists before any check.
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({"id": "gh", "name": "GH", "enabled": false, "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "list.txt", "feed": {"format": "adblock"}}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    exec(&c, r#"UPDATE feed_provider_state SET listing_json = '{"files": ["list.txt"], "whole": true}' WHERE provider_id = 'gh'"#).await;
    let r = ui(&c, Method::PUT, "/feed-providers/gh")
        .json(
            &json!({"name": "GH", "enabled": true, "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "list.txt", "feed": {"format": "adblock"}}]}),
        )
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["feeds_added"], json!(["gh-list"]), "{v}");
    wait_until("the first check", || async {
        checks(&c, "gh-list").await >= 1 && !c.state.feeds.is_busy("gh-list")
    })
    .await;
    assert_eq!(runs(&c, "gh-list").await, 1, "the list came first");
    assert_eq!(c.state.feeds.paused_until("github"), None);
    let warm = "SELECT count(*) FROM feed_state WHERE feed_id = ?1 AND warm_started_at IS NOT NULL";
    assert_eq!(q_i64(&c, warm, "gh-list").await, 0);

    time.advance(std::time::Duration::from_secs(900));
    {
        let mut r = repo.lock().unwrap();
        r.set(2, &[("list.txt", "||a.example^\n||b.example^\n")]);
        r.commits = vec![common::github::commit("2026-06-01T12:05:00Z", false), before];
    }
    common::feeds::check_provider(&c, "gh").await;
    wait_until("the second run", || async {
        runs(&c, "gh-list").await == 2 && !c.state.feeds.is_busy("gh-list")
    })
    .await;
    assert_eq!(q_i64(&c, warm, "gh-list").await, 1);
    for (origin, changes) in [("history", 1), ("check", 1)] {
        let sql = format!("SELECT count(*) FROM feed_changes WHERE feed_id = ?1 AND origin = '{origin}'");
        assert_eq!(q_i64(&c, &sql, "gh-list").await, changes, "{origin}");
    }
    // The model knows both, now and after the rebuild at a restart.
    let learned = || c.state.feeds.learner("gh-list").unwrap().changes.len();
    assert_eq!(learned(), 2);
    c.state.feeds.rebuild_learners_now(&c.state).await;
    assert_eq!(learned(), 2);
}

/// Issue #65: an `http` list server's `429` with `Retry-After` pauses every provider on that
/// origin, kept whole past an hour and stored for a restart; neither "Check now" nor a scheduled
/// check sends a request before it ends; a list on another host carries on; and the status shows
/// the pause.
#[tokio::test(flavor = "multi_thread")]
async fn an_http_cooldown_holds_its_origin_and_spares_other_hosts() {
    const OTHER: &str = "other.example";
    let limited = Arc::new(Mutex::new(false));
    let l2 = limited.clone();
    let srv = TestServer::start(&[HOST, OTHER], move |s: &Seen| {
        if s.host.starts_with(HOST) && *l2.lock().unwrap() {
            return Reply::status(429).header("retry-after", "7200");
        }
        Reply::ok(format!(
            "||{}.example^\n",
            s.path.trim_start_matches('/').replace('.', "-")
        ))
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    for (id, host) in [("lim", HOST), ("sib", HOST), ("oth", OTHER)] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "provider": "http", "provider_config": {"url": format!("https://{host}/{id}.txt")},
                   "format": "adblock"}),
        )
        .await;
        first_run(&c, id).await;
    }
    *limited.lock().unwrap() = true;
    check_now(&c, "lim").await;
    let t0 = Timestamp::now();
    let def = c.state.feeds.provider_def("lim").unwrap();
    let until = c
        .state
        .feeds
        .provider_paused_until(&def)
        .expect("the origin is paused");
    assert!(
        until > t0 + jiff::SignedDuration::from_mins(115)
            && until <= t0 + jiff::SignedDuration::from_mins(121),
        "the 2 h Retry-After is kept whole: {until}"
    );
    // Stored for a restart, under the origin.
    let stored: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT until FROM rate_limit_pauses WHERE scope = 'http:https://lists.example'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(stored, picket_api::time::format_micros(&until));
    let err: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT error FROM feed_checks WHERE feed_id = 'lim' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(err.contains("rate limited until"), "{err}");
    // The provider's activity shows the pause, to the range's end.
    let enc = |t: Timestamp| picket_api::time::format_micros(&t).replace(':', "%3A");
    let to = t0 + jiff::SignedDuration::from_mins(90);
    let a = get_json(
        &c,
        &format!(
            "/feed-providers/lim/activity?from={}&to={}",
            enc(t0 - jiff::SignedDuration::from_hours(1)),
            enc(to)
        ),
    )
    .await;
    let paused: Vec<&Value> = a["states"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["state"] == "paused")
        .collect();
    assert_eq!(paused.len(), 1, "{a}");
    assert_eq!(paused[0]["reason"], "rate_limited", "{a}");
    assert_eq!(
        paused[0]["to"],
        json!(picket_api::time::format_micros(&to)),
        "{a}"
    );

    // "Check now" on the paused provider and on its sibling on the same origin: scheduled at the
    // pause's end, no request.
    srv.clear();
    for id in ["lim", "sib"] {
        let v = common::feeds::check_provider(&c, id).await;
        assert_eq!(v["result"], "scheduled", "{id}: {v}");
        assert_eq!(
            v["at"],
            json!(picket_api::time::format_micros(&until)),
            "{id}: {v}"
        );
        assert_eq!(c.state.feeds.next_due(id), Some(until), "{id}");
    }
    // A scheduling turn now, as the feeds' loop takes one, starts no check of either: a check it
    // starts is marked in progress at once.
    let _ = picket_core::feeds::check_turn(&c.state);
    for id in ["lim", "sib"] {
        assert!(
            !c.state.feeds.is_checking(id),
            "{id}: a check started during the pause"
        );
    }
    assert!(
        !srv.seen().iter().any(|s| s.host.starts_with(HOST)),
        "no request to the cooling-down origin: {:?}",
        srv.seen()
    );

    // A list on another host carries on.
    check_now(&c, "oth").await;
    assert!(srv.seen().iter().any(|s| s.host.starts_with(OTHER)));
    assert_eq!(
        q_i64(
            &c,
            "SELECT ok FROM feed_checks WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
            "oth"
        )
        .await,
        1
    );
    let other = c.state.feeds.provider_def("oth").unwrap();
    assert_eq!(c.state.feeds.provider_paused_until(&other), None);

    // The status shows the pause on both providers of the origin, not on the other.
    for (id, paused) in [("lim", true), ("sib", true), ("oth", false)] {
        let v = get_json(&c, &format!("/feed-providers/{id}/status")).await;
        assert_eq!(v["paused_until"].is_string(), paused, "{id}: {v}");
        let v = get_json(&c, &format!("/feeds/{id}/status")).await;
        assert_eq!(v["paused_until"].is_string(), paused, "{id}: {v}");
    }
}

/// The planning-budget record shows only on a `dynamic` provider, and a move to another source
/// drops it: it replayed the old source's history.
#[tokio::test(flavor = "multi_thread")]
async fn a_k_choice_shows_only_while_it_still_applies() {
    let srv = TestServer::start(&[HOST], |s: &Seen| {
        Reply::ok(format!(
            "||{}.example^\n",
            s.path.trim_start_matches('/').replace('.', "-")
        ))
    })
    .await;
    let c = core_with(Some(&srv), None).await;
    let cfg = |file: &str| json!({"url": format!("https://{HOST}/{file}")});
    create_feed(
        &c,
        json!({"id": "p", "name": "p", "provider": "http", "provider_config": cfg("a.txt"), "format": "adblock"}),
    )
    .await;
    first_run(&c, "p").await;
    let record = json!({
        "chosen_at": "2026-11-28T00:00:00Z", "window_start": "2026-11-21T00:00:00Z",
        "window_end": "2026-11-28T00:00:00Z", "voting_feeds": ["p"], "budget_per_day": 400.0,
        "choice": {"k": 3.0, "preferred": 2.0, "budget": "slowed",
                   "preferred_checks_per_day": 450.0, "checks_per_day": 380.0},
        "feeds": []
    });
    let store = |c: &Core| {
        let j = record.to_string();
        let db = c.state.db.clone();
        async move {
            db.write(move |db| {
                db.execute(
                    "UPDATE feed_provider_state SET k_choice_json = ?1 WHERE provider_id = 'p'",
                    [j],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        }
    };
    store(&c).await;
    let v = get_json(&c, "/feed-providers/p/status").await;
    assert_eq!(v["k_choice"]["choice"]["budget"], "slowed", "{v}");

    // Moved to `cron`: the record is kept but no longer shown.
    let cron = json!({"kind": "cron", "cron": "* * * * *", "jitter": "0s"});
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("a.txt"), "schedule": cron}),
    )
    .await;
    let v = status_once_reloaded(&c, "cron").await;
    assert!(v["k_choice"].is_null(), "{v}");

    // Back to `dynamic` on another URL: a new model epoch, so the old record is gone.
    let dynamic = json!({"kind": "dynamic"});
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("a.txt"), "schedule": dynamic}),
    )
    .await;
    let v = status_once_reloaded(&c, "dynamic").await;
    assert_eq!(v["k_choice"]["choice"]["budget"], "slowed", "same source: {v}");
    update_feed(
        &c,
        "p",
        json!({"name": "p", "provider": "http", "provider_config": cfg("b.txt"), "schedule": dynamic}),
    )
    .await;
    let v = get_json(&c, "/feed-providers/p/status").await;
    assert!(v["k_choice"].is_null(), "another source: {v}");
}

/// Provider `p`'s status once the runtime has reloaded its edited trigger (the status reads the
/// runtime's definition, which an edit reaches a moment after it is saved).
async fn status_once_reloaded(c: &Core, trigger: &str) -> Value {
    wait_until("the edited trigger to reach the runtime", || async {
        get_json(c, "/feed-providers/p/status").await["trigger"] == trigger
    })
    .await;
    get_json(c, "/feed-providers/p/status").await
}

/// F10: a client that stops sending its upload holds neither the feed's save lock nor a
/// blocking thread: another save to the same feed goes through meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_upload_holds_no_lock() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    // A body that sends its start and then nothing.
    let stalled = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from_static(
        b"a.example\n",
    ))])
    .chain(futures_util::stream::pending());
    let req = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body(reqwest::Body::wrap_stream(stalled))
        .send();
    let stalled_task = tokio::spawn(req);
    wait_until("the stalled upload to spool its body", || async {
        spooling(&c, "m").len() == 1
    })
    .await;
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        ui(&c, Method::PUT, "/feeds/m/file")
            .header("content-type", "text/plain")
            .body("b.example\n".to_string())
            .send(),
    )
    .await
    .expect("the second save isn't blocked by the stalled one")
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.b"]);
    stalled_task.abort();
}

/// FR4 (core.md §3; build-and-test.md §6): a parse step reads at most about `STEP_BYTES` of the
/// file, whether its lines are staged or not: a large file of parse errors and `drop`-mode rules
/// is read in many steps, not one.
#[tokio::test(flavor = "multi_thread")]
async fn a_parse_step_is_bounded_by_the_bytes_read() {
    use picket_core::feeds::ingest::STEP_BYTES;
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "big", "name": "Big", "provider": "manual", "format": "plain",
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "drop"}}}),
    )
    .await;
    let mut text = String::from("kept.example\n");
    let mut i = 0u64;
    while (text.len() as u64) < 3 * STEP_BYTES + STEP_BYTES / 2 {
        text.push_str(&format!(
            "10.{}.{}.{}\n",
            (i >> 16) & 255,
            (i >> 8) & 255,
            i & 255
        ));
        text.push_str(&format!(
            "not a rule at all, line {i} ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n"
        ));
        i += 1;
    }
    let blob = store_blob(&c, "big", text.as_bytes()).await;
    let mut job = download_job(&c, "big", blob).await;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 1000);
    }
    drop(job);
    // Setup, at least 3.5 MiB-worth of parse steps, gates, finalize.
    let parse_steps = text.len() as u64 / STEP_BYTES;
    assert!(steps >= 3 + parse_steps, "{steps} steps for {} bytes", text.len());
    let r = newest_run(&c, "big").await;
    assert!(
        r["status"] == "rejected" || r["status"] == "accepted",
        "the whole file was read and judged: {r}"
    );
}

/// FR5 (feeds.md §5): under a cron trigger, a scheduled check leaves out a feed before its
/// list's `! Expires:` floor (no check recorded for it), while a feed past none is checked;
/// "Check now" is exempt.
#[tokio::test(flavor = "multi_thread")]
async fn a_cron_providers_check_leaves_out_a_feed_before_its_expires_floor() {
    let bodies: Arc<Mutex<std::collections::HashMap<String, String>>> = Arc::default();
    let b = bodies.clone();
    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        Reply::ok(
            b.lock()
                .unwrap()
                .get(s.path.as_str())
                .cloned()
                .unwrap_or_default(),
        )
    })
    .await;
    bodies.lock().unwrap().insert(
        "/cr.txt".into(),
        format!(
            "! Expires: 1 day\n{}",
            (0..10).map(|i| format!("||e{i}.example^\n")).collect::<String>()
        ),
    );
    bodies.lock().unwrap().insert("/dyn.txt".into(), names("d", 10));
    let c = core_with(Some(&srv), None).await;
    // Two cron providers (an http provider is one URL): `p`'s list sets a floor, `d`'s none.
    for (id, file, format) in [("p", "cr.txt", "adblock"), ("d", "dyn.txt", "plain")] {
        let r = ui(&c, Method::POST, "/feed-providers")
            .json(&json!({"id": id, "name": id, "module": "http", "config": {"url": format!("https://{HOST}/{file}")},
                          "trigger": {"kind": "cron", "cron": "* * * * *", "jitter": "0s"},
                          "files": [{"match": "response", "feed": {"format": format}}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    first_run(&c, "p").await;
    first_run(&c, "d").await;
    wait_until("the providers to be free", || async {
        !c.state.feeds.is_checking("p") && !c.state.feeds.is_checking("d")
    })
    .await;
    let (cr, dy) = (checks(&c, "p").await, checks(&c, "d").await);
    // Scheduled checks: `d` is checked, `p`'s feed waits for its floor.
    bodies.lock().unwrap().insert("/dyn.txt".into(), names("d", 11));
    for id in ["p", "d"] {
        c.state.feeds.clear_last_check(id);
        picket_core::feeds::check::run(c.state.clone(), id.into(), picket_core::feeds::Cause::Trigger).await;
    }
    wait_until("d's run", || async { !c.state.feeds.is_busy("d") }).await;
    assert_eq!(checks(&c, "d").await, dy + 1);
    assert_eq!(
        checks(&c, "p").await,
        cr,
        "the cron feed wasn't checked before its floor"
    );
    // "Check now" is exempt.
    check_now(&c, "p").await;
    assert_eq!(checks(&c, "p").await, cr + 1);
}

/// A scheduled cron check covers a feed whose `! Expires:` floor ends moments after it starts: left
/// out, the feed would wait for the provider's next cron time, a day away.
#[tokio::test(flavor = "multi_thread")]
async fn a_cron_check_moments_before_an_expires_floor_covers_the_feed() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| {
        Reply::ok("! Expires: 1 day\n||a.example^\n||b.example^\n")
    })
    .await;
    let time = picket_core::clock::ManualTime::starting_at("2026-11-21T10:00:00Z".parse().unwrap());
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    create_feed(
        &c,
        json!({"id": "cr", "name": "CR", "provider": "http", "provider_config": {"url": format!("https://{HOST}/cr.txt")},
               "format": "adblock", "schedule": {"kind": "cron", "cron": "0 3 * * *", "jitter": "0s"}}),
    )
    .await;
    first_run(&c, "cr").await;
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("cr")
    })
    .await;
    let before = checks(&c, "cr").await;
    let check =
        || picket_core::feeds::check::run(c.state.clone(), "cr".into(), picket_core::feeds::Cause::Trigger);
    // The floor is 10:00 tomorrow: two minutes before it, the feed still waits.
    time.advance(Duration::from_secs(86_400 - 120));
    check().await;
    assert_eq!(checks(&c, "cr").await, before, "before its floor");
    // Half a minute before it, the check covers the feed.
    time.advance(Duration::from_secs(90));
    check().await;
    assert_eq!(checks(&c, "cr").await, before + 1, "at its floor");
}

/// FR6 (feeds.md §1 "a save is the download"): a manual save whose run can't be queued (the
/// heavy lane is full) runs later, without another save.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_save_whose_run_cant_be_queued_is_retried() {
    use picket_core::scheduler::{HeavyLane, Priority, Submitted};
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    // Block the heavy lane and fill its queue.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    assert_eq!(
        c.state
            .scheduler
            .heavy
            .submit_fn("block", "test", Priority::P0, move || async move {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = entered_tx.send(());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = release_rx.await;
                Ok(())
            }),
        Submitted::Queued
    );
    entered_rx.await.unwrap();
    for n in 0..HeavyLane::CAP {
        if c.state
            .scheduler
            .heavy
            .submit_fn("fill", &format!("t{n}"), Priority::P3, || async { Ok(()) })
            == Submitted::Dropped
        {
            break;
        }
    }
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body("a.example\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the retry", || async {
        c.state.feeds.manual_retry("m").is_some() && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(runs(&c, "m").await, 0);
    // The lane frees up; the retry (moved to now here, a minute in core) runs the saved file.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test synchronization channel where peer may already have exited"
    )]
    let _ = release_tx.send(());
    wait_until("the queue to drain", || async {
        c.state.scheduler.heavy.depth() == 0
    })
    .await;
    c.state.feeds.retry_manual("m", Timestamp::now());
    wait_until("the saved file's run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.a"]);
    assert!(c.state.feeds.manual_retry("m").is_none());
}

/// A saved file whose run fails after it was queued is run again a minute later, without another
/// save. A retry never runs a file that a run has read, so one an admin discarded stays out.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_save_whose_run_fails_is_retried() {
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    // Core's database refuses to store the run's result.
    exec(
        &c,
        "CREATE TRIGGER refuse_run BEFORE INSERT ON feed_runs WHEN NEW.feed_id = 'm'
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )
    .await;
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body("a.example\n")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the failed run's retry", || async {
        c.state.feeds.manual_retry("m").is_some() && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(runs(&c, "m").await, 0);
    exec(&c, "DROP TRIGGER refuse_run").await;
    time.advance(std::time::Duration::from_secs(60));
    let _ = picket_core::feeds::check_turn(&c.state);
    wait_until("the saved file's run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.a"]);
    assert!(c.state.feeds.manual_retry("m").is_none());

    // A retry that comes after a run read the file, which an admin then discarded: no run.
    save_and_run(&c, "m", 2, "0.0.0.0 b.example\n0.0.0.0 c.example\n".into()).await;
    let run = newest_run(&c, "m").await;
    assert_eq!(run["gate"], "parse_errors", "{run}");
    let r = ui(&c, Method::POST, &format!("/feeds/m/runs/{}/discard", run["id"]))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    c.state.feeds.retry_manual("m", c.state.clock.now());
    wait_until("the retry", || async {
        c.state.feeds.manual_retry("m").is_none() && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(runs(&c, "m").await, 2);
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.a"]);
}

/// A manual save whose client goes away while the database writes it is stored, so its run starts too.
#[tokio::test(flavor = "multi_thread")]
async fn a_manual_save_whose_client_goes_away_is_run() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    common::settled(&c).await;
    let put = || {
        ui(&c, Method::PUT, "/feeds/m/file")
            .header("content-type", "text/plain")
            .body("a.example\n")
    };
    common::gone_in_write(
        &c,
        "CREATE TRIGGER saved BEFORE INSERT ON manual_files BEGIN SELECT happened(); END",
        put(),
    )
    .await;
    wait_until("the saved file's run", || async {
        runs(&c, "m").await == 1 && !c.state.feeds.is_busy("m")
    })
    .await;
    assert_eq!(open_keys(&c, "m"), vec!["dns:example.a"]);
    // The same text again changes nothing, and starts no run.
    let version = get_json(&c, "/feeds/m/file").await["version"].clone();
    let r = put().base_version(&version).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r: Value = r.json().await.unwrap();
    assert_eq!(r["changed"], false, "{r}");
    common::settled(&c).await;
    assert_eq!(runs(&c, "m").await, 1);
}

/// A request body that sends `first` and then nothing.
fn stalled_body(first: Vec<u8>) -> reqwest::Body {
    reqwest::Body::wrap_stream(
        futures_util::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(first))])
            .chain(futures_util::stream::pending()),
    )
}

/// FR7 (README §2 Bounded): at most `MAX_UPLOADS` manual feed uploads run at once, and their
/// spools share a byte budget; past either, `503`.
#[tokio::test(flavor = "multi_thread")]
async fn manual_uploads_are_bounded_in_number_and_spool_bytes() {
    use picket_core::feeds::manual::MAX_UPLOADS;
    let c = core_with(None, Some(json!({"feeds": {"max_download_mib": 1}}))).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "M", "provider": "manual", "format": "plain"}),
    )
    .await;
    let put = |b: reqwest::Body| {
        ui(&c, Method::PUT, "/feeds/m/file")
            .header("content-type", "text/plain")
            .body(b)
            .send()
    };
    let start = b"a.example\n".to_vec();
    let stalled: Vec<_> = (0..MAX_UPLOADS)
        .map(|_| tokio::spawn(put(stalled_body(start.clone()))))
        .collect();
    wait_until("every upload slot taken by a stalled upload", || async {
        spooling(&c, "m").len() == MAX_UPLOADS
    })
    .await;
    let r = put(reqwest::Body::from("b.example\n")).await.unwrap();
    assert_eq!(
        r.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        r.text().await.unwrap()
    );
    for t in stalled {
        t.abort();
    }
    // The slots come back with the stalled requests; two big spools then fill most of the shared
    // bytes (2 × one file upload's spool cap of ≈ 1.13 MB at 1 MiB): a third body past what is
    // left is refused.
    let big = |n: usize| {
        let mut b = start.clone();
        b.extend(std::iter::repeat_n(b'x', n));
        b
    };
    wait_until("free upload slots", || async {
        let r = put(reqwest::Body::from("c.example\n")).await.unwrap();
        r.status() != StatusCode::SERVICE_UNAVAILABLE
    })
    .await;
    // That save made the feed's file: the next ones name its version (a stale one is refused
    // before its body is read).
    let base = get_json(&c, "/feeds/m/file").await["version"].clone();
    let put_on = |b: reqwest::Body| {
        ui(&c, Method::PUT, "/feeds/m/file")
            .base_version(&base)
            .header("content-type", "text/plain")
            .body(b)
            .send()
    };
    let spools: Vec<_> = (0..2)
        .map(|_| tokio::spawn(put_on(stalled_body(big(1_040_000)))))
        .collect();
    // Each spool takes its share of the shared bytes before it writes them.
    wait_until("both big spools to hold their bodies' start", || async {
        spooling(&c, "m").iter().filter(|n| **n >= 1_040_000).count() == 2
    })
    .await;
    let r = put_on(reqwest::Body::from(big(300_000))).await.unwrap();
    assert_eq!(
        r.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        r.text().await.unwrap()
    );
    for t in spools {
        t.abort();
    }
}

/// FP15 (feed-scheduling.md §4: failed or voided checks never train the model): a check in
/// flight when its feed is deleted and its file added again (a new feed under the same id)
/// stores nothing, and its outcome doesn't train the new feed's model either.
#[tokio::test(flavor = "multi_thread")]
async fn a_voided_check_trains_no_model() {
    let (srv, slow) = race_server(Duration::from_secs(4)).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("race", "exact")).await;
    first_run(&c, "race").await;
    start_slow_check(&c, &srv, &slow, "race").await;
    let r = ui(&c, Method::DELETE, "/feeds/race")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    slow.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = ui(&c, Method::POST, "/feed-providers/race/files")
        .json(&json!({"file": "response", "feed": {"format": "plain"}}))
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
    wait_until("the new feed's first check", || async {
        q_i64(&c, "SELECT count(*) FROM feed_purges WHERE feed_id = ?1", "race").await == 0
            && checks(&c, "race").await >= 1
            && !c.state.feeds.is_busy("race")
            && !c.state.feeds.is_checking("race")
    })
    .await;
    let l = c.state.feeds.learner("race").unwrap();
    assert_eq!(
        l.checks.len(),
        1,
        "only the new feed's own check trained it: {:?}",
        l.checks
    );
}

/// FP7 (core.md §3, build-and-test.md §6): a `misp-warninglist` file's metadata passes (its
/// list `type` and `picket_first_seen` map) count toward a parse step's bytes like the rule
/// parser's, so a large document is read in many bounded steps, never one long one.
#[tokio::test(flavor = "multi_thread")]
async fn misp_metadata_passes_are_bounded_by_the_bytes_read() {
    use picket_core::feeds::ingest::STEP_BYTES;
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "mispbig", "name": "MISP big", "provider": "manual", "format": "misp-warninglist"}),
    )
    .await;
    // A short list after a long ignored array, so `type` and the dates come late.
    let mut pad = String::new();
    let mut i = 0u64;
    while (pad.len() as u64) < 4 * STEP_BYTES {
        pad.push_str(&format!("\"padding value {i} ~~~~~~~~~~~~~~~~~~~~~~~~\","));
        i += 1;
    }
    pad.pop();
    let doc = format!(
        "{{\"name\": \"x\", \"padding\": [{pad}], \"type\": \"hostname\", \"list\": [\"a.example\"], \
         \"picket_first_seen\": {{\"a.example\": \"2020-01-01\"}}}}"
    );
    let blob = store_blob(&c, "mispbig", doc.as_bytes()).await;
    let mut job = download_job(&c, "mispbig", blob).await;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if job.step().await.unwrap() == Step::Done {
            break;
        }
        assert!(steps < 1000);
    }
    drop(job);
    // The rule parser reads the document twice (type, then values); the type and date passes
    // twice more: about 4 × 8 MiB in 2 MiB steps.
    let per_pass = doc.len() as u64 / STEP_BYTES;
    assert!(
        steps >= 3 + 3 * per_pass,
        "{steps} steps for 4 passes over {} bytes",
        doc.len()
    );
    let keys = open_keys(&c, "mispbig");
    assert_eq!(keys.len(), 1, "{keys:?}");
}

/// FP9 (feeds.md §3 step 1): "Check now" waits for a busy feed the same way a check does: the
/// check leaves the feed out (no check recorded for it), and once its run is stored another
/// check, for the same cause, covers it.
#[tokio::test(flavor = "multi_thread")]
async fn check_now_waits_for_a_busy_feed() {
    use picket_core::scheduler::Priority;
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("a.example\nb.example\n")).await;
    let c = core_with(Some(&srv), None).await;
    create_feed(&c, feed_def("busy", "exact")).await;
    first_run(&c, "busy").await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    // Its re-ingest waits behind the blocking job: the feed is busy.
    let mut f: Value = client()
        .get(url(&c, "/feeds/busy"))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    f["modes"]["dns"] = json!({"mode": "aggregate"});
    let r = ui(&c, Method::PUT, "/feeds/busy").json(&f).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    wait_until("the feed busy", || async { c.state.feeds.is_busy("busy") }).await;
    let by_check_now = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks fc JOIN feed_provider_checks pc ON pc.id = fc.provider_check_id
             WHERE fc.feed_id = ?1 AND pc.cause = 'check_now'",
            "busy",
        )
        .await
    };
    let provider_checks = || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = ?1 AND cause = 'check_now'",
            "busy",
        )
        .await
    };
    c.state.feeds.clear_last_check("busy");
    let r = ui(&c, Method::POST, "/feed-providers/busy/check")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    wait_until("the check", || async {
        provider_checks().await == 1 && !c.state.feeds.is_checking("busy")
    })
    .await;
    assert_eq!(by_check_now().await, 0, "the busy feed was left out");
    assert_eq!(c.state.feeds.owed("busy"), Some("check_now"));
    gate.notify_one();
    wait_until("the run stored", || async { !c.state.feeds.is_busy("busy") }).await;
    c.state.feeds.clear_last_check("busy");
    wait_until("the check that covers it", || async { by_check_now().await == 1 }).await;
    assert_eq!(provider_checks().await, 2);
}

/// The text of feed file `b3` in the blob store, when it is there and reads back as `b3`.
fn stored_text(c: &Core, b3: &str) -> Option<String> {
    let mut t = picket_core::blobs::open_text(&c.state.data_dir, b3).ok()?;
    let mut s = String::new();
    std::io::Read::read_to_string(&mut t, &mut s).ok()?;
    Some(s)
}

/// A check that downloads the file again: without its last state the `http` module probes
/// afresh and reports the file it downloaded as `Changed`, so core compares its bytes with the
/// newest run's blob.
async fn download_again(c: &Core, feed: &str) {
    exec(
        c,
        &format!("UPDATE feed_state SET last_json = NULL WHERE feed_id = '{feed}'"),
    )
    .await;
    check_now(c, feed).await;
}

/// 1 when the newest check of `feed` succeeded and saw no change.
async fn last_check_unchanged(c: &Core, feed: &str) -> i64 {
    q_i64(
        c,
        "SELECT ok = 1 AND changed = 0 FROM feed_checks WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
        feed,
    )
    .await
}

/// 1 when the newest check of `feed` confirmed a run: the run's `confirmed_at` is that check's
/// time.
async fn last_check_confirmed(c: &Core, feed: &str) -> i64 {
    q_i64(
        c,
        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND confirmed_at =
             (SELECT t FROM feed_checks WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1)",
        feed,
    )
    .await
}

/// The start of `feed`'s current hold.
pub(super) async fn held_since(c: &Core, feed: &str) -> Option<String> {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT held_since FROM feed_state WHERE feed_id = ?1",
                [f],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// A download whose bytes match the newest run's blob restores that blob when its stored copy is
/// missing or damaged, and leaves a healthy copy as it is; each check is still recorded as
/// unchanged, confirms the run and adds none. A check the module answers `Unchanged` brings no
/// bytes, so it can't restore anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_matching_download_restores_a_missing_or_damaged_blob() {
    use std::os::unix::fs::MetadataExt as _;
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    let text = names("a", 50);
    *body.lock().unwrap() = text.clone();
    create_feed(&c, feed_def("rp", "exact")).await;
    first_run(&c, "rp").await;
    let run = newest_run(&c, "rp").await;
    let b3 = run["blob"].as_str().unwrap().to_string();
    let data_dir = c.state.data_dir.clone();
    let gz = picket_core::blobs::gz_path(&data_dir, &b3).unwrap();
    assert_eq!(stored_text(&c, &b3).as_deref(), Some(text.as_str()));
    assert!(!picket_core::blobs::path(&data_dir, &b3).unwrap().exists());
    let history = run_list(&c, "rp").await;

    // Healthy: the stored file is kept (no new file renamed in).
    let ino = std::fs::metadata(&gz).unwrap().ino();
    download_again(&c, "rp").await;
    assert_eq!(last_check_unchanged(&c, "rp").await, 1);
    assert_eq!(last_check_confirmed(&c, "rp").await, 1);
    assert_eq!(
        std::fs::metadata(&gz).unwrap().ino(),
        ino,
        "a healthy blob is not rewritten"
    );
    assert_eq!(stored_text(&c, &b3).as_deref(), Some(text.as_str()));

    // Missing: restored from the fresh bytes.
    std::fs::remove_file(&gz).unwrap();
    assert!(stored_text(&c, &b3).is_none());
    download_again(&c, "rp").await;
    assert_eq!(last_check_unchanged(&c, "rp").await, 1);
    assert_eq!(last_check_confirmed(&c, "rp").await, 1);
    assert_eq!(
        stored_text(&c, &b3).as_deref(),
        Some(text.as_str()),
        "a missing blob is restored"
    );

    // Damaged: replaced by the fresh bytes.
    std::fs::write(&gz, b"not gzip").unwrap();
    assert!(stored_text(&c, &b3).is_none());
    download_again(&c, "rp").await;
    assert_eq!(last_check_unchanged(&c, "rp").await, 1);
    assert_eq!(last_check_confirmed(&c, "rp").await, 1);
    assert_eq!(
        stored_text(&c, &b3).as_deref(),
        Some(text.as_str()),
        "a damaged blob is restored"
    );

    // With its last state the module answers the same bytes `Unchanged`, without them.
    std::fs::remove_file(&gz).unwrap();
    check_now(&c, "rp").await;
    assert_eq!(last_check_unchanged(&c, "rp").await, 1);
    assert!(
        stored_text(&c, &b3).is_none(),
        "an unchanged answer can't restore the blob"
    );

    // The checks added no run and changed none.
    assert_eq!(run_list(&c, "rp").await, history);
}

/// A matching download restores a held run's missing or damaged blob and leaves the hold as it
/// was: the run stays held, its window keeps its start, no run is added or changed and the
/// applied entries stay. Once `confirm_after` has passed, a matching download confirms the held
/// run, which reads the restored blob.
#[tokio::test(flavor = "multi_thread")]
async fn a_matching_download_restores_a_held_runs_blob_and_keeps_the_hold() {
    let (srv, body) = list_server().await;
    let c = core_with(Some(&srv), None).await;
    *body.lock().unwrap() = names("a", 50);
    create_feed(&c, feed_def("h", "exact")).await;
    first_run(&c, "h").await;
    let applied = open_keys(&c, "h");
    let text = names("b", 50);
    *body.lock().unwrap() = text.clone();
    check_now(&c, "h").await;
    let held = newest_run(&c, "h").await;
    assert_eq!(held["status"], "held");
    let held_id = held["id"].as_i64().unwrap();
    let b3 = held["blob"].as_str().unwrap().to_string();
    let gz = picket_core::blobs::gz_path(&c.state.data_dir, &b3).unwrap();
    let history = run_list(&c, "h").await;
    let since = held_since(&c, "h").await;
    assert!(since.is_some());

    for damaged in [false, true] {
        if damaged {
            std::fs::write(&gz, b"not gzip").unwrap();
        } else {
            std::fs::remove_file(&gz).unwrap();
        }
        assert!(stored_text(&c, &b3).is_none());
        download_again(&c, "h").await;
        assert_eq!(last_check_unchanged(&c, "h").await, 1);
        assert_eq!(
            stored_text(&c, &b3).as_deref(),
            Some(text.as_str()),
            "damaged: {damaged}"
        );
        assert_eq!(newest_run(&c, "h").await["status"], "held");
        assert_eq!(run_list(&c, "h").await, history);
        assert_eq!(held_since(&c, "h").await, since);
        assert_eq!(open_keys(&c, "h"), applied);
        assert_eq!(alert_state(&c, "feed_held:h").await.as_deref(), Some("open"));
    }

    // `confirm_after` has passed; the source still serves the held bytes: confirmed, under a
    // new id.
    age_hold(&c, "h").await;
    download_again(&c, "h").await;
    wait_until("the confirmation", || async { !c.state.feeds.is_busy("h") }).await;
    let list = run_list(&c, "h").await;
    let confirmed = list.last().unwrap().clone();
    assert_eq!(
        (confirmed.1.as_str(), confirmed.2.as_str(), confirmed.3),
        ("accepted", "download", Some(held_id)),
        "{list:?}"
    );
    assert_eq!(alert_state(&c, "feed_held:h").await.as_deref(), Some("resolved"));
    assert!(open_keys(&c, "h").iter().all(|k| k.contains("example.b")));
}
