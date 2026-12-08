//! Hostname policy edits (feeds.md §3): replays and downloads under their own policy, rejected
//! edits staying gated, reparsing the applied feed, and a reversal during a run.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn a_hostname_policy_replay_and_a_new_download_use_their_own_gates() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "fresh.com\nxn--n3h.com\n".into();
    let c = core_with(Some(&srv), None).await;
    let mut def = feed_def("policy-gates", "exact");
    def["update_gates"] =
        json!({"max_parse_error_ratio":1.0,"max_change_ratio":0.0,"min_change_allowance":0});
    create_feed(&c, def.clone()).await;
    first_run(&c, "policy-gates").await;
    def["format_options"]["strict_hostnames"] = json!(true);
    update_feed(&c, "policy-gates", def).await;
    wait_until("the settings replay", || async {
        runs(&c, "policy-gates").await == 2 && !c.state.feeds.is_busy("policy-gates")
    })
    .await;
    let replay = newest_run(&c, "policy-gates").await;
    assert_eq!(replay["kind"], "reingest");
    assert_eq!(replay["status"], "accepted");
    assert_eq!(open_keys(&c, "policy-gates"), ["dns:com.fresh"]);

    *body.lock().unwrap() = "fresh.com\nnext.com\n".into();
    check_now(&c, "policy-gates").await;
    let download = newest_run(&c, "policy-gates").await;
    assert_eq!(download["kind"], "download");
    assert_eq!(download["status"], "held");
    assert_eq!(open_keys(&c, "policy-gates"), ["dns:com.fresh"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_hostname_edit_stays_gated_through_rebuilds_and_downloads() {
    let (srv, body) = list_server().await;
    *body.lock().unwrap() = "a.com\nb.com\nc.com\nxn--n3h.com\n".into();
    let c = core_with(Some(&srv), None).await;
    let id = "aggregate-gates";
    let mut def = feed_def(id, "exact");
    def["modes"] = json!({"dns":{"mode":"aggregate"}});
    def["update_gates"] = json!({"max_parse_error_ratio":0.0, "max_change_ratio":0.0,
        "min_change_allowance":0, "reject_drop_ratio":0.75, "reject_drop_min_entries":1, "confirm_after":"1h"});
    create_feed(&c, def.clone()).await;
    first_run(&c, id).await;
    let accepted = open_keys(&c, id);
    assert_eq!(accepted.len(), 4);
    def["format_options"]["strict_hostnames"] = json!(true);
    update_feed(&c, id, def).await;
    wait_until("the rejected strict replay", || async {
        newest_run(&c, id).await["gate"] == "parse_errors" && !c.state.feeds.is_busy(id)
    })
    .await;

    let view = picket_core::feeds::testkit::view(&c.state, id).unwrap();
    for seg in &view.segs {
        std::fs::remove_file(seg.path()).unwrap();
    }
    assert!(
        c.state
            .entries
            .registry()
            .mark_damaged(view.dir, "test rejected policy during recovery")
    );
    wait_until("the rebuild", || async {
        run_list(&c, id)
            .await
            .iter()
            .any(|(_, status, kind, _)| status == "accepted" && kind == "rebuild")
    })
    .await;
    assert_eq!(open_keys(&c, id), accepted);
    wait_until("the gated retry after recovery", || async {
        let run = newest_run(&c, id).await;
        run["kind"] == "reingest" && run["gate"] == "parse_errors" && !c.state.feeds.is_busy(id)
    })
    .await;

    *body.lock().unwrap() = "a.com\nb.com\nc.com\n".into();
    check_now(&c, id).await;
    assert_eq!(newest_run(&c, id).await["status"], "held");
    age_hold(&c, id).await;
    *body.lock().unwrap() = "a.com\nb.com\n".into();
    check_now(&c, id).await;
    assert_eq!(
        newest_run(&c, id).await["status"],
        "held",
        "the new file also removed a held entry"
    );
    *body.lock().unwrap() = "a.com\n".into();
    check_now(&c, id).await;
    let rejected = newest_run(&c, id).await;
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(rejected["gate"], "drop");
    assert_eq!(open_keys(&c, id), accepted);
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_hostname_policy_reparses_the_applied_feed() {
    let c = core_with(None, None).await;
    let mut def = json!({"id":"host-policy", "name":"Host policy", "provider":"manual", "format":"plain",
        "update_gates": {"max_parse_error_ratio":1.0}});
    create_feed(&c, def.clone()).await;
    let mut text: String = (0..25).map(|i| format!("valid{i}.com\n")).collect();
    text.push_str("xn--n3h.com\nprinter.lan\n");
    save_and_run(&c, "host-policy", 1, text).await;
    let before = newest_run(&c, "host-policy").await;
    assert_eq!(before["parse"]["notices"]["UndelegatedTld"], 1);
    assert!(before["parse"]["root_snapshot"].as_str().unwrap().contains("UTC"));
    assert!(raws(&visible(&c, "host-policy").await.0).contains(&"xn--n3h.com".to_string()));
    def["format_options"] = json!({"strict_hostnames":true});
    update_feed(&c, "host-policy", def).await;
    wait_until("strict hostname re-ingest", || async {
        runs(&c, "host-policy").await == 2 && !c.state.feeds.is_busy("host-policy")
    })
    .await;
    let after = newest_run(&c, "host-policy").await;
    assert_eq!(after["parse"]["errors"], 1);
    assert_eq!(after["parse"]["error_samples"][0]["reason"], "BadName");
    let (_, export, _, _) = visible(&c, "host-policy").await;
    assert_eq!(export["feed"]["format_options"]["strict_hostnames"], true);
    let entries = raws(&export["entries"]);
    assert!(!entries.contains(&"xn--n3h.com".to_string()));
    assert!(entries.contains(&"printer.lan".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn reversing_hostname_policy_while_a_run_is_in_flight_reapplies_the_saved_policy() {
    use picket_core::scheduler::{Priority, Submitted};
    let c = core_with(None, None).await;
    let def = json!({"id":"toggle", "name":"Toggle", "provider":"manual", "format":"plain",
        "update_gates":{"max_parse_error_ratio":1.0}});
    create_feed(&c, def.clone()).await;
    let mut text = names("valid", 25);
    text.push_str("xn--n3h.com\n");
    save_and_run(&c, "toggle", 1, text).await;

    // A higher-priority job between ingest steps lets us reverse the setting after the
    // re-ingest has read its parameters and before it can publish any rules.
    let (started, paused) = tokio::sync::oneshot::channel();
    let (resume, resumed) = tokio::sync::oneshot::channel();
    let lane = &c.state.scheduler.heavy;
    let pause = Mutex::new(Some((lane.clone(), started, resumed)));
    lane.observe(Arc::new(move |r| {
        if r.kind == "feed_reingest"
            && r.target == "toggle"
            && r.outcome.is_none()
            && let Some((lane, started, resumed)) = pause.lock().unwrap().take()
        {
            assert_eq!(
                lane.submit_fn("pause", "toggle", Priority::P0, move || async move {
                    started.send(()).unwrap();
                    resumed.await?;
                    Ok(())
                }),
                Submitted::Queued
            );
        }
    }));
    let mut strict = def.clone();
    strict["format_options"] = json!({"strict_hostnames":true});
    update_feed(&c, "toggle", strict).await;
    tokio::time::timeout(Duration::from_secs(60), paused)
        .await
        .expect("the strict run paused after setup")
        .unwrap();
    update_feed(&c, "toggle", def).await;
    let generation = *c.state.config.subscribe().borrow();
    wait_until("the feed edit", || async {
        c.state.feeds.config_seen().get() >= generation
    })
    .await;
    resume.send(()).unwrap();

    wait_until("the compatible policy to be applied again", || async {
        runs(&c, "toggle").await == 3 && !c.state.feeds.is_busy("toggle")
    })
    .await;
    let strict_runs = q_i64(
        &c,
        "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'
         AND json_extract(params_json, '$.strict_hostnames') = 1",
        "toggle",
    )
    .await;
    assert_eq!(strict_runs, 1);
    assert!(raws(&visible(&c, "toggle").await.0).contains(&"xn--n3h.com".to_owned()));
}
