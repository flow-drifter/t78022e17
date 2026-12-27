//! Updates that would leave a feed with more than core can hold for one feed.

use super::*;

/// `n` rules for one name.
fn at_one_name(n: usize) -> String {
    (0..n)
        .map(|i| format!("||x.example^$denyallow=a{i}.example\n"))
        .collect()
}

/// The newest run's status and gate.
async fn outcome(c: &Core, feed: &str) -> (String, String) {
    let r = newest_run(c, feed).await;
    let of = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    (of("status"), of("gate"))
}

fn is(status: &str, gate: &str) -> (String, String) {
    (status.to_string(), gate.to_string())
}

/// A download past a limit is refused with what it would have too much of, the limit and the
/// version that stays; it waits in the feed's status and isn't run again. Another feed goes on, and
/// the next good download applies.
#[tokio::test(flavor = "multi_thread")]
async fn a_download_core_cannot_hold_is_refused_and_the_next_good_one_applies() {
    let (srv, body) = list_server().await;
    let time = picket_core::clock::ManualTime::starting_at("2026-12-24T23:30:00Z".parse().unwrap());
    let c = core_with_time(Some(&srv), None, Some(time.clone())).await;
    let def = |id: &str| {
        json!({"id": id, "name": "Big", "provider": "http", "format": "adblock",
               "provider_config": {"url": format!("https://{HOST}/{id}.txt")}})
    };
    *body.lock().unwrap() = at_one_name(1_000);
    create_feed(&c, def("big")).await;
    first_run(&c, "big").await;
    assert_eq!(outcome(&c, "big").await, is("accepted", ""), "the limit itself");

    // Found unchanged the next day: it is still the version of the day it came.
    time.advance(Duration::from_secs(3600));
    check_now(&c, "big").await;
    *body.lock().unwrap() = at_one_name(1_001);
    check_now(&c, "big").await;
    let run = newest_run(&c, "big").await;
    assert_eq!(
        (&run["status"], &run["gate"], &run["gate_kind"]),
        (&json!("rejected"), &json!("too_large"), &json!("gate")),
        "{run}"
    );
    let reason = run["error"].as_str().unwrap();
    for part in [
        "1,001 rules for one name",
        "||x.example^$denyallow=a",
        "can have 1,000; this limit is fixed",
        "The version of 24 December 2026 stays in use.",
    ] {
        assert!(reason.contains(part), "{part:?} in {reason:?}");
    }
    assert_eq!(open_keys(&c, "big").len(), 1_000);
    let waits = get_json(&c, "/feeds/big/status").await["pending_update"].clone();
    assert_eq!(
        (&waits["run"], &waits["reason"], &waits["actions"]),
        (&run["id"], &run["error"], &json!(["discard", "check_now"])),
        "{waits}"
    );
    assert_eq!(alert_state(&c, "feed_held:big").await.as_deref(), Some("open"));

    // The same file again starts no run, and another feed isn't held up.
    let before = runs(&c, "big").await;
    check_now(&c, "big").await;
    assert_eq!(runs(&c, "big").await, before);
    *body.lock().unwrap() = at_one_name(999);
    create_feed(&c, def("other")).await;
    first_run(&c, "other").await;
    assert_eq!(outcome(&c, "other").await, is("accepted", ""));

    check_now(&c, "big").await;
    assert_eq!(outcome(&c, "big").await, is("accepted", ""));
    assert_eq!(open_keys(&c, "big").len(), 999);
    assert_eq!(
        alert_state(&c, "feed_held:big").await.as_deref(),
        Some("resolved")
    );
}

/// The limits hold for a manual feed too, from its first save on, and a refused file isn't run
/// again at the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_saved_file_core_cannot_hold_is_refused_once() {
    let c = core_with(None, None).await;
    create_feed(&c, json!({"id": "m", "name": "Mine", "format": "adblock"})).await;
    // Patterns of 4 KB each, near the most one may have: a little over 2,000 of them fit in 8 MiB.
    let patterns = |n: usize| -> String {
        (0..n)
            .map(|i| format!("||a{i:04}{}*.example^\n", "x".repeat(4_000)))
            .collect()
    };
    save_and_run(&c, "m", 1, patterns(2_200)).await;
    let run = newest_run(&c, "m").await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("too_large"))
    );
    let reason = run["error"].as_str().unwrap();
    assert!(
        reason.contains("bytes of patterns and regular expressions"),
        "{reason}"
    );
    assert!(reason.contains("Nothing of the update was applied."), "{reason}");
    assert!(open_keys(&c, "m").is_empty());

    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let c = common::start_core_in(dir, init, picket_core::run::StartOptions::default()).await;
    save_and_run(&c, "m", 2, patterns(1_000)).await;
    assert_eq!(outcome(&c, "m").await, is("accepted", ""), "its second run");
    assert_eq!(open_keys(&c, "m").len(), 1_000);
}

/// Runs `text`, which has too much of something, as a new manual feed's file. Returns why it was refused.
async fn refused(c: &Core, feed: &str, format: &str, text: String) -> String {
    create_feed(c, json!({"id": feed, "name": "Mine", "format": format})).await;
    save_and_run(c, feed, 1, text).await;
    let run = newest_run(c, feed).await;
    assert_eq!(
        (&run["status"], &run["gate"]),
        (&json!("rejected"), &json!("too_large"))
    );
    assert!(open_keys(c, feed).is_empty());
    run["error"].as_str().unwrap().to_string()
}

/// What a feed's rules list in their conditions counts together, for rules at one name and for patterns.
#[tokio::test(flavor = "multi_thread")]
async fn a_feeds_conditions_have_a_size_together() {
    let c = core_with(None, None).await;
    // 500 names a rule, 5 KB as they are stored: half the rules alone would pass.
    let names: Vec<String> = (0..500).map(|i| format!("a{i}.aa")).collect();
    let names = names.join("|");
    let rules = |n: usize| -> String {
        (0..n)
            .map(|i| format!("||x.example^$denyallow={names}|n{i}.aa\n||a{i}*.example^$denyallow={names}\n"))
            .collect()
    };
    let reason = refused(&c, "f", "adblock", rules(990)).await;
    assert!(reason.contains("bytes of conditions"), "{reason}");
    save_and_run(&c, "f", 2, rules(800)).await;
    assert_eq!(outcome(&c, "f").await, is("accepted", ""));
    assert_eq!(open_keys(&c, "f").len(), 1_600);
}

/// The answers of patterns count with the patterns: a build holds them together.
#[tokio::test(flavor = "multi_thread")]
async fn long_answers_of_patterns_are_refused() {
    let c = core_with(None, None).await;
    let answer = "x".repeat(60_000);
    let text = (0..150)
        .map(|i| format!("||a{i}*.example^$dnsrewrite=NOERROR;TXT;{answer}\n"))
        .collect();
    let reason = refused(&c, "f", "adblock", text).await;
    assert!(
        reason.contains("bytes of patterns and regular expressions"),
        "{reason}"
    );
}

/// One short condition on each of very many names is far from the limit: it counts by its value alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_condition_on_every_name_applies() {
    let c = core_with(None, None).await;
    create_feed(&c, json!({"id": "f", "name": "Mine", "format": "adblock"})).await;
    let text = (0..250_000)
        .map(|i| format!("||n{i}.example^$client=kids\n"))
        .collect();
    save_and_run(&c, "f", 1, text).await;
    assert_eq!(outcome(&c, "f").await, is("accepted", ""));
}

/// A file with more signatures than a feed may have is refused, though it has no DNS or address rules.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_with_too_many_signatures_is_refused() {
    let c = core_with(None, None).await;
    let max = picket_core::feeds::gates::MAX_SIGNATURES;
    let text = (0..=max)
        .map(|i| format!("alert ip any any -> any any (sid:{}; rev:1;)\n", i + 1))
        .collect();
    let reason = refused(&c, "s", "suricata", text).await;
    assert!(
        reason.contains("at least 500,001 Suricata signatures. A feed can have 500,000;"),
        "{reason}"
    );
    let stored = "SELECT count(*) FROM feed_suricata_signatures WHERE feed_id = ?1";
    assert_eq!(q_i64(&c, stored, "s").await, 0);
}

/// A feed that keeps adding is judged by what it would have after the update, not by the update alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_feed_that_keeps_adding_is_judged_by_what_it_would_have() {
    let c = core_with(None, None).await;
    create_feed(
        &c,
        json!({"id": "m", "name": "Mine", "format": "adblock", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    let part = |from: usize| -> String {
        (from..from + 600)
            .map(|i| format!("||x.example^$denyallow=a{i}.example\n"))
            .collect()
    };
    save_and_run(&c, "m", 1, part(0)).await;
    assert_eq!(outcome(&c, "m").await, is("accepted", ""));
    save_and_run(&c, "m", 2, part(600)).await;
    let run = newest_run(&c, "m").await;
    assert_eq!(run["gate"], "too_large", "{run}");
    assert!(run["error"].as_str().unwrap().contains("1,200 rules"), "{run}");
    assert_eq!(open_keys(&c, "m").len(), 600);
}
