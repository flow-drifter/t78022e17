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

/// What a feed's rules list in their conditions counts together, for names and for patterns.
#[tokio::test(flavor = "multi_thread")]
async fn a_feeds_conditions_have_a_size_together() {
    let c = core_with(None, None).await;
    // 500 names a rule, 5 KB as they are stored: half the rules alone would pass.
    let names: Vec<String> = (0..500).map(|i| format!("a{i}.aa")).collect();
    let names = names.join("|");
    let rules = |n: usize| -> String {
        (0..n)
            .map(|i| {
                format!(
                    "||n{i}.example^$denyallow={names}|n{i}.aa\n||{i:05}-shop*.example^$denyallow={names}\n"
                )
            })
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

/// One short condition on each of very many names is within the limit: each counts 8 bytes.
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

/// What makes each lookup slow is limited too: `refused` is one rule more than `accepted` has room for.
async fn one_more_is_refused(c: &Core, feed: &str, accepted: String, one: &str, says: &str) {
    let reason = refused(c, feed, "adblock", format!("{accepted}{one}\n")).await;
    assert!(reason.contains(says), "{feed}: {reason}");
    let rules = accepted.lines().count();
    save_and_run(c, feed, 2, accepted).await;
    assert_eq!(outcome(c, feed).await, is("accepted", ""), "{feed}");
    assert_eq!(open_keys(c, feed).len(), rules, "{feed}");
}

/// The names, record types, clients and tags that the rules for one name list, together.
#[tokio::test(flavor = "multi_thread")]
async fn the_conditions_at_one_name_are_limited() {
    let c = core_with(None, None).await;
    // Ten rules of 1,000 values each: 996 names, two types, a client and a tag.
    let rule = |i: usize| {
        let names: Vec<String> = (0..996).map(|n| format!("n{n}.r{i}.example")).collect();
        let names = names.join("|");
        format!("||x.example^$denyallow={names},dnstype=A|AAAA,client=192.0.2.1,ctag=device_pc\n")
    };
    let mut full: String = (0..10).map(rule).collect();
    // Another name has its own.
    full.push_str("||y.example^$dnstype=A\n||y.example^$dnstype=TXT\n");
    let says = "10,001 names, record types, clients and tags in the conditions of rules for one name";
    one_more_is_refused(&c, "v", full, "||x.example^$dnstype=MX", says).await;

    // Patterns that every name runs have theirs together.
    let rule = |i: usize| {
        let names: Vec<String> = (0..1_000).map(|n| format!("n{n}.example")).collect();
        format!("/[^{i}]/$denyallow={}\n", names.join("|"))
    };
    let full: String = (0..10).map(rule).collect();
    one_more_is_refused(&c, "p", full, "||a*b*c^$dnstype=MX", says).await;
}

/// Rules that differ only in a condition each take a copy of the conditions of every `$badfilter` rule for them. A
/// list that takes back conditional rules of its own, one by one, stays far away from the limit.
#[tokio::test(flavor = "multi_thread")]
async fn copied_badfilter_conditions_are_limited() {
    let c = core_with(None, None).await;
    // 249 rules and one that may be plain, with 50 of weight 2 each: 25,000.
    let targets = (0..249).map(|i| format!("||x.example^$denyallow=a{i}.example\n"));
    let cancels = (0..50).map(|i| format!("||x.example^$badfilter,denyallow=b{i}.example\n"));
    let full: String = targets.chain(cancels).collect();
    let says = "conditions that $badfilter rules can add to other rules, such as \"||x.example^$badfilter,";
    let one = "||other.example^$badfilter,dnstype=A";
    one_more_is_refused(&c, "copies", full, one, says).await;

    let honest: String = (0..1_000)
        .map(|i| {
            format!(
                "||n{i}.example^$dnstype=A|AAAA\n||n{i}.example^$denyallow=ok.n{i}.example\n\
                 ||n{i}.example^$badfilter,dnstype=A\n"
            )
        })
        .collect();
    create_feed(&c, json!({"id": "own", "name": "Mine", "format": "adblock"})).await;
    save_and_run(&c, "own", 1, honest).await;
    assert_eq!(outcome(&c, "own").await, is("accepted", ""));
}

/// A build reads the patterns of all its feeds at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_feeds_patterns_have_a_number() {
    let c = core_with(None, None).await;
    // Exceptions without an answer act through the blocks of their feed.
    let excused: String = (0..500).map(|i| format!("@@||ok{i}*.example^\n")).collect();
    let patterns = |n: usize| -> String { (0..n).map(|i| format!("||{i:06}*.example^\n")).collect() };
    let cancels = "||000001*.example^$badfilter";
    let says =
        "100,001 rules with wildcards, regular expressions or parts of names. A feed can have 100,000;";
    one_more_is_refused(&c, "p", patterns(100_000) + &excused, cancels, says).await;
}

/// Exceptions with `$dnsrewrite` for patterns that most names are compared with, or whose texts start alike.
#[tokio::test(flavor = "multi_thread")]
async fn exceptions_that_lookups_run_are_limited() {
    let c = core_with(None, None).await;
    let letter = |i: usize| char::from(b'a' + u8::try_from(i % 26).unwrap());
    // Half of them cancel another rule too, and are run like the others.
    let general = |i: usize| {
        let cancels = ["", "badfilter,"][i % 2];
        let text = format!("{}*{}*{}", letter(i), letter(i / 26), letter(i / 676));
        format!("@@||{text}^${cancels}dnsrewrite=NXDOMAIN;;\n")
    };
    let general: String = (0..1_000).map(general).collect();
    let says =
        "1,001 exceptions with $dnsrewrite so general that nearly every name has to be compared with them";
    one_more_is_refused(&c, "general", general.clone(), "@@||www.*z^$dnsrewrite", says).await;

    // Those for one IPv6 address are all run for an answer with it. Another address has its own.
    let alike = |from: &str| -> String {
        (0..1_000)
            .map(|i| format!("@@||{from}*{i:04}^$dnsrewrite\n"))
            .collect()
    };
    let both = alike("2001:db8::1") + "@@||2001:db8::2*1^$dnsrewrite\n";
    let says =
        "1,001 exceptions with $dnsrewrite for patterns whose longest texts start alike, such as \"@@||2001:";
    one_more_is_refused(&c, "address", both.clone(), "@@||2001:db8::1*x^$dnsrewrite", says).await;

    // Each group has its own number.
    create_feed(&c, json!({"id": "all", "name": "Mine", "format": "adblock"})).await;
    save_and_run(&c, "all", 1, general + &both + &alike("cdn-a")).await;
    assert_eq!(outcome(&c, "all").await, is("accepted", ""));
}

/// A list made from others can have any number of exceptions, however they are written. Many of these are kept as
/// patterns that start alike.
#[tokio::test(flavor = "multi_thread")]
async fn other_exceptions_are_not_limited() {
    let c = core_with(None, None).await;
    let kinds: [fn(usize) -> String; 14] = [
        |i| format!("@@www.n{i}.example"),
        |i| format!("@@||*.xn--n{i}.example^"),
        |i| format!("@@104.16.{}.{}", i / 250, i % 250),
        |i| format!("@@||104.17.{}.{}^", i / 250, i % 250),
        |i| format!("@@||2001:db8::{i:x}^"),
        |i| format!("@@2001:db8:1::{i:x}"),
        |i| format!("@@||www.a{i}.example^"),
        |i| format!("@@||www.b{i}.example^$important"),
        |i| format!("@@||www.c{i}.example^$client=192.0.2.1"),
        |i| format!("@@||www.d{i}.example^$dnstype=A"),
        |i| format!("@@||WWW.E{i}.EXAMPLE^"),
        |i| format!("@@||www.b\u{fc}cher{i}.example^"),
        |i| format!("@@||www.f{i}.example.^"),
        |i| format!("@@||www.*g{i}.example^"),
    ];
    let list: String = kinds
        .iter()
        .flat_map(|kind| (0..2_000).map(move |i| kind(i) + "\n"))
        .collect();
    create_feed(&c, json!({"id": "m", "name": "Mine", "format": "adblock"})).await;
    save_and_run(&c, "m", 1, list).await;
    assert_eq!(outcome(&c, "m").await, is("accepted", ""));
    // Some of them are browser rules too.
    let keys = open_keys(&c, "m");
    let in_dns = keys.iter().filter(|k| !k.starts_with("browser:")).count();
    assert_eq!(in_dns, kinds.len() * 2_000);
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
