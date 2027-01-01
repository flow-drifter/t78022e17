//! Progress through the logs across restarts and failures (README §2 Restarts, Bounded,
//! Compatibility; build-and-test.md §5 "a restart mid-batch loses nothing and duplicates
//! nothing"; core.md §6 attribution, retro-match and trial bundles; storage.md §5 partitions of
//! older log schemas).
//!
//! Stops are made with the analysis's fail points, which cut a pass off where a crash would.

use crate::common;

use common::bundles::{build, get, manual_feed, put_entity, save};
use common::logs::{Setup, answer_record, error_wire, ts};
use jiff::Timestamp;
use picket_core::logs::analysis::{self, FailPoint};
use picket_core::logs::partition::{hour_key, hour_start, partition_file_name};
use serde_json::{Value, json};

/// The log schema of release N−1 (log schema version 2), as it created partitions.
const LOG_SCHEMA_V2: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    version_set INTEGER,
    listener TEXT,
    proto TEXT,
    client_ip TEXT,
    device TEXT,
    profile TEXT,
    qname TEXT,
    qtype TEXT,
    rcode TEXT,
    decision TEXT,
    step INTEGER,
    bundle TEXT,
    rule_key TEXT,
    match_kind TEXT,
    stage TEXT,
    block_id TEXT,
    answers_json TEXT,
    targets_json TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    response BLOB,
    tc INTEGER NOT NULL DEFAULT 0,
    answer_id TEXT,
    received_at TEXT,
    age_s INTEGER,
    answer_missing INTEGER NOT NULL DEFAULT 0,
    wire_check TEXT,
    trial_check TEXT,
    client_do INTEGER,
    cname_json TEXT,
    lookups_json TEXT,
    cold_unchecked_json TEXT,
    upstream_json TEXT,
    fw_json TEXT,
    timings_json TEXT,
    reason_json TEXT,
    edns_json TEXT,
    PRIMARY KEY (edge_id, boot, seq)
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_qname ON events(qname);
CREATE INDEX IF NOT EXISTS events_client_ip ON events(client_ip);
CREATE INDEX IF NOT EXISTS events_device ON events(device);
CREATE INDEX IF NOT EXISTS events_decision ON events(decision);

CREATE TABLE IF NOT EXISTS answers (
    id TEXT PRIMARY KEY,
    wire BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS answered_names (
    qname TEXT NOT NULL,
    profile TEXT NOT NULL,
    PRIMARY KEY (qname, profile)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS answered_ips (
    ip TEXT NOT NULL,
    profile TEXT NOT NULL,
    PRIMARY KEY (ip, profile)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS attribution (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    matches_json TEXT,
    status TEXT NOT NULL,
    PRIMARY KEY (edge_id, boot, seq)
);

CREATE TABLE IF NOT EXISTS would_blocks (
    edge_id TEXT NOT NULL,
    boot TEXT NOT NULL,
    seq INTEGER NOT NULL,
    bundle_id TEXT NOT NULL,
    head_id TEXT NOT NULL,
    key TEXT,
    stage TEXT,
    matches_json TEXT,
    status TEXT,
    PRIMARY KEY (edge_id, boot, seq, bundle_id)
);
CREATE INDEX IF NOT EXISTS would_blocks_bundle ON would_blocks(bundle_id);

CREATE TABLE IF NOT EXISTS version_sets (
    id INTEGER PRIMARY KEY,
    blake3 TEXT NOT NULL UNIQUE,
    versions_json TEXT NOT NULL
);
"#;

async fn outbox_rows(s: &Setup) -> i64 {
    s.scalar_core::<i64>("SELECT count(*) FROM metric_outbox").await
}

/// The analysis counts each stored record once, by transport and at its own time: not one kept only
/// for a trial by transport, and a batch sent again not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_stored_record_counts_once() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let now = time.now() - jiff::SignedDuration::from_mins(5);
    let batch: Vec<Value> = [("udp", 0), ("tcp", 0), ("dot", 60), ("doh", 60), ("udp", 60)]
        .into_iter()
        .zip(1..)
        .map(|((proto, later), seq)| {
            let at = now + jiff::SignedDuration::from_secs(later);
            let mut r = s.q("b-n", seq, at, "a.example", "allow", Value::Null);
            r["proto"] = json!(proto);
            if seq == 5 {
                r["trial_only"] = json!(true);
                r["trials"] =
                    json!([{"bundle": "trial-b", "head": s.b1, "stage": "query", "key": "a.example"}]);
            }
            r
        })
        .collect();
    for _ in 0..2 {
        s.post(batch.clone()).await;
        s.drain().await;
        assert_eq!(s.metric_total("log_records", &s.edge.id).await, 5.0);
        for (transport, n) in [("dns", 2.0), ("dot", 1.0), ("doh", 1.0)] {
            let label = format!("\"transport\":\"{transport}\"");
            assert_eq!(
                s.metric_total("queries_by_transport", &label).await,
                n,
                "{transport}"
            );
        }
    }
    let bins = "SELECT count(DISTINCT p.ts) FROM points p JOIN series s ON s.id = p.series_id
                WHERE s.name = 'queries_by_transport'";
    let bins: i64 =
        s.c.state
            .metrics_db
            .read(move |c| Ok::<_, anyhow::Error>(c.query_row(bins, [], |r| r.get(0))?))
            .await
            .unwrap();
    assert_eq!(bins, 2, "at the queries' times, not the batch's");
}

/// A stop at each point of a batch (before its core.db effects, after them, and between the
/// metrics.db commit and core's note of it): every alert raise and metric increment counts
/// exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_mid_batch_repeats_and_loses_nothing() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![
        s.block("b-1", 1, now, "ads.example", "ads.example"),
        s.block("b-1", 2, now, "x.ads.example", "ads.example"),
    ])
    .await;
    let key = picket_core::alerts::category_blocked_key("tablet", "ads.example");
    let an = &s.c.state.analysis;

    // Cut off after the partition's results, before the effects: nothing counted yet.
    an.fail_at(FailPoint::AnalysisBeforeEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert!(s.alert(&key).await.is_none());
    assert_eq!(s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await, 0.0);
    assert_eq!(
        s.part::<i64>(now, "SELECT count(*) FROM attribution"),
        2,
        "the results are in (idempotent)"
    );

    // Cut off after the effects committed, before the metrics moved: the repeat finds the
    // batch done; the queued increments move once.
    an.fail_at(FailPoint::AnalysisAfterEffects);
    assert!(analysis::drain(&s.c.state).await.is_err());
    assert_eq!(s.alert(&key).await.unwrap()["count"], 2);
    assert!(outbox_rows(&s).await >= 1, "the increments wait in the outbox");

    // Cut off between metrics.db's commit and core's note of it.
    an.fail_at(FailPoint::OutboxAfterMetrics);
    assert!(analysis::drain(&s.c.state).await.is_err());
    let after_metrics = s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await;
    assert_eq!(after_metrics, 2.0, "one f-sec hit per record");
    assert_eq!(s.metric_total("log_records", "").await, 2.0);

    // The next pass: nothing repeated.
    assert_eq!(analysis::drain(&s.c.state).await.unwrap(), 0);
    assert_eq!(s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await, 2.0);
    assert_eq!(s.metric_total("log_records", "").await, 2.0);
    assert_eq!(s.alert(&key).await.unwrap()["count"], 2);
    // The moved rows go with the next batch's commit, which queues one row of its own.
    s.post(vec![s.block("b-1", 3, now, "ads.example", "ads.example")])
        .await;
    assert_eq!(analysis::drain(&s.c.state).await.unwrap(), 1);
    assert_eq!(s.metric_total("feed_hits", "\"feed\":\"f-sec\"").await, 3.0);
    assert_eq!(outbox_rows(&s).await, 1);
    // An idle core clears what is left.
    picket_core::metrics::outbox::clear_moved(&s.c.state)
        .await
        .unwrap();
    assert_eq!(outbox_rows(&s).await, 0);
    assert_eq!(s.part::<i64>(now, "SELECT count(*) FROM attribution"), 3);
}

/// Core knows at start which outbox rows it had moved before it stopped, however long ago: they are
/// neither moved again nor counted as dropped, and they go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moved_metrics_are_left_alone_by_a_later_start() {
    let s = Setup::new(None).await;
    // flaky-ok: one read, for a record inside the retention window.
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    s.post(vec![s.block("b-1", 1, now, "ads.example", "ads.example")])
        .await;
    s.drain().await;
    let last = s.scalar_core::<i64>("SELECT max(id) FROM metric_outbox").await;
    s.c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    crate::common::snapshot_dir(s.c.dir.path(), dir.path());
    rusqlite::Connection::open(dir.path().join("core.db"))
        .unwrap()
        .execute("UPDATE metric_outbox SET queued_at = 1", [])
        .unwrap();
    let c = crate::common::start_core_in_unsettled(dir, s.c.init.clone(), Default::default()).await;
    assert!(
        c.state.metrics.outbox.get() >= last,
        "known before anything is queued"
    );
    let rows = |sql: &'static str| {
        let st = c.state.clone();
        async move {
            st.db
                .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap()
        }
    };
    common::wait::poll("the moved rows to go", || async {
        rows("SELECT count(*) FROM metric_outbox WHERE queued_at = 1").await == 0
    })
    .await;
    picket_core::metrics::outbox::flush(&c.state).await.unwrap();
    let total = |name: &'static str| {
        let st = c.state.clone();
        async move {
            st.metrics_db
                .read(move |db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT coalesce(sum(p.value), 0) FROM points p JOIN series s ON s.id = p.series_id
                         WHERE s.name = ?1",
                        [name],
                        |r| r.get::<_, f64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(total("analysis_skipped").await, 0.0);
    assert_eq!(total("feed_hits").await, s.metric_total("feed_hits", "").await);
}

/// Retro-match in small steps (durable cursors, bounded pages): a stop before a step's
/// effects loses no `category_answered` raise or `retro_hits` increment and repeats none; the
/// step's matches raise their key once with their count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_steps_survive_a_stop_and_count_once() {
    let s = Setup::new(None).await;
    s.c.state.analysis.set_retro_steps(2, 2);
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let mut via_target = s.q("b-r", 3, then, "front.example", "allow", Value::Null);
    via_target["cname"] = json!(["edge.later.example"]);
    s.post(vec![
        s.q("b-r", 1, then, "later.example", "allow", Value::Null),
        s.q("b-r", 2, then, "a.later.example", "allow", Value::Null),
        via_target,
        s.q("b-r", 4, then, "b.later.example", "allow", Value::Null),
        s.q("b-r", 5, then, "other.example", "allow", Value::Null),
        s.q("b-r", 6, then, "c.later.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    // The hour closes in pages of two.
    analysis::drain_retro(&s.c.state).await.unwrap();
    let hk = hour_key(&then);
    assert_eq!(
        s.scalar_core::<i64>(&format!("SELECT closed FROM retro_progress WHERE hour = '{hk}'"))
            .await,
        1
    );
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||later.example^\n",
    )
    .await;
    // A stop just before the first step whose matches would commit.
    s.c.state.analysis.fail_at(FailPoint::RetroBeforeEffects);
    let mut stopped = 0;
    let mut hits = 0;
    for _ in 0..4 {
        match analysis::drain_retro(&s.c.state).await {
            Ok(n) => {
                hits += n;
                break;
            }
            Err(_) => stopped += 1,
        }
    }
    assert_eq!(stopped, 1);
    assert_eq!(
        hits, 5,
        "every record under later.example, the CNAME front included"
    );
    let key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        Some((&s.edge.id, "tablet")),
        "later.example",
    );
    let a = s.alert(&key).await.expect("category_answered");
    assert_eq!(a["count"], 5);
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 5.0);
    // The steps' raises were grouped: fewer history rows than matches.
    let raises: i64 = s
        .scalar_core(&format!(
            "SELECT count(*) FROM alert_history WHERE alert_id = {}",
            a["id"]
        ))
        .await;
    assert!(raises < 5, "{raises} raises for 5 matches");
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 0);
    assert_eq!(s.alert(&key).await.unwrap()["count"], 5);
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM retro_values").await,
        0,
        "the run's hit values go when it is done"
    );
}

/// A conditional pattern (`$dnstype=A`) added by a feed run counts for the records whose type
/// it matches, evaluated for each record (core.md §6 retro-match: "whose `$client`, `$ctag` or
/// `$dnstype`, if any, matches the record").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_evaluates_conditional_patterns_per_record() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let mut aaaa = s.q("b-c", 2, then, "cond2.example", "allow", Value::Null);
    aaaa["qtype"] = json!("AAAA");
    s.post(vec![
        s.q("b-c", 1, then, "cond1.example", "allow", Value::Null),
        aaaa,
    ])
    .await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||cond*.example^$dnstype=A\n",
    )
    .await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(hits, 1, "the A query only");
    let key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        Some((&s.edge.id, "tablet")),
        "cond1.example",
    );
    assert!(s.alert(&key).await.is_some());
}

/// A retro-matched address is checked with the type of the record that carried it: an AAAA
/// answer holding an IPv4-mapped address, which the edge logs as IPv4, is AAAA, so a
/// `$dnstype=A` rule added by a feed run counts only for the A answer (#1594).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_checks_answer_addresses_with_their_record_type() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let mut a = s.q("b-t", 1, then, "typed-a.example", "allow", Value::Null);
    a["answers"] = json!(["198.51.100.8"]);
    let mut mapped = s.q("b-t", 2, then, "typed-aaaa.example", "allow", Value::Null);
    mapped["qtype"] = json!("AAAA");
    mapped["answers"] = json!(["198.51.100.8"]);
    s.post(vec![a, mapped]).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||198.51.100.8^$dnstype=A\n",
    )
    .await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(hits, 1, "the A answer only");
    let key = picket_core::alerts::category_answered_key(
        picket_core::alerts::AnsweredBy::Feed("f-sec"),
        Some((&s.edge.id, "tablet")),
        "typed-a.example",
    );
    assert!(s.alert(&key).await.is_some());
}

/// An answer of `0.0.0.0` or `::` that a feed lists later raises no alert: the upstream blocked the
/// name. A loopback or private address does, and so does the address the profile's own blocked replies
/// give, but the evidence of an alert goes by the address only if it is a server's: the device's other
/// queries have the same loopback or block address in their answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_address_that_is_no_server_brings_no_unrelated_evidence() {
    let s = Setup::new(None).await;
    let profile = json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
                         "block_response": {"type": "custom_ip", "ipv4": "198.51.100.50",
                                            "ipv6": "::ffff:198.51.100.51"}});
    common::bundles::put_entity(&s.c, "profiles", "p1", profile).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let cases = [
        ("null", "A", "0.0.0.0", None),
        ("null6", "AAAA", "::", None),
        ("loopback", "A", "127.0.0.1", Some(json!(null))),
        ("page", "A", "198.51.100.50", Some(json!(null))),
        ("page6", "AAAA", "::ffff:198.51.100.51", Some(json!(null))),
        ("private", "A", "10.9.9.9", Some(json!(["10.9.9.9"]))),
    ];
    let mut lines = Vec::new();
    for (seq, (name, qtype, answer, _)) in (1..).zip(&cases) {
        let mut r = s.q(
            "b-null",
            seq,
            then,
            &format!("{name}.example"),
            "allow",
            Value::Null,
        );
        r["qtype"] = json!(qtype);
        r["answers"] = json!([answer]);
        lines.push(r);
    }
    s.post(lines).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n\
         0.0.0.0/8\n::/128\n127.0.0.0/8\n10.0.0.0/8\n198.51.100.50/31\n",
    )
    .await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(hits, 6, "each counts as a match");
    for (name, _, _, ips) in cases {
        let key = picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((&s.edge.id, "tablet")),
            &format!("{name}.example"),
        );
        let alert = s.alert(&key).await;
        assert_eq!(alert.is_some(), ips.is_some(), "{name}");
        if let (Some(alert), Some(ips)) = (alert, ips) {
            let sql = format!(
                "SELECT rule_json FROM alert_evidence_rules WHERE alert_id = {}",
                alert["id"]
            );
            let rule: Value = serde_json::from_str(&s.scalar_core::<String>(&sql).await).unwrap();
            assert_eq!(rule["ips"], ips, "{name}: {rule}");
        }
    }
}

/// A name listed later raises no alert when the upstream had blocked it for the device: it answered A
/// and AAAA with `0.0.0.0` and `::`, and other types with nothing or a refusal. One real address, in
/// either family, is enough for the alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_name_its_upstream_blocked_raises_no_alert() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let then = time.now() - jiff::SignedDuration::from_mins(150);
    let mut seq = 0;
    let mut answer = |name: &str, qtype: &str, rcode: &str, answers: Value| {
        seq += 1;
        let mut r = s.q(
            "b-up",
            seq,
            then,
            &format!("{name}.example"),
            "allow",
            Value::Null,
        );
        r["qtype"] = json!(qtype);
        r["rcode"] = json!(rcode);
        r["answers"] = answers;
        r
    };
    let mut alias = answer("alias", "A", "NOERROR", json!(["0.0.0.0"]));
    alias["cname"] = json!(["blocked.example"]);
    let mut lines = vec![
        answer("blocked", "A", "NOERROR", json!(["0.0.0.0"])),
        answer("blocked", "AAAA", "NOERROR", json!(["::"])),
        answer("blocked", "HTTPS", "REFUSED", json!([])),
        answer("blocked", "HTTPS", "NOERROR", json!([])),
        answer("blocked", "TXT", "REFUSED", json!([])),
        alias,
        answer("reached", "A", "NOERROR", json!(["0.0.0.0"])),
        answer("reached", "AAAA", "NOERROR", json!(["2001:db8::7"])),
        answer("reached", "HTTPS", "NOERROR", json!([])),
        answer("text", "TXT", "NOERROR", json!([])),
        answer("missing", "HTTPS", "NXDOMAIN", json!([])),
    ];
    // A denial by which the upstream says that it blocked the name.
    let mut denied = answer("denied", "A", "NXDOMAIN", json!([]));
    let (id, reply) = answer_record(
        "b-up",
        1_000,
        then,
        &error_wire("denied.example", 3, &[(17, b"")]),
    );
    denied["answer_id"] = json!(id);
    denied["received_at"] = json!(ts(then));
    denied["age_s"] = json!(0);
    lines.extend([reply, denied]);
    s.post(lines).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n\
         ||blocked.example^\n||reached.example^\n||text.example^\n||missing.example^\n\
         ||denied.example^\n",
    )
    .await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(hits, 12, "each counts as a match");
    for (name, count) in [
        ("blocked", None),
        ("reached", Some(1)),
        ("text", Some(1)),
        ("missing", Some(1)),
        ("denied", None),
    ] {
        let key = picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((&s.edge.id, "tablet")),
            &format!("{name}.example"),
        );
        let alert = s.alert(&key).await;
        assert_eq!(
            alert.map(|a| a["count"].clone()),
            count.map(|n| json!(n)),
            "{name}"
        );
    }
}

/// Retro-match checks a name that is both a CNAME chain name and an HTTPS/SVCB target with each
/// stage's record type, and counts an added entry once per value: a rule for any type matches such
/// a name at both stages but counts once, two names under one rule count twice, and an address
/// hint given in both families counts once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_checks_names_at_each_stage_and_counts_them_once() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    let mut lines = Vec::new();
    let mut rules = String::from(
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||198.51.100.9^\n",
    );
    // Each case's names are under a registrable domain of its own, so its alert counts its hits
    // alone (an address's alert is for the query name).
    let mut want: Vec<(String, Option<i64>)> = Vec::new();
    for (base, label, qtype) in [(0, "https", "HTTPS"), (10, "svcb", "SVCB")] {
        let domain = |case: &str| format!("{case}-{label}.example");
        let mut add = |seq: u64, qname: &str, chain: &str, target: &str, answers: Value| {
            let mut r = s.q("b-m", base + seq, then, qname, "allow", Value::Null);
            r["qtype"] = json!(qtype);
            r["cname"] = json!([chain]);
            r["targets"] = json!([target]);
            r["answers"] = answers;
            lines.push(r);
        };
        let [q, svc, chain, any, many, hint, other] =
            ["q", "svc", "chain", "any", "many", "hint", "other"].map(domain);
        add(1, &q, &svc, &svc, json!([]));
        add(2, &q, &chain, &chain, json!([]));
        add(3, &q, &any, &any, json!([]));
        add(4, &q, &format!("one.{many}"), &format!("two.{many}"), json!([]));
        add(5, &hint, &q, &q, json!(["198.51.100.9", "::ffff:198.51.100.9"]));
        // No rule for the type the name is checked with at either stage.
        add(6, &q, &other, &other, json!([]));
        rules.push_str(&format!(
            "||{svc}^$dnstype={qtype}\n||{chain}^$dnstype=CNAME\n||{any}^\n||{many}^\n||{other}^$dnstype=A\n"
        ));
        want.extend([
            (svc, Some(1)),
            (chain, Some(1)),
            (any, Some(1)),
            (many, Some(2)),
            (hint, Some(1)),
            (other, None),
        ]);
    }
    s.post(lines).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(&s.c, "f-sec", &rules).await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    let mut got = Vec::new();
    for (domain, _) in &want {
        let key = picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((&s.edge.id, "tablet")),
            domain,
        );
        let count = s.alert(&key).await.and_then(|a| a["count"].as_i64());
        got.push((domain.clone(), count));
    }
    assert_eq!(got, want);
    assert_eq!(hits, 12);
    assert_eq!(s.metric_total("retro_hits", "\"feed\":\"f-sec\"").await, 12.0);
}

/// The alert a retro-match raises names the stage its record's value matched at, so a hint, a
/// target that reads like an address and an ordinary address are told apart: each with the rule
/// and the value of the same match, the earliest record's when an alert has several.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retro_match_alerts_name_the_matched_stage() {
    let s = Setup::new(None).await;
    // In the middle of an hour that has closed, so every record is of the same hour.
    let then = hour_start(&(Timestamp::now() - jiff::SignedDuration::from_mins(150)))
        + jiff::SignedDuration::from_mins(30);
    let mut lines = Vec::new();
    let mut add = |seq: u64, qname: &str, qtype: &str, answers: &[&str], target: Option<&str>| {
        // Later records first: the earliest of an alert's matches is the one it shows.
        let at = then - jiff::SignedDuration::from_millis(seq.cast_signed());
        let mut r = s.q("b-g", seq, at, qname, "allow", Value::Null);
        r["qtype"] = json!(qtype);
        r["answers"] = json!(answers);
        r["targets"] = target.into_iter().collect();
        lines.push(r);
    };
    add(1, "plain.example", "A", &["198.51.100.20"], None);
    add(2, "mapped.example", "AAAA", &["198.51.100.21"], None);
    add(3, "hint-https.example", "HTTPS", &["198.51.100.22"], None);
    add(4, "hint-svcb.example", "SVCB", &["198.51.100.22"], None);
    // One rule matches the hint and the target: two values, so two matches, of an alert each.
    add(5, "both-https.example", "HTTPS", &["10.9.8.7"], Some("10.9.8.7"));
    add(6, "both-svcb.example", "SVCB", &["10.9.8.6"], Some("10.9.8.6"));
    // One alert for the domain: first the name asked for, then, earlier, a target.
    add(7, "www.later.example", "A", &[], None);
    add(8, "front.example", "HTTPS", &[], Some("svc.later.example"));
    // A query for a name that reads like an address.
    add(9, "10.9.8.5", "A", &[], None);
    s.post(lines).await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    // Each alert: the type its value is checked with, its domain, then the name asked for, the
    // stage, the value and the rule shown.
    let want = r"
        A      plain.example       plain.example       answer_ip  198.51.100.20      ||198.51.100.20^
        AAAA   mapped.example      mapped.example      answer_ip  198.51.100.21      ||198.51.100.21^$dnstype=AAAA
        HTTPS  hint-https.example  hint-https.example  svcb_hint  198.51.100.22      ||198.51.100.22^$dnstype=HTTPS|SVCB
        SVCB   hint-svcb.example   hint-svcb.example   svcb_hint  198.51.100.22      ||198.51.100.22^$dnstype=HTTPS|SVCB
        HTTPS  both-https.example  both-https.example  svcb_hint  10.9.8.7           /^10\.9\.8\.[567]$/
        HTTPS  10.9.8.7            both-https.example  svcb       10.9.8.7           /^10\.9\.8\.[567]$/
        SVCB   both-svcb.example   both-svcb.example   svcb_hint  10.9.8.6           /^10\.9\.8\.[567]$/
        SVCB   10.9.8.6            both-svcb.example   svcb       10.9.8.6           /^10\.9\.8\.[567]$/
        A      10.9.8.5            10.9.8.5            query      10.9.8.5           /^10\.9\.8\.[567]$/
        HTTPS  later.example       front.example       svcb       svc.later.example  ||svc.later.example^$dnstype=HTTPS
    ";
    let want: Vec<Vec<&str>> = want
        .lines()
        .map(|l| l.split_whitespace().collect())
        .filter(|l: &Vec<_>| !l.is_empty())
        .collect();
    let mut rules = vec![
        "||ads.example^",
        "||tracker.example^",
        "||tracker.example^$badfilter",
        "||198.51.100.7^",
    ];
    rules.push("||www.later.example^");
    rules.extend(want.iter().map(|w| w[5]));
    rules.dedup();
    save(&s.c, "f-sec", &format!("{}\n", rules.join("\n"))).await;
    let hits = analysis::drain_retro(&s.c.state).await.unwrap();
    assert_eq!(hits, 11, "both matches of later.example, one of each other alert");
    for w in want {
        let key = picket_core::alerts::category_answered_key(
            picket_core::alerts::AnsweredBy::Feed("f-sec"),
            Some((&s.edge.id, "tablet")),
            w[1],
        );
        let a = s.alert(&key).await.expect(w[1]);
        let got = ["domain", "name", "stage", "value", "rule"].map(|k| a["details"][k].as_str());
        assert_eq!(
            got.to_vec(),
            w[1..].iter().copied().map(Some).collect::<Vec<_>>(),
            "{a}"
        );
        // Explain, asked as the stage says, finds the match again.
        let kind = match w[3] {
            "answer_ip" | "svcb_hint" => "address",
            _ => "name",
        };
        let path = format!(
            "/bundles/b1/explain?name={}&qtype={}&value_type={kind}",
            w[4], w[0]
        );
        let (status, explained) = get(&s.c, &path).await;
        assert_eq!(
            (status.as_u16(), &explained["outcome"]),
            (200, &json!("block")),
            "{path}: {explained}"
        );
    }
}

/// Partitions an older release created (log schema 2, without this release's columns) are
/// analysed and retro-matched like new ones, including records appended to them after the
/// upgrade (README §2 Compatibility; storage.md §5: partitions are never migrated).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn older_partitions_are_analysed_and_retro_matched() {
    let s = Setup::new(None).await;
    let then = Timestamp::now() - jiff::SignedDuration::from_mins(150);
    // N−1 made the hour's partition.
    let dir = s.c.dir.path().join("logs");
    std::fs::create_dir_all(&dir).unwrap();
    {
        let c = rusqlite::Connection::open(dir.join(partition_file_name(&then))).unwrap();
        c.execute_batch(LOG_SCHEMA_V2).unwrap();
        c.pragma_update(None, "user_version", 2).unwrap();
    }
    let mut traced = s.block("b-o", 1, then, "ads.example", "ads.example");
    traced["us"]["trace"] = json!({"spans":[{"id":0,"operation":"query_filter","outcome":"block","start_us":1,"duration_us":5}],"truncated":false});
    s.post(vec![
        traced,
        s.q("b-o", 2, then, "later.example", "allow", Value::Null),
    ])
    .await;
    assert_eq!(s.part::<i64>(then, "PRAGMA user_version"), 2, "never migrated");
    let timings: String = s.part(then, "SELECT timings_json FROM events WHERE seq = 1");
    assert_eq!(
        serde_json::from_str::<Value>(&timings).unwrap(),
        json!({"total":41,"filter":6})
    );
    let id = picket_core::logs::record::record_id(&ts(then), &s.edge.id, "b-o", 1);
    let (status, detail) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(status, 200);
    assert!(detail.get("trace").is_none());
    assert_eq!(s.drain().await, 2);
    assert_eq!(
        s.part::<String>(then, "SELECT status FROM attribution WHERE seq = 1"),
        "complete"
    );
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(
        &s.c,
        "f-sec",
        "||ads.example^\n||tracker.example^\n||tracker.example^$badfilter\n||198.51.100.7^\n||later.example^\n",
    )
    .await;
    assert_eq!(analysis::drain_retro(&s.c.state).await.unwrap(), 1);
    // A record appended to the old partition after the upgrade is analysed too.
    s.post(vec![s.block("b-o", 3, then, "www.ads.example", "ads.example")])
        .await;
    assert_eq!(s.drain().await, 1);
    assert_eq!(
        s.part::<i64>(then, "SELECT count(*) FROM attribution WHERE seq = 3"),
        1
    );
    let cold_check_columns: i64 = s.part(
        then,
        "SELECT count(*) FROM pragma_table_info('events') WHERE name = 'cold_check'",
    );
    assert_eq!(cold_check_columns, 0, "the partition keeps its schema");
}

/// A record whose analysis keeps failing is skipped and counted after its attempts, the records
/// after it go on, and another partition isn't held up meanwhile (README §2: a bad item never
/// stalls the receiver).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poisoned_record_is_skipped_and_other_partitions_go_on() {
    let s = Setup::new(None).await;
    let now = Timestamp::now() - jiff::SignedDuration::from_secs(30);
    let older = now - jiff::SignedDuration::from_hours(2);
    s.post(vec![
        s.block("b-p", 1, older, "ads.example", "ads.example"),
        s.block("b-p", 2, now, "ads.example", "ads.example"),
        s.q("b-p", 3, now, "poison.example", "allow", Value::Null),
        s.block("b-p", 4, now, "tracker.example", "tracker.example"),
    ])
    .await;
    let an = &s.c.state.analysis;
    an.poison_qname(Some("poison.example"));
    an.wake([hour_start(&now), hour_start(&older)]);
    analysis::batches(&s.c.state).await.unwrap();
    // The newer partition stopped at the poisoned record; the older one went on.
    assert_eq!(
        s.part::<i64>(older, "SELECT count(*) FROM attribution WHERE seq = 1"),
        1
    );
    assert_eq!(
        s.part::<i64>(now, "SELECT count(*) FROM attribution WHERE seq = 2"),
        1
    );
    assert_eq!(
        s.part::<i64>(now, "SELECT count(*) FROM attribution WHERE seq = 4"),
        0
    );
    // Its last attempt skips it; the record after it is analysed.
    for _ in 0..3 {
        if analysis::drain(&s.c.state).await.is_ok() {
            break;
        }
    }
    assert_eq!(
        s.part::<i64>(now, "SELECT count(*) FROM attribution WHERE seq = 4"),
        1
    );
    assert_eq!(
        s.metric_total("analysis_skipped", "\"work\":\"analysis\"").await,
        1.0
    );
    assert_eq!(
        s.metric_total("queue_dropped", "\"queue\":\"attribution\"").await,
        1.0
    );
    assert_eq!(analysis::drain(&s.c.state).await.unwrap(), 0);
}

/// Trial bundles: a host-IP mapping on the query name is a would-block (a REWRITE, core.md §6);
/// a trial bundle with no built head leaves the record waiting for it, and the record is
/// checked against it once it has one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trial_host_mappings_and_bundles_waiting_for_a_head() {
    let s = Setup::new(None).await;
    save(
        &s.c,
        "f-trial",
        "||trial.example^\n@@||ok.trial.example^\n||203.0.113.9^\n192.0.2.55 mapped.example\n",
    )
    .await;
    build(&s.c, "trial-b").await.expect("trial head");
    manual_feed(&s.c, "f-new", json!({"category": "security"})).await;
    put_entity(
        &s.c,
        "bundles",
        "trial-new",
        json!({"id": "trial-new", "name": "trial-new", "feeds": [{"feed": "f-new"}]}),
    )
    .await;
    put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b", "trial-new"]}),
    )
    .await;
    s.without_head("trial-new").await;
    let now = Timestamp::now();
    s.post(vec![
        s.q("b-t", 1, now, "mapped.example", "allow", Value::Null),
        s.q("b-t", 2, now, "new.example", "allow", Value::Null),
    ])
    .await;
    s.drain().await;
    assert_eq!(
        s.part::<String>(
            now,
            "SELECT stage FROM would_blocks WHERE seq = 1 AND bundle_id = 'trial-b'"
        ),
        "query",
        "a host mapping on the query name would block"
    );
    // trial-new has no head: both records wait for it.
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        2
    );
    assert!(
        s.part::<Option<String>>(now, "SELECT trial_check FROM events WHERE seq = 2")
            .is_none()
    );
    save(&s.c, "f-new", "||new.example^\n").await;
    build(&s.c, "trial-new").await.expect("trial-new head");
    picket_core::logs::trial::retry_pending(&s.c.state).await.unwrap();
    assert_eq!(
        s.part::<i64>(
            now,
            "SELECT count(*) FROM would_blocks WHERE seq = 2 AND bundle_id = 'trial-new'"
        ),
        1
    );
    assert!(
        s.part::<Option<String>>(now, "SELECT trial_check FROM events WHERE seq = 2")
            .is_some()
    );
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM trial_pending").await,
        0
    );
    picket_core::metrics::outbox::flush(&s.c.state).await.unwrap();
    assert_eq!(
        s.metric_total("trial_would_block", "\"bundle\":\"trial-new\"")
            .await,
        1.0
    );
}

/// The analysis loop takes a few turns at most after turn `before`, then waits. One that spins
/// passes any count within moments.
async fn settles(an: &analysis::Analysis, before: u64) {
    let span = common::wait::poll_within(std::time::Duration::from_secs(1), || async {
        an.turns() - before > 5
    })
    .await;
    assert!(!span, "the loop span from turn {before} to {}", an.turns());
}

/// An idle core's analysis loop waits for a wake, a feed run or its tick. It
/// used to wake itself every turn (queuing the current hours through `wake`), so the next wait
/// returned at once and the loop spun on one CPU core.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_analysis_loop_waits() {
    let s = Setup::new(None).await;
    // The harness pauses the loop's batches; the spin happened on a running loop's turn.
    let before = s.c.state.analysis.turns();
    s.c.state.analysis.set_paused(false);
    common::wait::poll("a turn of the analysis loop", || async {
        s.c.state.analysis.turns() > before
    })
    .await;
    settles(&s.c.state.analysis, before).await;
}

/// Queues one increment of `crosscheck` in the outbox.
async fn queue_increment(st: &picket_core::state::SharedState) {
    let clock = st.clock.clone();
    let moved = st.metrics.outbox.clone();
    st.db
        .write(move |c| {
            let tx = c.transaction()?;
            picket_core::metrics::outbox::queue_in(
                &tx,
                &[picket_core::dnssec::crosscheck::count(
                    "sinkhole",
                    "dropped",
                    clock.now(),
                )],
                &clock,
                &moved,
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// A turn that leaves work ready starts the next at once, but a paused loop
/// waits whatever the last turn left. It used to keep "ready" across paused turns and spin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_analysis_loop_waits_with_work_ready() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let st = s.c.state.clone();
    // An increment in the outbox, so the turn's metrics flush writes metrics.db, where the test
    // holds it.
    queue_increment(&st).await;
    let reached = tokio_util::sync::CancellationToken::new();
    let signal = reached.clone();
    let (go, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    common::on_write(
        &st.metrics_db,
        "CREATE TEMP TRIGGER hold_flush BEFORE INSERT ON outbox_applied BEGIN SELECT happened(); END",
        move || {
            signal.cancel();
            held.lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(30))
                .ok();
        },
    )
    .await;
    // More hours than one turn's batches (old hours, no partitions): the turn ends with work
    // ready, then flushes the metrics and stops there.
    let old = hour_start(&time.now()) - jiff::SignedDuration::from_hours(24 * 30);
    st.analysis
        .wake((0..40).map(|h| old - jiff::SignedDuration::from_hours(h)));
    // The turn moves the metrics only once a tick has passed since the last time.
    time.advance(std::time::Duration::from_secs(15));
    st.analysis.set_paused(false);
    tokio::time::timeout(std::time::Duration::from_secs(30), reached.cancelled())
        .await
        .expect("the turn reaches its metrics flush");
    let before = st.analysis.turns();
    st.analysis.set_paused(true);
    drop(go);
    common::wait::poll("the already-ready follow-up", || async {
        st.analysis.turns() > before
    })
    .await;
    // It observes the pause and must then wait.
    settles(&st.analysis, before).await;
}

/// The loop moves a batch's counts to metrics.db with its tick, not with the batch, and neither a
/// turn in between nor events it skips over put the tick off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tick_moves_the_counts_of_the_batches() {
    // Feed runs and bundle builds trigger their own flushes. Start only the analysis loop
    // so even a queued startup notification cannot move the batches between ticks.
    let time = picket_core::clock::ManualTime::new();
    let (dir, _, _, _) = common::init_dir();
    let opts = picket_core::run::StartOptions {
        time: Some(time.clone()),
        clock_synced: Some(true),
        ..Default::default()
    };
    let core = picket_core::run::open_headless(dir.path(), tokio_util::sync::CancellationToken::new(), opts)
        .await
        .unwrap();
    let st = core.state();
    let _stop = st.shutdown.clone().drop_guard();
    let key = picket_api::ids::fingerprint_spki(b"test edge");
    let edge = picket_core::edges::add_intent(
        &st.config,
        json!({"name": "e1", "key": key}),
        picket_core::config::Actor::cli(),
    )
    .await
    .unwrap();
    // Let the loop finish its startup flush before queuing the tick's first increment.
    st.analysis.set_paused(true);
    analysis::start(st);
    st.analysis.wake([]);
    common::wait::poll("the first paused turn", || async { st.analysis.turns() > 0 }).await;
    let total = |name: &'static str| {
        let db = st.metrics_db.clone();
        async move {
            db.read(move |c| {
                Ok::<_, anyhow::Error>(c.query_row(
                    "SELECT coalesce(sum(p.value), 0) FROM points p JOIN series s ON s.id = p.series_id
                     WHERE s.name = ?1",
                    [name],
                    |r| r.get::<_, f64>(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    let analysed = |records: i64| {
        let db = st.db.clone();
        async move {
            let sql = "SELECT coalesce(sum(value), 0) FROM log_progress WHERE kind = 'analysis'";
            let n: i64 = db
                .read(move |c| Ok::<_, anyhow::Error>(c.query_row(sql, [], |r| r.get(0))?))
                .await
                .unwrap();
            n == records
        }
    };
    let post = |seq: i64| {
        let at = ts(time.now());
        let (id, key) = (&edge.id, &key);
        async move {
            let r = json!({"t": "q", "ts": at, "boot": "b-t", "seq": seq, "listener": "lan-dns",
                "proto": "udp", "source_addr": "192.0.2.10", "profile": "p1", "qname": "a.example",
                "qtype": "A", "rcode": "NOERROR", "decision": "allow"});
            let body = common::edge::gzip(r.to_string().as_bytes());
            let slot = st.logs.admit(id).await.unwrap();
            let report = st
                .logs
                .ingest(st, slot, id, key, body.into(), true)
                .await
                .unwrap();
            assert_eq!(report.stored, 1);
        }
    };
    // A tick's work, up to its move of the outbox.
    queue_increment(st).await;
    time.advance(std::time::Duration::from_secs(15));
    st.analysis.set_paused(false);
    common::wait::poll("the first tick", || async { total("crosscheck").await == 1.0 }).await;
    // Two batches, each with a turn of its own, the second 14 s after the tick.
    post(1).await;
    common::wait::poll("the first batch's analysis", || analysed(1)).await;
    time.advance(std::time::Duration::from_secs(14));
    post(2).await;
    common::wait::poll("the second batch's analysis", || analysed(2)).await;
    assert_eq!(total("log_records").await, 0.0);
    // Now the tick is due, whatever the loop skips over: well before 15 s from the last turn.
    let mut moved = false;
    for _ in 0..5 {
        st.events.send("edge_status", json!({}));
        time.advance(std::time::Duration::from_secs(1));
        moved = common::wait::poll_within(std::time::Duration::from_secs(1), || async {
            total("log_records").await == 2.0
        })
        .await;
        if moved {
            break;
        }
    }
    assert!(moved, "the tick was put off");
}

/// Unpauses the analysis loop with the retro steps due, and leaves the clock there.
fn start_retro(s: &Setup, time: &picket_core::clock::ManualTime) {
    time.advance(std::time::Duration::from_secs(15));
    s.c.state.analysis.set_paused(false);
    s.c.state.analysis.wake([]);
}

/// Waits until retro-match closed `hours` hours.
async fn closed(s: &Setup, hours: i64) {
    common::wait::poll("the hours to close", || async {
        s.scalar_core::<i64>("SELECT count(*) FROM retro_progress WHERE closed")
            .await
            == hours
    })
    .await;
}

/// A retro-match backlog of several turns is worked off without waiting for the next tick, also
/// when a turn between two with work finds nothing due; then the loop rests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retro_backlog_drains_without_the_clock_and_rests() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    // The feeds' runs come before the hours, so there is only their close to do, a record a step.
    analysis::drain_retro(&s.c.state).await.unwrap();
    s.c.state.analysis.set_retro_steps(1, 1);
    time.advance(std::time::Duration::from_secs(70 * 3600));
    let newest = time.now() - jiff::SignedDuration::from_mins(150);
    let mut recs: Vec<Value> = (0..66u32)
        .map(|h| {
            let at = newest - jiff::SignedDuration::from_hours(h.into());
            s.q("b-h", u64::from(h) + 1, at, "later.example", "allow", Value::Null)
        })
        .collect();
    // More than a turn's work on one hour: a turn that ends there is followed by one with the 65
    // others, which have nothing due.
    recs.extend((100..170).map(|i| s.q("b-h", i, newest, "busy.example", "allow", Value::Null)));
    s.post(recs).await;
    start_retro(&s, &time);
    closed(&s, 66).await;
    let an = &s.c.state.analysis;
    settles(an, an.turns()).await;
}

/// An hour with more to do than a turn has steps takes turns with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_hour_leaves_the_others_their_turn() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    // A record a step.
    s.c.state.analysis.set_retro_steps(1, 1);
    // The hours in the order they close.
    s.c.state
        .db
        .write(|c| {
            c.execute_batch(
                "CREATE TABLE closes(hour TEXT);
                 CREATE TRIGGER closes_i AFTER INSERT ON retro_progress WHEN NEW.closed
                 BEGIN INSERT INTO closes VALUES (NEW.hour); END;
                 CREATE TRIGGER closes_u AFTER UPDATE ON retro_progress WHEN NEW.closed AND NOT OLD.closed
                 BEGIN INSERT INTO closes VALUES (NEW.hour); END;",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let newest = time.now() - jiff::SignedDuration::from_mins(150);
    let oldest = newest - jiff::SignedDuration::from_hours(2);
    let mut recs: Vec<Value> = (1..=200)
        .map(|i| s.q("b-h", i, oldest, "busy.example", "allow", Value::Null))
        .collect();
    recs.push(s.q("b-h", 401, newest, "later.example", "allow", Value::Null));
    s.post(recs).await;
    s.drain().await;
    start_retro(&s, &time);
    closed(&s, 2).await;
    let first = s
        .scalar_core::<String>("SELECT hour FROM closes ORDER BY rowid LIMIT 1")
        .await;
    assert_eq!(first, hour_key(&newest), "the busy hour took every turn");
}

/// Retro-match failing on an hour makes neither the analysis of its new records wait nor their
/// queue show a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_retro_match_leaves_the_hours_analysis_running() {
    let time = picket_core::clock::ManualTime::new();
    let s = Setup::new_at(None, &time).await;
    let then = time.now() - jiff::SignedDuration::from_mins(150);
    s.post(vec![s.q(
        "b-p",
        1,
        then,
        "bad.later.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    analysis::drain_retro(&s.c.state).await.unwrap();
    save(&s.c, "f-sec", "||later.example^\n").await;
    s.c.state.analysis.poison_in("retro", Some("bad.later.example"));
    // The backlog is counted every 30 s, after the turn's retro-match.
    time.advance(std::time::Duration::from_secs(60));
    start_retro(&s, &time);
    common::wait::poll("the failed hour's retry", || async {
        get(&s.c, "/queues/retro_match").await.1["next_retry"].is_string()
    })
    .await;
    common::wait::park_analysis(&s.c).await;
    let (_, q) = get(&s.c, "/queues/attribution").await;
    assert!(q["next_retry"].is_null(), "{q}");
    s.post(vec![s.block("b-p", 2, then, "ads.example", "ads.example")])
        .await;
    s.c.state.analysis.wake([hour_start(&then)]);
    analysis::batches(&s.c.state).await.unwrap();
    assert_eq!(
        s.part::<i64>(then, "SELECT count(*) FROM attribution WHERE seq = 2"),
        1
    );
}
