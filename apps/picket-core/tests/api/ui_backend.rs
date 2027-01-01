//! What the redesigned UI needs from core (ui/API-NEEDS.md; docs/decisions/0070): explicit time
//! ranges and what each store holds (A-1), chart boundaries and resource scopes (A-2, A-15), an
//! object's change history (A-32), when core started and since when an edge counts as offline
//! (A-51), one evidence copy and one DNSSEC result by id (A-61), temporary allows asked for from
//! core (A-26).

use crate::common;

use common::Core;
use common::bundles::{get, manual_feed, ui};
use common::edge::FakeEdge;
use picket_core::alerts::{RaiseSpec, Severity};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

fn ts(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// Polls `f` until it holds, generously (CI is slow and the host can stall for seconds).
async fn until<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    assert!(
        common::wait::poll_within(std::time::Duration::from_secs(60), f).await,
        "timed out waiting for {what}"
    );
}

/// A request with a field or a parameter core doesn't know is refused: a misspelt check would be
/// skipped, and a misspelt part of the request left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_with_an_unknown_field_are_refused() {
    let c = core().await;
    let send = async |method, path: &str, body: &Value| {
        let r = ui(&c, method, path).json(body).send().await.unwrap();
        (r.status(), r.text().await.unwrap())
    };
    for (path, body, field) in [
        (
            "/feed-providers/p/files",
            json!({"file": "f", "version": "1"}),
            "version",
        ),
        (
            "/feed-providers/p/files/probe",
            json!({"files": ["f"], "version": "1"}),
            "version",
        ),
        (
            "/feed-providers/p/files/apply",
            json!({"delete": ["f"]}),
            "delete",
        ),
        (
            "/feed-providers/p/files/apply",
            json!({"add": [{"file": "f", "bundle": ["b"]}]}),
            "bundle",
        ),
        (
            "/feed-providers/p/discoveries/review",
            json!({"feeds": ["f"], "action": "keep", "version": "1"}),
            "version",
        ),
        ("/edges/e/flush", json!({"provider_id": "q9"}), "provider_id"),
    ] {
        let (st, text) = send(Method::POST, path, &body).await;
        assert!(st.is_client_error(), "{path}: {st} {text}");
        assert!(
            text.contains(&format!("unknown field `{field}`")),
            "{path}: {text}"
        );
    }
    // Beside the bundle to add to, not only beside the action.
    let nested = json!({"feeds": ["f"], "action": {"add_to_bundle": "b", "source_version": "1"}});
    let (st, text) = send(Method::POST, "/feed-providers/p/discoveries/review", &nested).await;
    assert!(
        st.is_client_error() && text.contains("ReviewAction"),
        "{st} {text}"
    );
    let (st, text) = send(Method::PUT, "/secrets/s", &json!({"value": "v", "text": "v"})).await;
    assert!(
        st.is_client_error() && text.contains("unknown field `text`"),
        "{st} {text}"
    );
    // What core gives of a bundle and a zone is a body it takes, and the save's checks still work.
    let zone = json!({"id": "z", "zone": "corp.example", "group": "cloudflare", "fallback": "default"});
    let (st, text) = send(Method::POST, "/forward-zones", &zone).await;
    assert_eq!(st, StatusCode::CREATED, "{text}");
    for path in ["/bundles/block-common", "/forward-zones/z"] {
        let (_, body) = get(&c, path).await;
        let (st, text) = send(Method::PUT, path, &body).await;
        assert_eq!(st, StatusCode::OK, "{path}: {text}");
        assert_eq!(get(&c, path).await.1, body, "{path}");
    }
    let path = "/bundles/block-common";
    let (_, body) = get(&c, path).await;
    let revision = body["revision"].as_str().unwrap();
    let (st, text) = send(Method::PUT, &format!("{path}?base={revision}"), &body).await;
    assert!(
        st.is_client_error() && text.contains("unknown field `base`"),
        "{st} {text}"
    );
    let known = format!("{path}?base_revision={revision}&review_broad=true&accept_subdomains={revision}");
    let (st, text) = send(Method::PUT, &known, &body).await;
    assert_eq!(st, StatusCode::OK, "{text}");
    let other = "0".repeat(32);
    let (st, text) = send(Method::PUT, &format!("{path}?base_revision={other}"), &body).await;
    assert_eq!(st, StatusCode::CONFLICT, "{text}");
}

/// A save that carries a check in its query refuses a misspelt name there, as it would skip the check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_conditional_save_refuses_an_unknown_name_in_its_query() {
    let c = core().await;
    let (put, post, delete) = (Method::PUT, Method::POST, Method::DELETE);
    let revision = "0".repeat(32);
    for (method, path, name, value) in [
        (&put, "/profiles/p", "base_revision", revision.as_str()),
        (&put, "/edges/e", "base_revision", &revision),
        (&put, "/feeds/f", "base_revision", &revision),
        (&put, "/feed-providers/p", "base_revision", &revision),
        (&put, "/bundles/b", "base_revision", &revision),
        (&put, "/profiles/p", "accept_subdomains", &revision),
        (&put, "/lookup-providers/p", "accept_subdomains", &revision),
        (&put, "/lookup-providers/p", "clear_cached_verdicts", "true"),
        (&post, "/profiles/p/trials", "base_revision", &revision),
        (
            &post,
            "/profiles/p/trials/b/promote",
            "bundle_revision",
            &revision,
        ),
        (&post, "/profiles/p/trials/b/keep", "bundle_revision", &revision),
        (&delete, "/profiles/p/trials/b", "bundle_revision", &revision),
        (&delete, "/session", "session", "another"),
        (&put, "/settings", "base_version", "1"),
        (&put, "/feeds/f/file", "base_version", "1"),
        (&post, "/feeds/f/file/lines", "expect_action", "block"),
        (&post, "/feeds/f/import", "base_version", "1"),
        (&post, "/feeds/import", "strict_hostnames", "true"),
        (&put, "/secrets/s", "revision", "1"),
        (&put, "/unifi/controllers/e", "revision", "new"),
    ] {
        let send = async |query: String| {
            let path = format!("{path}?{query}");
            let r = ui(&c, method.clone(), &path)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            (r.status(), r.text().await.unwrap())
        };
        let (st, text) = send(format!("{name}={value}&other={value}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{path} {name}: {text}");
        assert!(text.contains("unknown field `other`"), "{path} {name}: {text}");
        // The right name gets past the query, to a body or an object that isn't there.
        let (_, text) = send(format!("{name}={value}")).await;
        assert!(!text.contains("query string"), "{path} {name}: {text}");
    }
}

fn enc(s: &str) -> String {
    s.replace(':', "%3A").replace('+', "%2B")
}

/// A-1: a range and a window are not sent together, an unreadable instant is refused, a range
/// wholly before what a store holds is `422 range_not_retained` with the instant it holds from,
/// and an answer says the range it read, its step and whether `from` was moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ranges_are_explicit_and_say_what_they_read() {
    let c = core().await;
    let now = jiff::Timestamp::now();
    let from = ts(now - jiff::SignedDuration::from_hours(2));
    let to = ts(now);
    let (st, chart) = get(
        &c,
        &format!(
            "/metrics?series=queries,core_rss&from={}&to={}",
            enc(&from),
            enc(&to)
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    assert_eq!(chart["range"]["from"], from.as_str());
    assert_eq!(
        chart["range"]["step_s"], 30,
        "two hours in ~300 steps, never under 30 s"
    );
    assert_eq!(chart["range"]["clipped"], false);
    assert_eq!(chart["range"]["complete"], true);
    assert_eq!(
        chart["scopes"]["core_rss"], "process",
        "A-15: the accounting boundary is said"
    );
    let (st, e) = get(
        &c,
        &format!("/metrics?series=queries&window=1h&from={}", enc(&from)),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let (st, e) = get(&c, "/top?kind=blocked&from=yesterday").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
    let old = now - jiff::SignedDuration::from_hours(24 * 200);
    let (st, e) = get(
        &c,
        &format!(
            "/top?kind=blocked&from={}&to={}",
            enc(&ts(old)),
            enc(&ts(old + jiff::SignedDuration::from_hours(1)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{e}");
    assert_eq!(e["error"]["code"], "range_not_retained");
    assert!(e["error"]["details"]["retained_from"].is_string(), "{e}");
    // From before the log's retention: answered from what it keeps, and said so.
    let (st, top) = get(
        &c,
        &format!(
            "/top?kind=blocked&from={}",
            enc(&ts(now - jiff::SignedDuration::from_hours(24 * 30)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{top}");
    assert_eq!(top["range"]["clipped"], true, "{top}");
    let (st, cov) = get(&c, "/coverage").await;
    assert_eq!(st, StatusCode::OK, "{cov}");
    assert_eq!(cov["metrics"]["sample_s"], 30);
    assert!(cov["query_logs"]["retention_s"].as_u64().unwrap() > 0, "{cov}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn query_coverage_starts_at_the_later_of_partition_and_retention() {
    use picket_core::logs::partition::hour_start;
    let now = hour_start(&jiff::Timestamp::now()) + jiff::SignedDuration::from_mins(23);
    let time = picket_core::clock::ManualTime::starting_at(now);
    let c = common::start_core_at(Some(json!({"web":{"tls":"off"}})), &time).await;
    let store = c.state.logs.writer().store();
    let cutoff = now - c.state.settings().retention.short_term.as_duration();
    let floor = || async {
        let (status, cov) = get(&c, "/coverage").await;
        assert_eq!(status, StatusCode::OK, "{cov}");
        cov["query_logs"]["retained_from"].clone()
    };
    assert_eq!(floor().await, Value::Null);
    let recent = hour_start(&now);
    drop(store.open(&recent, true).unwrap());
    assert_eq!(floor().await, ts(recent));
    let oldest = hour_start(&cutoff);
    drop(store.open(&oldest, true).unwrap());
    assert_eq!(floor().await, ts(cutoff));
    time.step_wall(oldest.duration_since(cutoff));
    assert_eq!(floor().await, ts(oldest));
}

/// The query log of a new Core began with its first hour of records. Once retention can have deleted some, all
/// that is known is when the data was set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_query_log_began_with_its_first_hour_until_retention_can_have_deleted_it() {
    use jiff::SignedDuration;
    let hour = SignedDuration::from_hours(1);
    let setup_hour = jiff::Timestamp::from_second(1_800_000_000).unwrap();
    let setup = setup_hour + SignedDuration::from_mins(23);
    let time = picket_core::clock::ManualTime::starting_at(setup);
    let c = common::start_core_at(Some(json!({"web":{"tls":"off"}})), &time).await;
    c.state
        .db
        .write(move |d| Ok::<_, anyhow::Error>(d.execute("UPDATE dataset SET since = ?1", [ts(setup)])?))
        .await
        .unwrap();
    let store = c.state.logs.writer().store();
    let began = || async {
        let (status, cov) = get(&c, "/coverage").await;
        assert_eq!(status, StatusCode::OK, "{cov}");
        cov["logs_began"].clone()
    };
    assert_eq!(began().await, ts(setup), "no record yet");
    drop(store.open(&(setup_hour + hour * 2), true).unwrap());
    assert_eq!(began().await, ts(setup_hour + hour * 2));
    drop(store.open(&setup_hour, true).unwrap());
    assert_eq!(began().await, ts(setup), "no record of that hour is older");

    // The boundary: until the data is older than the retention time, nothing can be deleted.
    store.delete(&setup_hour).unwrap();
    time.step_wall(SignedDuration::try_from(c.state.settings().retention.short_term.as_duration()).unwrap());
    assert_eq!(began().await, ts(setup_hour + hour * 2));
    time.step_wall(SignedDuration::from_secs(1));
    assert_eq!(began().await, ts(setup));

    // A gateway delivered records from before the setup, as it does after a restore.
    drop(store.open(&(setup_hour - hour * 2), true).unwrap());
    assert_eq!(began().await, ts(setup_hour - hour * 2));
}

/// Where the query log can't be read, nobody knows since when it has records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coverage_fails_while_the_query_log_cannot_be_read() {
    let c = common::start_core(Some(json!({"web":{"tls":"off"}}))).await;
    let dir = c.state.logs.writer().store().dir().to_path_buf();
    if dir.exists() {
        std::fs::rename(&dir, dir.with_extension("moved")).unwrap();
    }
    // No folder, but not missing either.
    std::fs::write(&dir, "").unwrap();
    let (status, body) = get(&c, "/coverage").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

/// A-1: alerts in a range are those whose first..last seen overlaps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alerts_in_a_range_overlap_it() {
    let c = core().await;
    let a = c
        .state
        .alerts
        .raise(RaiseSpec::new(
            "feed_held",
            Severity::Warning,
            "feed_held:x",
            "t",
            Value::Null,
        ))
        .await
        .unwrap();
    let seen = picket_core::util::parse_ts(&a.first_seen).unwrap();
    let around = format!(
        "/alerts?from={}&to={}",
        enc(&ts(seen - jiff::SignedDuration::from_mins(1))),
        enc(&ts(seen + jiff::SignedDuration::from_mins(1)))
    );
    let (st, page) = get(&c, &around).await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert!(page["range"]["from"].is_string());
    let before = format!(
        "/alerts?from={}&to={}",
        enc(&ts(seen - jiff::SignedDuration::from_hours(2))),
        enc(&ts(seen - jiff::SignedDuration::from_hours(1)))
    );
    let (_, page) = get(&c, &before).await;
    assert!(page["items"].as_array().unwrap().is_empty(), "{page}");
    let (_, page) = get(&c, "/alerts").await;
    assert!(page["range"].is_null(), "no range asked, none said");
}

/// A-32: one object's history, and the journal in a range.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_journal_lists_one_objects_changes() {
    let c = core().await;
    for id in ["kids", "guests"] {
        let r = ui(&c, Method::POST, "/profiles")
            .json(&json!({"id": id, "name": id}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    let (st, page) = get(&c, "/config-changes?entity=profile&entity_id=kids").await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let items = page["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert!(
        items
            .iter()
            .all(|i| i["entity"] == "profile" && i["entity_id"] == "kids"),
        "{page}"
    );
    let (st, _) = get(&c, "/config-changes?entity_id=kids").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "an object needs its kind");
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    let (_, page) = get(
        &c,
        &format!(
            "/config-changes?from={}&to={}",
            enc(&ts(later)),
            enc(&ts(later + jiff::SignedDuration::from_hours(1)))
        ),
    )
    .await;
    assert!(page["items"].as_array().unwrap().is_empty(), "{page}");
    // The journal keeps `retention.short_term` (default 72 h): a range from before is clipped, one
    // wholly before it is refused with the instant it holds from.
    let now = jiff::Timestamp::now();
    let (st, page) = get(
        &c,
        &format!(
            "/config-changes?from={}&to={}",
            enc(&ts(now - jiff::SignedDuration::from_hours(100))),
            enc(&ts(now))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["range"]["clipped"], true, "{page}");
    assert!(page["range"]["retained_from"].is_string(), "{page}");
    assert!(!page["items"].as_array().unwrap().is_empty(), "{page}");
    let (st, v) = get(
        &c,
        &format!(
            "/config-changes?from={}&to={}",
            enc(&ts(now - jiff::SignedDuration::from_hours(200))),
            enc(&ts(now - jiff::SignedDuration::from_hours(100)))
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"]["code"], "range_not_retained", "{v}");
    assert!(v["error"]["details"]["retained_from"].is_string(), "{v}");
}

/// A-51: identity says when core started, and an offline edge says since when core counts it
/// offline and after how long it alerts; a never-connected edge counts from when core first knew of
/// it, never before core's start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_start_and_offline_since_are_served() {
    let c = core().await;
    let (_, id) = get(&c, "/identity").await;
    let started = picket_core::util::parse_ts(id["started_at"].as_str().unwrap()).unwrap();
    assert!(started <= jiff::Timestamp::now());
    let edge = FakeEdge::registered(&c, "garage").await;
    let (st, status) = get(&c, &format!("/edges/{}/status", edge.id)).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(status["online"], false);
    let since = picket_core::util::parse_ts(status["offline_since"].as_str().unwrap()).unwrap();
    assert!(since >= started - jiff::SignedDuration::from_secs(1), "{status}");
    assert_eq!(status["alert_after_s"], 300, "edge_offline's default delay");
    let (_, edges) = get(&c, "/edges").await;
    let row = &edges["items"][0]["status"];
    // Each reading measures it anew on the clock that never steps.
    let listed = picket_core::util::parse_ts(row["offline_since"].as_str().unwrap()).unwrap();
    assert!(
        (listed - since).abs() < jiff::SignedDuration::from_secs(1),
        "{edges}"
    );
}

/// A-61: a DNSSEC result and an evidence copy are read by id; one that isn't kept is `404`. A-30:
/// the copy's reply comes decoded beside its wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_result_and_one_copy_by_id() {
    let c = core().await;
    let id: i64 = c
        .state
        .db
        .write(|c| {
            let now = picket_core::clock::host_now_ts();
            c.execute(
                "INSERT INTO dnssec_results(qname, qtype, outcome, detail, answer_id, at) VALUES ('a.example', 'A', 'bogus', '{\"kind\":\"no_signature\"}', 'ans-older', ?1)",
                [&now],
            )?;
            let first = c.last_insert_rowid();
            c.execute(
                "INSERT INTO dnssec_results(qname, qtype, outcome, detail, answer_id, at) VALUES ('b.example', 'A', 'secure', '{\"kind\":\"answer\"}', 'ans-newer', ?1)",
                [&now],
            )?;
            Ok::<_, anyhow::Error>(first)
        })
        .await
        .unwrap();
    let (st, r) = get(&c, &format!("/dnssec/results/{id}")).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(
        (r["name"].as_str(), r["kind"].as_str()),
        (Some("a.example"), Some("no_signature"))
    );
    let (st, by_ans) = get(&c, "/dnssec/results?answer_id=ans-older&limit=1").await;
    assert_eq!(st, StatusCode::OK, "{by_ans}");
    assert_eq!(by_ans["items"].as_array().unwrap().len(), 1, "{by_ans}");
    assert_eq!(by_ans["items"][0]["id"], json!(id));
    assert_eq!(by_ans["items"][0]["answer_id"], json!("ans-older"));
    let (st, none) = get(&c, "/dnssec/results?answer_id=ans-missing").await;
    assert_eq!(st, StatusCode::OK, "{none}");
    assert!(none["items"].as_array().unwrap().is_empty(), "{none}");
    let (st, _) = get(&c, "/dnssec/results?answer_id=").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = get(&c, &format!("/dnssec/results/{}", id + 2)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let a = c
        .state
        .alerts
        .raise(RaiseSpec::new(
            "dnssec_bogus",
            Severity::Warning,
            "dnssec_bogus:a",
            "t",
            Value::Null,
        ))
        .await
        .unwrap();
    let record = picket_core::logs::record::record_id(&picket_core::clock::host_now_ts(), "e-1", "b1", 7);
    let aid = a.id;
    let mut w: Vec<u8> = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    w.extend_from_slice(&[
        1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1,
    ]);
    w.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
    let response = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&w)
    };
    let record_json = json!({"qname": "a.example", "response": response}).to_string();
    c.state
        .db
        .write(move |c| {
            c.execute(
                "INSERT INTO alert_evidence(alert_id, edge_id, boot, seq, ts, record_json) VALUES (?1, 'e-1', 'b1', 7, ?2, ?3)",
                rusqlite::params![aid, picket_core::clock::host_now_ts(), record_json],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, copy) = get(&c, &format!("/alerts/{aid}/evidence/{record}")).await;
    assert_eq!(st, StatusCode::OK, "{copy}");
    assert_eq!(copy["item"]["qname"], "a.example");
    let d = &copy["item"]["response_decoded"];
    assert_eq!(d["question"][0]["name"], "a.example", "{copy}");
    assert_eq!(d["answer"][0]["type"], "A");
    assert_eq!(d["answer"][0]["data"], "192.0.2.1");
    assert_eq!(d["flags"], json!(["qr", "rd", "ra"]));
    let (_, page) = get(&c, &format!("/alerts/{aid}/evidence")).await;
    assert_eq!(
        page["items"][0]["response_decoded"]["answer"][0]["data"], "192.0.2.1",
        "{page}"
    );
    let other = picket_core::logs::record::record_id(&picket_core::clock::host_now_ts(), "e-1", "b1", 8);
    let (st, _) = get(&c, &format!("/alerts/{aid}/evidence/{other}")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, detail) = get(&c, &format!("/alerts/{aid}")).await;
    assert_eq!(detail["history_dropped"], 0);
}

async fn send(c: &Core, m: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, m, path).json(&body).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// A-3: a configuration write says what it sets in motion: the builds it needs, the edges whose
/// object changes, or nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_says_what_it_sets_in_motion() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    manual_feed(&c, "mine", json!({})).await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/bundles",
        json!({"id": "b", "name": "b", "purpose": "block", "feeds": [{"feed": "mine"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["effects"]["builds"], json!(["b"]), "{out}");
    assert_eq!(out["effects"]["none"], false);
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "block": ["b"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["effects"]["edges"], json!([edge.id]), "{out}");
    // #148: the configuration the save gives the edge, and the revision it was saved at; the
    // edge's status names that configuration once core publishes it, rendered at that revision
    // or later.
    let target = out["effects"]["edge_configs"][&edge.id]
        .as_str()
        .unwrap_or_else(|| panic!("the edge's new configuration: {out}"))
        .to_string();
    let revision = out["effects"]["revision"].as_i64().expect("a revision");
    let path = format!("/edges/{}/status", edge.id);
    common::bundles::wait("the edge's status to name the save's configuration", || async {
        let (_, st) = get(&c, &path).await;
        st["config"] == target.as_str() && st["config_revision"].as_i64().is_some_and(|r| r >= revision)
    })
    .await;
    let body = out["entity"].clone();
    let (st, out) = send(&c, Method::PUT, "/profiles/kids", body).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(
        out["effects"],
        json!({"builds": [], "edges": [], "edge_configs": {}, "blocked": {}, "revision": revision + 1, "none": true}),
        "the same body changes nothing, at a later revision"
    );
}

/// #251: a settings save moves the configuration revision on and says what it sets in motion, as
/// other configuration writes do, so the UI can tell its configuration from an earlier one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settings_save_says_what_it_sets_in_motion() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let revision = out["effects"]["revision"].as_i64().expect("a revision");
    let path = format!("/edges/{}/status", edge.id);
    let body = json!({"retention": {"short_term": "48h"}});
    let (st, out) = send(&c, Method::PUT, "/settings", body).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let effects = &out["effects"];
    assert_eq!(effects["revision"], revision + 1, "a later revision: {out}");
    assert_eq!(effects["edges"], json!([edge.id]), "{out}");
    let target = effects["edge_configs"][&edge.id]
        .as_str()
        .unwrap_or_else(|| panic!("the edge's new configuration: {out}"))
        .to_string();
    common::bundles::wait("the edge's status to name the write's configuration", || async {
        let (_, st) = get(&c, &path).await;
        st["config"] == target.as_str() && st["config_revision"].as_i64().is_some_and(|r| r > revision)
    })
    .await;
    let (_, read) = get(&c, "/settings").await;
    assert_eq!(
        read["effects"],
        Value::Null,
        "a read sets nothing in motion: {read}"
    );
}

/// #265: an edge core can't render a configuration for from the changed model is reported
/// blocked, with the render failure, apart from the edges the change reaches and those it leaves
/// as they are; a change whose only edge is blocked still has something to deliver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_reports_an_edge_it_cannot_render_for_as_blocked() {
    let c = core().await;
    let changed = FakeEdge::registered(&c, "garage").await;
    let unaffected = FakeEdge::registered(&c, "shed").await;
    for e in [&changed, &unaffected] {
        e.report_modules(&c).await;
    }
    // Reports no lookup module, so a synchronous provider can't be rendered for it.
    let blocked = FakeEdge::registered(&c, "attic").await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "q9", "name": "q9", "module": "http_json",
               "config": {"url": "https://lookup.example/{domain}",
                          "verdict": {"path": "$.risk", "block_if": ">= 7"}},
               "recheck": {"enabled": false}}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids",
               "lookup_providers": [{"provider": "q9", "timing": "before_answer"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let effects = &out["effects"];
    let mut edges = vec![changed.id.clone(), unaffected.id.clone()];
    edges.sort();
    assert_eq!(effects["edges"], json!(edges), "{out}");
    let why = effects["blocked"][&blocked.id]
        .as_str()
        .unwrap_or_else(|| panic!("the edge without the module is blocked: {out}"));
    assert!(why.contains("http_json"), "{why}");
    assert_eq!(effects["blocked"].as_object().map(|b| b.len()), Some(1), "{out}");

    // Renaming one edge: that one changes, the blocked one stays blocked, the other is as it is.
    let rename = |e: &FakeEdge, name: &str| json!({"id": e.id, "name": name, "key": e.fingerprint});
    let (st, out) = send(
        &c,
        Method::PUT,
        &format!("/edges/{}", changed.id),
        rename(&changed, "garage 2"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["effects"]["edges"], json!([changed.id]), "{out}");
    assert_eq!(
        out["effects"]["blocked"]
            .as_object()
            .map(|b| b.keys().cloned().collect::<Vec<_>>()),
        Some(vec![blocked.id.clone()]),
        "{out}"
    );
    assert_eq!(out["effects"]["none"], false);

    // Renaming only the blocked edge: no edge changes, and the save is not "no change".
    let (st, out) = send(
        &c,
        Method::PUT,
        &format!("/edges/{}", blocked.id),
        rename(&blocked, "attic 2"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["effects"]["builds"], json!([]), "{out}");
    assert_eq!(out["effects"]["edges"], json!([]), "{out}");
    assert!(out["effects"]["blocked"][&blocked.id].is_string(), "{out}");
    assert_eq!(out["effects"]["none"], false, "{out}");
}

/// A-4, A-28: a device's protection says what its records show, with how the edge chose each
/// profile; a profile's reach counts devices by
/// way; the device list filters and pages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protection_says_why_and_reach_counts_by_way() {
    const TABLET: &str = "02:00:00:00:00:10";
    let s = common::logs::Setup::new(None).await;
    common::unifi::list_clients(&s.c, &[(&s.edge, &[("c-tablet", TABLET)])]).await;
    let now = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
    let mut a = s.block("b1", 1, now, "ads.example", "ads.example");
    a["selected"] = json!("group_profile");
    let mut b = s.q("b1", 2, now, "news.example", "allow", Value::Null);
    b["selected"] = json!("group_profile");
    let mut guest = s.q("b1", 3, now, "news.example", "allow", Value::Null);
    (guest["profile"], guest["selected"], guest["listener"]) =
        (json!("p2"), json!("named_network"), json!("doh-guest"));
    let mut old = s.q("b1", 4, now, "old.example", "allow", Value::Null);
    let mut phone = s.q("b1", 5, now, "news.example", "allow", Value::Null);
    (phone["device"], phone["source_addr"], phone["selected"]) =
        (json!(null), json!("192.0.2.77"), json!("network_profile"));
    for r in [&mut a, &mut b, &mut guest, &mut old] {
        r["device"] = json!(TABLET);
    }
    s.post(vec![a, b, guest, old, phone]).await;
    let (st, p) = get(&s.c, "/devices/c-tablet/protection?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{p}");
    let rows = p["observed"].as_array().unwrap();
    let find = |profile: &str, sel: Value| {
        rows.iter()
            .find(|r| r["profile"] == profile && r["selected"] == sel)
            .cloned()
    };
    assert_eq!(find("p1", json!("group_profile")).unwrap()["queries"], 2, "{p}");
    assert_eq!(
        find("p2", json!("named_network")).unwrap()["listener"],
        "doh-guest"
    );
    assert_eq!(
        find("p1", Value::Null).unwrap()["queries"],
        1,
        "a record that doesn't say"
    );
    assert_eq!(p["range"]["complete"], true);
    let (st, r) = get(&s.c, "/profiles/p1/reach?window=1h").await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["by_reason"]["group_profile"], 1, "{r}");
    assert_eq!(r["by_reason"]["network_profile"], 1);
    assert_eq!(r["by_reason"]["not_recorded"], 1);
    assert_eq!(r["devices_total"], 2);
    let (st, _) = get(&s.c, "/profiles/nope/reach").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // The record's own field.
    let (_, logs) = get(&s.c, "/logs?profile=p2").await;
    assert_eq!(logs["items"][0]["selected"], "named_network", "{logs}");
    // The device list: filters, a blocked count, pages.
    let (_, d) = get(&s.c, "/devices?profile=p2").await;
    let keys: Vec<&str> = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, vec![TABLET], "{d}");
    assert_eq!(d["items"][0]["blocked"], 1);
    let (_, d) = get(&s.c, "/devices?limit=1").await;
    assert_eq!(
        (d["items"].as_array().unwrap().len(), d["total"].as_u64()),
        (1, Some(2)),
        "{d}"
    );
    let next = d["next_cursor"].as_str().unwrap().to_string();
    let (_, d2) = get(&s.c, &format!("/devices?limit=1&cursor={next}")).await;
    assert_ne!(d2["items"][0]["key"], d["items"][0]["key"]);
    assert!(d2["next_cursor"].is_null());
    let (_, d) = get(&s.c, "/devices?q=192.0.2.77").await;
    assert_eq!(d["items"][0]["key"], "192.0.2.77", "{d}");
}

/// A-20, A-9: one read says what needs a person, with exact counts; a selection of alerts is
/// resolved in one request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attention_groups_waits_watches_and_counts() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let mut ids = vec![];
    for key in ["feed_held:x", "feed_held:y"] {
        let spec = RaiseSpec::new("feed_held", Severity::Warning, key, "t", Value::Null)
            .feed(key.trim_start_matches("feed_held:").to_string());
        ids.push(c.state.alerts.raise(spec).await.unwrap().id);
    }
    c.state
        .alerts
        .raise(RaiseSpec::new(
            "feed_rebuilt",
            Severity::Info,
            "feed_rebuilt:x",
            "t",
            Value::Null,
        ))
        .await
        .unwrap();
    let (st, a) = get(&c, "/attention").await;
    assert_eq!(st, StatusCode::OK, "{a}");
    assert_eq!(a["state"], "ok");
    let kinds: Vec<&str> = a["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        vec!["feed_held", "feed_held"],
        "one group per feed; an info alert is a record: {a}"
    );
    assert_eq!(a["counts"]["total"], 3);
    let areas: u64 = a["counts"]["by_area"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v.as_u64().unwrap())
        .sum();
    assert_eq!(areas, 3, "every alert in one area");
    assert_eq!(a["counts"]["by_severity"]["info"], 1);
    assert_eq!(a["waiting"]["edges_pending"], 0);
    let w = &a["watched"][0];
    assert_eq!(
        (w["alert_kind"].as_str(), w["edge"].as_str()),
        (Some("edge_offline"), Some(edge.id.as_str())),
        "{a}"
    );
    assert_eq!(w["alert_after_s"], 300);
    let (_, counts) = get(&c, "/alerts/counts?state=open").await;
    assert_eq!(counts["by_kind"]["feed_held"], 2, "{counts}");
    let (st, r) = send(
        &c,
        Method::POST,
        "/alerts/resolve",
        json!({"ids": [ids[0], ids[1], 999_999]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["resolved"], json!(ids));
    assert_eq!(r["missing"], json!([999_999]));
    let (_, counts) = get(&c, "/alerts/counts?state=open").await;
    assert_eq!(counts["total"], 1);
    let (st, _) = send(&c, Method::POST, "/alerts/resolve", json!({"ids": []})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// The keys `GET /attention` watches for `edge`.
async fn watched_keys(c: &Core, edge: &str) -> Vec<String> {
    let (st, a) = get(c, "/attention").await;
    assert_eq!(st, StatusCode::OK, "{a}");
    a["watched"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["edge"] == edge)
        .map(|w| w["key"].as_str().unwrap().to_string())
        .collect()
}

/// Whether `edge`'s live conditions carry one keyed `key`.
fn holds(c: &Core, edge: &str, key: &str) -> bool {
    let live = c.state.edges.hub.live(edge);
    live.conditions.iter().any(|x| x.key.as_deref() == Some(key))
}

/// Watched conditions are the edge's live set: a hello's conditions replace the last heartbeat's
/// before the next heartbeat arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attention_watches_the_conditions_of_the_latest_hello() {
    use common::edge::{heartbeat, hello, send};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let now = ts(jiff::Timestamp::now());
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 1000, 0);
    hb["conditions"] = json!([{"kind": "upstream_down", "key": "old", "since": now}]);
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the heartbeat's condition", || async {
        holds(&c, &edge.id, "old")
    })
    .await;
    drop(ws);
    let mut h = hello("b2");
    h["conditions"] = json!([{"kind": "upstream_down", "key": "new", "since": now}]);
    let (_ws, _) = edge.session(h).await;
    until("the hello's condition", || async { holds(&c, &edge.id, "new") }).await;
    assert_eq!(
        watched_keys(&c, &edge.id).await,
        vec![format!("edge_upstream_down:{}:new", edge.id)],
        "the hello's conditions, not the last heartbeat's"
    );
}

/// An offline edge's held conditions keep counting towards their alerts, as the watcher counts
/// them: both they and `edge_offline` are watched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attention_watches_held_conditions_of_an_offline_edge() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let now = ts(jiff::Timestamp::now());
    let mut h = common::edge::hello("b1");
    h["conditions"] = json!([{"kind": "upstream_down", "key": "cloudflare", "since": now}]);
    let (ws, _) = edge.session(h).await;
    until("the hello's condition", || async {
        holds(&c, &edge.id, "cloudflare")
    })
    .await;
    drop(ws);
    let hub = &c.state.edges.hub;
    until("the session's end", || async { hub.session(&edge.id).is_none() }).await;
    // Last seen 2 min ago: offline (after 90 s), with `edge_offline` still on its way (5 min).
    hub.update_live(&edge.id, |l| {
        l.last_seen = Some(jiff::Timestamp::now() - jiff::SignedDuration::from_mins(2));
        l.last_seen_mono = None;
    });
    let mut keys = watched_keys(&c, &edge.id).await;
    keys.sort();
    assert_eq!(
        keys,
        vec![
            format!("edge_offline:{}", edge.id),
            format!("edge_upstream_down:{}:cloudflare", edge.id),
        ]
    );
}

/// A-11, A-12, A-29: settings say which keys have a stored value, the schema marks what applies
/// only at a restart, and a chart says how old an edge series' latest value may be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_settings_restart_marks_and_staleness() {
    let c = core().await;
    let (st, v) = send(
        &c,
        Method::PUT,
        "/settings",
        json!({"feeds": {"max_per_provider": 100}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (_, v) = get(&c, "/settings").await;
    let stored: Vec<&str> = v["stored"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(stored.contains(&"feeds.max_per_provider"), "{stored:?}");
    assert!(stored.contains(&"web.tls"), "set at start: {stored:?}");
    assert!(
        !stored.contains(&"web.bind"),
        "a default is not stored: {stored:?}"
    );
    let (st, doc) = get(&c, "/openapi.json").await;
    assert_eq!(st, StatusCode::OK);
    let web = &doc["components"]["schemas"]["WebSettings"]["properties"];
    assert_eq!(web["port"]["x-picket"]["applies"], "restart", "{web}");
    assert_eq!(web["bind"]["x-picket"]["applies"], "restart", "{web}");
    assert!(
        web["session_idle"].get("x-picket").is_none(),
        "applies at once: {web}"
    );
    let (st, chart) = get(&c, "/metrics?series=queries,core_rss&window=1h").await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    assert_eq!(chart["stale_after_s"]["queries"], 90, "{chart}");
    assert!(
        chart["stale_after_s"].get("core_rss").is_none(),
        "core samples itself: {chart}"
    );
}

/// A-6: references say what names an object and what it names, with the field and the role;
/// deleting any object adds `unknown_*` errors only where `used_by` names it; an impact preview
/// changes nothing and says the refusal, or who and what a write reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn references_and_impact_preview() {
    use picket_core::config::model::EntityKind as K;
    let c = core().await;
    manual_feed(&c, "mine", json!({})).await;
    manual_feed(&c, "other", json!({})).await;
    let (st, out) = send(
        &c,
        Method::POST,
        "/bundles",
        json!({"id": "b", "name": "B", "purpose": "block", "feeds": [{"feed": "mine"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "block": ["b"]}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    let (st, r) = get(&c, "/references?kind=bundle&id=b").await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["complete"], true);
    assert!(
        r["used_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["kind"] == "profile"
                && u["id"] == "kids"
                && u["field"] == "block"
                && u["role"] == "block"
                && u["name"] == "Kids"),
        "{r}"
    );
    assert_eq!(r["uses"][0]["id"], "mine");
    assert_eq!(r["uses"][0]["role"], "member");
    let (st, _) = get(&c, "/references?kind=bundle&id=nope").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Completeness: removing any referenced object adds unknown_* errors only where used_by says.
    let m = c.state.config.model().await.unwrap();
    let before = picket_core::config::validate::validate(&m, jiff::Timestamp::now());
    // Every object, not only those references reach.
    let mut targets: Vec<(K, String)> = Vec::new();
    targets.extend(m.edges.keys().map(|i| (K::Edge, i.clone())));
    targets.extend(m.profiles.keys().map(|i| (K::Profile, i.clone())));
    targets.extend(m.proxies.keys().map(|i| (K::Proxy, i.clone())));
    targets.extend(m.sqs_queues.keys().map(|i| (K::SqsQueue, i.clone())));
    targets.extend(m.trust_stores.keys().map(|i| (K::TrustStore, i.clone())));
    targets.extend(m.upstreams.keys().map(|i| (K::Upstream, i.clone())));
    targets.extend(m.upstream_groups.keys().map(|i| (K::UpstreamGroup, i.clone())));
    targets.extend(m.forward_zones.keys().map(|i| (K::ForwardZone, i.clone())));
    targets.extend(m.feed_providers.keys().map(|i| (K::FeedProvider, i.clone())));
    targets.extend(m.feeds.keys().map(|i| (K::Feed, i.clone())));
    targets.extend(m.bundles.keys().map(|i| (K::Bundle, i.clone())));
    targets.extend(m.lookup_providers.keys().map(|i| (K::LookupProvider, i.clone())));
    targets.extend(m.secrets.keys().map(|i| (K::Secret, i.clone())));
    assert!(targets.len() > 10, "{targets:?}");
    for (kind, id) in targets {
        let mut cut = m.clone();
        let gone = match kind {
            K::Edge => cut.edges.remove(&id).is_some(),
            K::Profile => cut.profiles.remove(&id).is_some(),
            K::Proxy => cut.proxies.remove(&id).is_some(),
            K::SqsQueue => cut.sqs_queues.remove(&id).is_some(),
            K::TrustStore => cut.trust_stores.remove(&id).is_some(),
            K::Upstream => cut.upstreams.remove(&id).is_some(),
            K::UpstreamGroup => cut.upstream_groups.remove(&id).is_some(),
            K::ForwardZone => cut.forward_zones.remove(&id).is_some(),
            K::FeedProvider => cut.feed_providers.remove(&id).is_some(),
            K::Feed => cut.feeds.remove(&id).is_some(),
            K::Bundle => cut.bundles.remove(&id).is_some(),
            K::LookupProvider => cut.lookup_providers.remove(&id).is_some(),
            K::Secret => cut.secrets.remove(&id).is_some(),
            K::Settings => false,
        };
        if !gone {
            continue;
        }
        let refs = picket_core::config::refs::of(&m, kind, &id);
        for i in picket_core::config::validate::new_errors(
            &before,
            &picket_core::config::validate::validate(&cut, jiff::Timestamp::now()),
        ) {
            if !i.code.starts_with("unknown_") {
                continue;
            }
            assert!(
                refs.used_by
                    .iter()
                    .any(|u| u.kind.as_str() == i.entity && (u.id == i.id || u.kind == K::Settings)),
                "{} {id}: {i:?} is not in used_by {:?}",
                kind.as_str(),
                refs.used_by
            );
        }
    }
}

/// A-2, A-15: an edge's disk limit is its file system's size as the edge reports it, the meaning
/// core's own "Disk size" has; an edge that reports no size draws no line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edges_disk_limit_is_its_file_systems_size() {
    use common::edge::{heartbeat, hello};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "garage").await;
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["disk"] = json!({"data_dir": {"used": 1000, "free": 2000, "size": 10_000},
                        "ssd_dir": {"used": 1000, "free": 2000}});
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let limits = || async {
        let (_, chart) = get(
            &c,
            &format!(
                "/metrics?series=disk.data_dir.used,disk.ssd_dir.used&window=1h&edge={}",
                edge.id
            ),
        )
        .await;
        chart["boundaries"]
            .as_array()
            .map(|b| {
                b.iter()
                    .filter(|x| x["kind"] == "limit")
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    until("the heartbeat's limit", || async { !limits().await.is_empty() }).await;
    let b = limits().await;
    assert_eq!(b.len(), 1, "{b:?}");
    assert_eq!(
        (b[0]["series"].as_str(), b[0]["label"].as_str()),
        (Some("disk.data_dir.used"), Some("Disk size"))
    );
    assert_eq!(
        b[0]["value"].as_f64(),
        Some(10_000.0),
        "the size, not used plus free"
    );
}

/// A-10: what each format holds, which of a feed's settings act given its format and modes, and
/// the bundle fields that apply to block bundles only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applicability_is_served() {
    let c = core().await;
    let (st, f) = get(&c, "/feed-formats").await;
    assert_eq!(st, StatusCode::OK, "{f}");
    let hosts = f
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["format"] == "hosts")
        .unwrap();
    assert!(f.as_array().unwrap().iter().all(|format| {
        format["options"]
            .as_array()
            .unwrap()
            .contains(&json!("strict_hostnames"))
    }));
    assert_eq!(hosts["produces"], json!(["dns"]));
    assert_eq!(hosts["policy_options"], json!(["redirects"]));
    manual_feed(&c, "plainlist", json!({"format": "plain"})).await;
    let (_, s) = get(&c, "/feeds/plainlist/status").await;
    let a = &s["applicable"];
    assert_eq!(a["format_options.domains_as"]["applies"], true, "{a}");
    assert_eq!(a["format_options.strict_hostnames"]["applies"], true);
    assert_eq!(a["rule_policy.browser_changes"]["applies"], false);
    assert!(
        a["rule_policy.browser_changes"]["reason"]
            .as_str()
            .unwrap()
            .contains("plain"),
        "{a}"
    );
    assert_eq!(a["modes.browser"]["applies"], false);
    assert_eq!(a["modes.ip"]["applies"], true);
    manual_feed(&c, "ab", json!({"format": "adblock"})).await;
    let (_, s) = get(&c, "/feeds/ab/status").await;
    assert_eq!(
        s["applicable"]["rule_policy.browser_changes"]["applies"], true,
        "a manual feed stores browser rules by default: {s}"
    );
    let drops = json!({"format": "adblock", "modes": {"browser": {"mode": "drop"}}});
    manual_feed(&c, "no-browser", drops).await;
    let (_, s) = get(&c, "/feeds/no-browser/status").await;
    assert_eq!(
        s["applicable"]["rule_policy.browser_changes"]["applies"], false,
        "{s}"
    );
    assert_eq!(s["applicable"]["rule_policy.redirects"]["applies"], true);
    let (_, doc) = get(&c, "/openapi.json").await;
    let b = &doc["components"]["schemas"]["BundleDef"]["properties"]["hot_max_mib"];
    assert_eq!(b["x-picket"]["applies_when"]["purpose"], json!(["block"]), "{b}");
}

/// A-17: a record's context says how its profile was chosen, the configuration and versions it
/// was decided with as whole ids, and what changed since; explain takes the record's head and
/// says what it read, `410` once that version is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_says_its_context_and_explain_reads_its_head() {
    let s = common::logs::Setup::new(None).await;
    let mut a = s.block("b1", 1, jiff::Timestamp::now(), "ads.example", "ads.example");
    a["selected"] = json!("group_profile");
    s.post(vec![a]).await;
    let (_, logs) = get(&s.c, "/logs?profile=p1").await;
    let id = logs["items"][0]["id"].as_str().unwrap().to_string();
    let (st, d) = get(&s.c, &format!("/logs/{id}")).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    let cx = &d["context"];
    assert_eq!(
        cx["profile_selection"],
        json!({"reason": "group_profile", "listener": "lan-dns"})
    );
    assert_eq!(cx["policy"]["edge_config"], s.config.as_str(), "{cx}");
    assert_eq!(cx["policy"]["bundles"]["b1"]["head"], s.b1.as_str());
    assert!(cx["policy"]["bundles"]["b1"]["built_at"].is_string());
    assert!(
        !cx["since"]["bundle_changed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "b1"),
        "{cx}"
    );
    assert_eq!(cx["since"]["profile_changed"], false, "{cx}");
    assert_eq!(cx["since"]["complete"], true);
    let short = &s.b1[..16];
    let (st, e) = get(
        &s.c,
        &format!("/bundles/b1/explain?name=ads.example&head={short}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{e}");
    assert_eq!(e["represents"]["kind"], "head");
    assert_eq!(e["represents"]["head"], s.b1.as_str());
    let (_, e) = get(&s.c, "/bundles/b1/explain?name=ads.example").await;
    assert_eq!(e["represents"]["kind"], "current_feeds");
    let (st, e) = get(&s.c, "/bundles/b1/explain?name=ads.example&head=0000000000000000").await;
    assert_eq!(st, StatusCode::GONE, "{e}");
    assert_eq!(e["error"]["code"], "version_not_retained");
    // A shorter prefix could name any of several versions: refused, never a guess.
    let (st, e) = get(
        &s.c,
        &format!("/bundles/b1/explain?name=ads.example&head={}", &s.b1[..15]),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{e}");
}

/// A-31: the query log lists the records a trial counted (`would_block=`), and its totals count
/// what a filter matches, by decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_lists_what_a_trial_counted_and_totals_its_filters() {
    let time = picket_core::clock::ManualTime::starting_at(
        jiff::Timestamp::now() - jiff::SignedDuration::from_secs(90),
    );
    let s = common::logs::Setup::new_at(None, &time).await;
    let now = time.now();
    time.advance(std::time::Duration::from_secs(90));
    s.post(vec![
        s.q("b-t", 1, now, "trial.example", "allow", Value::Null),
        s.q("b-t", 2, now, "ok.example", "allow", Value::Null),
        s.block("b-t", 3, now, "ads.example", "ads.example"),
    ])
    .await;
    s.drain().await;
    let (st, v) = get(&s.c, "/logs?would_block=trial-b&profile=p1").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["qname"].as_str())
        .collect();
    assert_eq!(names, vec!["trial.example"], "{v}");
    let (st, t) = get(&s.c, "/logs/totals?would_block=trial-b&profile=p1").await;
    assert_eq!(st, StatusCode::OK, "{t}");
    assert_eq!(
        (t["total"].as_u64(), t["by_decision"]["allow"].as_u64()),
        (Some(1), Some(1)),
        "{t}"
    );
    let (_, t) = get(&s.c, "/logs/totals").await;
    assert_eq!(t["total"], 3, "{t}");
    assert_eq!(t["by_decision"]["block"], 1);
    assert_eq!(t["by_decision"]["servfail"], 0, "every decision is present");
    assert_eq!(t["complete"], true);
    assert_eq!(t["most"], Value::Null, "only when asked for");
    // Over time: the same records by decision, in steps from the range's start to its end.
    let of = |t: &Value, decision: &str| -> Vec<(i64, f64)> {
        let lines = t["over_time"].as_array().unwrap();
        let line = lines
            .iter()
            .find(|l| l["labels"]["decision"] == decision)
            .unwrap();
        serde_json::from_value(line["points"].clone()).unwrap()
    };
    let (from, to) = (
        now - jiff::SignedDuration::from_mins(30),
        now + jiff::SignedDuration::from_mins(1),
    );
    let range = format!("from={}&to={}", ts(from), ts(to));
    let (_, t) = get(&s.c, &format!("/logs/totals?{range}&most=true")).await;
    assert_eq!(t["step_s"], 60, "{t}");
    for (decision, n) in [("allow", 2.0), ("block", 1.0), ("servfail", 0.0)] {
        let points = of(&t, decision);
        assert_eq!(points.len(), 32, "{decision}: {points:?}");
        let step = now.as_second() / 60 * 60;
        let here: Vec<_> = points.iter().filter(|p| p.1 > 0.0).copied().collect();
        assert_eq!(here, if n > 0.0 { vec![(step, n)] } else { vec![] }, "{decision}");
    }
    let keys = |list: &str| -> Vec<&str> {
        let items = t["most"][list].as_array().unwrap();
        items.iter().map(|i| i["key"].as_str().unwrap()).collect()
    };
    assert_eq!(
        keys("names"),
        ["ads.example", "ok.example", "trial.example"],
        "{t}"
    );
    assert_eq!(keys("blocked_names"), ["ads.example"], "{t}");
    assert_eq!(t["most"]["devices"][0]["count"], 3, "{t}");
    // The filters hold for all of it.
    let (_, t) = get(&s.c, "/logs/totals?qname=ok.example&most=true").await;
    assert_eq!(
        (t["total"].as_u64(), t["most"]["names"].as_array().unwrap().len()),
        (Some(1), 1),
        "{t}"
    );
    assert_eq!(t["most"]["blocked_names"], json!([]), "{t}");
    let (st, _) = get(&s.c, "/logs/totals?decision=maybe").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// How `match` reads a name: by itself, anywhere in the logged one, or (without it) with what is below it. The
/// totals over time name the gateway they were asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_matches_a_name_as_asked() {
    let time = picket_core::clock::ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let s = common::logs::Setup::new_at(None, &time).await;
    let now = time.now();
    time.advance(std::time::Duration::from_secs(90));
    let names = ["ads.example", "x.ads.example", "loads.example", "ads.example.net"];
    let records = (1..)
        .zip(names)
        .map(|(seq, name)| s.q("b-t", seq, now, name, "allow", Value::Null));
    s.post(records.collect()).await;
    s.drain().await;
    for (how, want) in [
        ("", vec!["ads.example", "x.ads.example"]),
        ("&match=exact", vec!["ads.example"]),
        (
            "&match=substring",
            vec!["ads.example", "ads.example.net", "loads.example", "x.ads.example"],
        ),
    ] {
        let (st, v) = get(&s.c, &format!("/logs?qname=ads.example{how}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let mut found: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qname"].as_str().unwrap())
            .collect();
        found.sort_unstable();
        assert_eq!(found, want, "{how}");
        let (_, t) = get(&s.c, &format!("/logs/totals?qname=ads.example{how}")).await;
        assert_eq!(t["total"], want.len(), "{how}: {t}");
    }
    for (query, edge) in [
        ("", Value::Null),
        ("?edge=all", Value::Null),
        (&*format!("?edge={}", s.edge.id), json!(s.edge.id)),
    ] {
        let (st, t) = get(&s.c, &format!("/logs/totals{query}")).await;
        assert_eq!(st, StatusCode::OK, "{t}");
        assert!(t["over_time"][0].is_object(), "{t}");
        assert_eq!(t["over_time"][0]["edge"], edge, "{query}: {t}");
    }
}

/// A-1 on the query log: with an hour of history kept, a range wholly before it (an exclusive
/// end at its start included) is `422 range_not_retained` with that instant, from the list and
/// the totals alike; a reversed or empty range is `400`; a range partly before it is read from its
/// start; a range in it with nothing logged is an empty answer; and totals never report `from`
/// after `to`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_ranges_wholly_before_retention_are_not_retained() {
    // Whole microseconds, as instants are written.
    let time = picket_core::clock::ManualTime::starting_at(
        jiff::Timestamp::from_microsecond(jiff::Timestamp::now().as_microsecond()).unwrap(),
    );
    let s = common::logs::Setup::new_at(Some(json!({"retention": {"short_term": "1h"}})), &time).await;
    let mins = |m: i64| jiff::SignedDuration::from_mins(m);
    // A record logged while it was kept, then aged out of the hour kept (only the wall clock
    // moves, so the session stays signed in).
    let start = time.now() - mins(50);
    s.post(vec![s.q("b-r", 1, start, "old.example", "allow", Value::Null)])
        .await;
    s.drain().await;
    assert_eq!(s.part::<i64>(start, "SELECT count(*) FROM events"), 1);
    time.step_wall(mins(30));
    let now = time.now();
    let oldest = now - mins(60);
    s.post(vec![s.q(
        "b-r",
        2,
        now - mins(1),
        "new.example",
        "allow",
        Value::Null,
    )])
    .await;
    s.drain().await;
    let at = |v: &Value| picket_core::util::parse_ts(v.as_str().unwrap()).unwrap();
    let range =
        |from: jiff::Timestamp, to: jiff::Timestamp| format!("from={}&to={}", enc(&ts(from)), enc(&ts(to)));
    for r in [
        range(start - mins(10), start + mins(10)),
        format!("{}&lookup_provider=lp", range(start - mins(10), start + mins(10))),
        range(start - mins(10), oldest),
        format!("to={}", enc(&ts(oldest))),
    ] {
        for path in ["/logs", "/logs/totals"] {
            let (st, e) = get(&s.c, &format!("{path}?{r}")).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{path}?{r}: {e}");
            assert_eq!(e["error"]["code"], "range_not_retained", "{e}");
            assert_eq!(at(&e["error"]["details"]["retained_from"]), oldest, "{e}");
        }
    }
    for r in [
        range(now - mins(5), now - mins(30)),
        range(oldest - mins(10), start - mins(10)),
        range(now - mins(5), now - mins(5)),
        range(oldest - mins(5), oldest - mins(5)),
    ] {
        for path in ["/logs", "/logs/totals"] {
            let (st, e) = get(&s.c, &format!("{path}?{r}")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path}?{r}: {e}");
        }
    }
    let names = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qname"].as_str().unwrap().to_string())
            .collect()
    };
    // Partly before what is kept: from its start, the kept record only.
    let r = range(start - mins(10), now);
    let (st, v) = get(&s.c, &format!("/logs?{r}")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["new.example"], "{v}");
    let (st, t) = get(&s.c, &format!("/logs/totals?{r}")).await;
    assert_eq!(st, StatusCode::OK, "{t}");
    assert_eq!(t["total"], 1, "{t}");
    assert_eq!((at(&t["from"]), at(&t["to"])), (oldest, now), "{t}");
    // In what is kept, with nothing logged: empty, not refused.
    let r = range(oldest + mins(5), oldest + mins(10));
    let (st, v) = get(&s.c, &format!("/logs?{r}")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(names(&v).is_empty(), "{v}");
    let (st, t) = get(&s.c, &format!("/logs/totals?{r}")).await;
    assert_eq!(st, StatusCode::OK, "{t}");
    assert_eq!(t["total"], 0, "{t}");
    assert!(at(&t["from"]) < at(&t["to"]), "{t}");
    // The default range: what is kept, to now.
    let (st, t) = get(&s.c, "/logs/totals").await;
    assert_eq!(st, StatusCode::OK, "{t}");
    assert_eq!(
        (t["total"].as_u64(), at(&t["from"]), at(&t["to"])),
        (Some(1), oldest, now),
        "{t}"
    );
}

/// A-26: a temporary allow asked for from core lifts a logged block. Core refuses what the edge
/// would refuse or revoke (not a block, bypass off, too long), answers a record's live grant
/// again rather than making a second, lists a grant in the edge's object until the edge reports
/// it (made or refused, in `applied.grants` or as the allow's record), and a revoked grant leaves
/// the list for the revoke list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_is_asked_for_from_a_logged_block() {
    use common::edge::{heartbeat, hello, send};
    let s = common::logs::Setup::new(None).await;
    s.c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let now = jiff::Timestamp::now();
    common::unifi::assign(&s.c, &s.edge, "p1", &[]).await;
    let mut lines = Vec::new();
    for (seq, name) in [
        (1, "ads.example"),
        (2, "tracker.example"),
        (3, "x.ads.example"),
        (4, "y.ads.example"),
    ] {
        let mut b = s.block("b1", seq, now, name, "ads.example");
        b["mac"] = json!(common::unifi::CLIENT);
        b["device"] = json!(common::unifi::CLIENT);
        b["network"] = json!("lan");
        b["reason"]["block_id"] = json!(format!("blk{seq}"));
        lines.push(b);
    }
    lines.push(s.q("b1", 5, now, "ok.example", "allow", json!({"step": 6})));
    s.post(lines).await;
    let (_, logs) = get(&s.c, "/logs?profile=p1&limit=10").await;
    let id_of = |name: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let grant = |record: String, duration_s: u64| {
        let c = &s.c;
        let edge = s.edge.id.clone();
        async move {
            let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
                .json(&json!({"record": record, "duration_s": duration_s}))
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    // p1 doesn't permit temporary allows (bypass is off by default).
    let (st, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    common::bundles::put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
               "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": "1h"}}),
    )
    .await;
    let (st, v) = grant(id_of("ok.example"), 600).await;
    assert_eq!(
        (st, v["error"]["code"].clone()),
        (StatusCode::CONFLICT, json!("not_a_block")),
        "{v}"
    );
    // The largest ones don't fit in a timestamp.
    for too_long in [7200, 1 << 48, u64::MAX] {
        let (st, v) = grant(id_of("ads.example"), too_long).await;
        assert_eq!(
            (st, v["error"]["code"].clone()),
            (StatusCode::CONFLICT, json!("too_long")),
            "{too_long}: {v}"
        );
    }
    let (st, _) = grant(id_of("ads.example"), 30).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    // By a clock that may be ahead, it would last too long.
    s.c.state.clock.pin(false);
    let (st, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    s.c.state.clock.pin(true);
    let (st, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["created"], true);
    let g1 = v["grant"].clone();
    assert_eq!(g1["state"], "requested");
    assert_eq!(g1["target"], "ads.example");
    assert_eq!(g1["source_addr"], "192.0.2.10");
    assert_eq!(g1["device"], common::unifi::CLIENT);
    assert_eq!(g1["block_id"], "blk1");
    let g1 = g1["id"].as_str().unwrap().to_string();
    assert!(g1.starts_with("g-") && g1.len() == 14, "{g1}");
    // Asked again: the same grant.
    let (_, v) = grant(id_of("ads.example"), 600).await;
    assert_eq!(
        (v["created"].clone(), v["grant"]["id"].clone()),
        (json!(false), json!(g1))
    );
    // The edge's object lists it.
    let c = &s.c;
    let edge = s.edge.id.clone();
    let object = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = c
            .state
            .db
            .read(move |db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT body_json FROM edge_manifests WHERE manifest_id = ?1",
                    [cur],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let listed = |o: &Value| -> Vec<String> {
        o["requests"]["granted_allows"]
            .as_array()
            .map(|a| a.iter().map(|g| g["id"].as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    };
    until("the grant listed", || async {
        listed(&object().await) == vec![g1.clone()]
    })
    .await;
    let o = object().await;
    assert_eq!(o["requests"]["granted_allows"][0]["target"], "ads.example");
    assert_eq!(o["requests"]["granted_allows"][0]["profile"], "p1");
    // A second grant, then the edge reports the first made and the second refused.
    let (_, v) = grant(id_of("tracker.example"), 600).await;
    let g2 = v["grant"]["id"].as_str().unwrap().to_string();
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["applied"] = json!({"grants": {g1.clone(): "made", g2.clone(): "bypass_off"}});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let edge_id = s.edge.id.as_str();
    let state = |id: String| async move {
        let (_, v) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id.as_str())
            .cloned()
            .unwrap()
    };
    until("the reports stored", || async {
        state(g2.clone()).await["state"] == "refused"
    })
    .await;
    assert_eq!(state(g1.clone()).await["state"], "made");
    let g2_state = state(g2.clone()).await;
    assert_eq!(g2_state["refusal"], "bypass_off");
    let alert_id = g2_state["alert_id"]
        .as_i64()
        .expect("refused grant links to temporary_allow_refused alert");
    let (_, alerts) = get(c, "/alerts?kind=temporary_allow_refused").await;
    let alert = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"].as_i64() == Some(alert_id))
        .expect("linked temporary_allow_refused alert exists");
    assert_eq!(alert["details"]["grant"], g2.as_str());
    assert_eq!(alert["details"]["name"], "tracker.example");
    assert_eq!(alert["details"]["code"], "bypass_off");
    assert!(state(g1.clone()).await["reported_at"].is_string());
    until("the object lists none", || async {
        listed(&object().await).is_empty()
    })
    .await;
    // A grant the edge reports by its allow record alone.
    let (_, v) = grant(id_of("x.ads.example"), 600).await;
    let g3 = v["grant"]["id"].as_str().unwrap().to_string();
    let exp =
        picket_api::time::format_micros(&(jiff::Timestamp::now() + jiff::SignedDuration::from_mins(10)));
    s.post(vec![
        json!({"t": "allow", "ts": common::logs::ts(jiff::Timestamp::now()), "boot": "b1", "seq": 6,
        "action": "created", "allow_id": g3, "source_addr": "192.0.2.10", "device": common::unifi::CLIENT, "kind": "dns",
        "target": "x.ads.example", "expires_at": exp, "via": "core"}),
    ])
    .await;
    until("made by its record", || async {
        state(g3.clone()).await["state"] == "made"
    })
    .await;
    let (_, ta) = get(c, "/temp-allows?state=active").await;
    assert!(
        ta["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["allow_id"] == g3.as_str()),
        "{ta}"
    );
    // A grant revoked before the edge reports it: off the list, onto the revoke list.
    let (_, v) = grant(id_of("y.ads.example"), 600).await;
    let g4 = v["grant"]["id"].as_str().unwrap().to_string();
    let r = ui(
        c,
        Method::POST,
        &format!("/edges/{}/allows/{g4}/revoke", s.edge.id),
    )
    .json(&json!({}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(state(g4.clone()).await["state"], "revoked");
    until("revoked, not granted", || async {
        let o = object().await;
        listed(&o).is_empty() && o["requests"]["revoked_allows"]["allows"] == json!([g4.clone()])
    })
    .await;
    let (_, v) = get(c, "/allow-grants?state=requested").await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
    let (_, v) = get(c, &format!("/allow-grants?record={}", enc(&id_of("ads.example")))).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
}

/// Refused temporary allow grants raise `temporary_allow_refused` alerts correlated by gateway,
/// device and request (`grant_id`), link back from `GET /allow-grants` only while the alert
/// exists, do not duplicate on repeated heartbeats, and keep distinct requests separate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_temporary_allow_grants_raise_correlated_alerts_without_duplicating() {
    use common::edge::{heartbeat, hello, send};
    let s = common::logs::Setup::new(None).await;
    s.c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    common::bundles::put_entity(
        &s.c,
        "profiles",
        "p1",
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
               "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": "1h"}}),
    )
    .await;
    let now = jiff::Timestamp::now();
    const MAC_REFUSED: &str = "02:00:00:00:00:20";
    let other_edge = common::edge::FakeEdge::registered(&s.c, "e-other").await;
    // Connect both controllers before posting reads (setting the shared secret renews controllers).
    // Only the OTHER gateway lists `MAC_REFUSED` in its client inventory initially: the grant's
    // gateway authorises `MAC_REFUSED` via its bound `lan` network and must never borrow `other_edge`'s ID.
    common::unifi::connect(&s.c, &s.edge.id).await;
    common::unifi::connect(&s.c, &other_edge.id).await;
    let at_s = picket_api::time::format_micros(&now);
    let (st, v) = common::unifi::post_read(
        &s.c,
        &other_edge,
        &json!({
            "read_id": "other-listed", "started_at": at_s, "observed_at": at_s,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s-other", "name": "default", "desc": "Other",
                "networks": [],
                "clients": [{"id": "c-other-gw", "mac": MAC_REFUSED, "name": "Other Client"}],
                "devices": [], "groups": [], "tags": []
            }
        }),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let (st, v) = common::unifi::post_read(
        &s.c,
        &s.edge,
        &json!({
            "read_id": "own-empty-clients", "started_at": at_s, "observed_at": at_s,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s-own", "name": "default", "desc": "Own",
                "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.1/24"], "enabled": true}],
                "clients": [],
                "devices": [], "groups": [], "tags": []
            }
        }),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    common::unifi::bind(
        &s.c,
        &s.edge,
        json!({"object": "lan", "profile": "p1", "additional": false}),
    )
    .await;
    let mut lines = Vec::new();
    for (seq, name) in [
        (1, "ads.example"),
        (2, "tracker.example"),
        (3, "other.ads.example"),
    ] {
        let mut b = s.block("b1", seq, now, name, "ads.example");
        b["mac"] = json!(MAC_REFUSED);
        b["device"] = json!(MAC_REFUSED);
        b["network"] = json!("lan");
        b["reason"]["block_id"] = json!(format!("blk{seq}"));
        lines.push(b);
    }
    s.post(lines).await;
    let (_, logs) = get(&s.c, "/logs?profile=p1&limit=10").await;
    let id_of = |name: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let grant = |record: String| {
        let c = &s.c;
        let edge = s.edge.id.clone();
        async move {
            let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
                .json(&json!({"record": record, "duration_s": 600}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            r.json::<Value>().await.unwrap()["grant"]["id"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let rec2 = id_of("tracker.example");
    let g1 = grant(id_of("ads.example")).await;
    let g2 = grant(rec2.clone()).await;
    let g3 = grant(id_of("other.ads.example")).await;

    let (mut ws, _) = s.edge.session(hello("b1")).await;
    async fn send_report(ws: &mut common::edge::Ws, up_ms: u64, grants: Value) {
        let mut hb = heartbeat("b1", jiff::Timestamp::now(), up_ms, 0);
        hb["applied"] = json!({"grants": grants});
        send(ws, json!({"type": "heartbeat", "data": hb})).await;
    }
    send_report(
        &mut ws,
        3000,
        json!({g1.clone(): "made", g2.clone(): "unknown_device"}),
    )
    .await;

    let c = &s.c;
    let edge_id = s.edge.id.as_str();
    let grant_of = |id: String| async move {
        let (_, v) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == id.as_str())
            .cloned()
            .unwrap()
    };
    until("g2 refused with alert", || async {
        grant_of(g2.clone()).await["state"] == "refused"
    })
    .await;

    let g1_row = grant_of(g1.clone()).await;
    assert_eq!(g1_row["state"], "made");
    assert!(
        g1_row["alert_id"].is_null(),
        "made grant has no refusal alert: {g1_row}"
    );

    let g2_row = grant_of(g2.clone()).await;
    assert!(
        g2_row["device_id"].is_null(),
        "must not fall back to another gateway's device ID: {g2_row}"
    );
    let alert2_id = g2_row["alert_id"]
        .as_i64()
        .expect("refused grant linked to verified alert");
    let (st, detail) = get(&s.c, &format!("/alerts/{alert2_id}")).await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert!(
        detail["device_id"].is_null(),
        "alert must not fall back to another gateway's device ID: {detail}"
    );
    assert_eq!(detail["alert"]["kind"], "temporary_allow_refused");
    assert_eq!(detail["alert"]["edge"], edge_id);
    assert_eq!(detail["alert"]["count"], 1);
    assert_eq!(detail["alert"]["details"]["grant"], g2);
    assert_eq!(detail["alert"]["details"]["record"], rec2);
    assert_eq!(detail["alert"]["details"]["device"], MAC_REFUSED);
    assert_eq!(detail["alert"]["details"]["name"], "tracker.example");
    assert_eq!(detail["alert"]["details"]["code"], "unknown_device");
    assert!(
        detail["alert"]["details"]["reason"]
            .as_str()
            .is_some_and(|r| !r.is_empty())
    );

    // Once the grant's own gateway lists `MAC_REFUSED`, both grant and alert resolve its own ID.
    let at_s2 = picket_api::time::format_micros(&jiff::Timestamp::now());
    let (st, v) = common::unifi::post_read(
        &s.c,
        &s.edge,
        &json!({
            "read_id": "own-with-client", "started_at": at_s2, "observed_at": at_s2,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s-own", "name": "default", "desc": "Own",
                "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.1/24"], "enabled": true}],
                "clients": [{"id": "c-own-gw", "mac": MAC_REFUSED, "name": "Own Client", "network_id": "lan", "ips": ["192.0.2.10"], "active": true}],
                "devices": [], "groups": [], "tags": []
            }
        }),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    assert_eq!(grant_of(g2.clone()).await["device_id"], json!("c-own-gw"));
    let (_, detail_own) = get(&s.c, &format!("/alerts/{alert2_id}")).await;
    assert_eq!(detail_own["device_id"], json!("c-own-gw"));

    // Repeating the same refusal report must not duplicate or re-count the alert.
    // A second distinct refused grant (`g3`) on the same gateway and device gets its own alert.
    send_report(
        &mut ws,
        6000,
        json!({g2.clone(): "unknown_device", g3.clone(): "max_active"}),
    )
    .await;
    until("g3 refused with distinct alert", || async {
        grant_of(g3.clone()).await["state"] == "refused"
    })
    .await;
    let g3_row = grant_of(g3.clone()).await;
    let alert3_id = g3_row["alert_id"].as_i64().expect("g3 has its own alert");
    assert_ne!(alert2_id, alert3_id, "distinct requests must not share one alert");
    let (_, detail2_after) = get(&s.c, &format!("/alerts/{alert2_id}")).await;
    assert_eq!(
        detail2_after["alert"]["count"], 1,
        "repeated heartbeat did not re-raise"
    );

    // Deleting the alert clears `alert_id` on `GET /allow-grants`.
    let del = ui(&s.c, Method::DELETE, &format!("/alerts/{alert2_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    assert!(
        grant_of(g2.clone()).await["alert_id"].is_null(),
        "deleted alert must not stay linked"
    );
    assert_eq!(grant_of(g3.clone()).await["alert_id"], json!(alert3_id));
}

/// A core whose clock was `step` ahead at the moment in which an allow for 10 minutes was asked for, and
/// is right again.
async fn asked_with_the_clock_ahead(
    step: jiff::SignedDuration,
) -> (picket_core::clock::ManualTime, common::logs::Setup) {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(1200));
    common::unifi::assign(c, &s.edge, "p1", &[]).await;
    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut b = s.block("b1", 1, at, "ads.example", "ads.example");
    b["mac"] = json!(common::unifi::CLIENT);
    b["device"] = json!(common::unifi::CLIENT);
    b["network"] = json!("lan");
    b["reason"]["block_id"] = json!("blk1");
    s.post(vec![b]).await;
    let (_, logs) = get(c, "/logs?profile=p1&limit=10").await;
    let record = logs["items"][0]["id"].as_str().expect("the block's record");
    let profile = json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
        "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": "1h"}});
    common::bundles::put_entity(c, "profiles", "p1", profile).await;
    time.step_wall(step);
    let r = ui(c, Method::POST, &format!("/edges/{}/allows", s.edge.id))
        .json(&json!({"record": record, "duration_s": 600}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    time.step_wall(-step);
    (time, s)
}

/// An allow asked for in a moment in which core's clock ran ahead still waits for its edge once the clock is
/// right, though nothing had looked at the clock in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_asked_for_with_the_clock_ahead_waits_once_it_is_right() {
    let (time, s) = asked_with_the_clock_ahead(jiff::SignedDuration::from_mins(2)).await;
    let c = &s.c;
    for (after, state) in [(0, "requested"), (599, "requested"), (122, "expired")] {
        time.advance(std::time::Duration::from_secs(after));
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        let (_, list) = get(c, "/allow-grants").await;
        assert_eq!(list["items"][0]["state"], state, "{after}: {list}");
    }
}

/// The alert of a waiting allow that a change refused comes though the request that saved the change ended
/// before it raised it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_allows_alert_comes_though_the_change_was_cut_off() {
    let (time, s) = asked_with_the_clock_ahead(jiff::SignedDuration::ZERO).await;
    let c = &s.c;
    let now = time.now();
    let edges = c.state.db.write(move |c| {
        let tx = c.transaction()?;
        let mut model = picket_core::config::store::load_model(&tx)?;
        model.profiles.remove("p1");
        let edges = picket_core::edges::grants::recheck_pending_in(&tx, &model, now)?;
        tx.commit()?;
        Ok::<_, anyhow::Error>(edges)
    });
    assert_eq!(edges.await.unwrap(), std::slice::from_ref(&s.edge.id));
    for _ in 0..2 {
        picket_core::edges::status::watch_once(&c.state).await.unwrap();
        let (_, alerts) = get(c, "/alerts?kind=temporary_allow_refused").await;
        assert_eq!(alerts["items"].as_array().unwrap().len(), 1, "{alerts}");
        let (_, list) = get(c, "/allow-grants").await;
        assert_eq!(alerts["items"][0]["count"], 1, "{alerts}");
        assert_eq!(list["items"][0]["alert_id"], alerts["items"][0]["id"], "{list}");
    }
}

/// The edge is told how long an allow was asked for, whatever core's clock said then, and core shows the
/// end that the edge gave it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_asked_for_with_the_clock_ahead_ends_when_its_edge_says() {
    use common::edge::{heartbeat, hello, send};
    for hours in [0, 10] {
        let (time, s) = asked_with_the_clock_ahead(jiff::SignedDuration::from_hours(hours)).await;
        let c = &s.c;
        c.state.edges.publisher.render(&c.state, None).await.unwrap();
        let (_, _, manifest) = s.edge.manifest(None).await;
        let sent = &manifest["requests"]["granted_allows"][0];
        assert_eq!(sent["duration_s"], 600, "{hours}: {sent}");
        let ahead = sent["expires_at"].as_i64().unwrap() - time.now().as_second();
        assert_eq!((ahead + 1800) / 3600, hours, "{sent}");

        let id = sent["id"].as_str().unwrap();
        let end = time.now() + jiff::SignedDuration::from_secs(600);
        s.post(vec![
            json!({"t": "allow", "ts": picket_core::util::ts(&time.now()), "boot": "b1", "seq": 9,
            "action": "created", "allow_id": id, "source_addr": "192.0.2.10", "kind": "dns",
            "target": "ads.example", "expires_at": picket_core::util::ts(&end), "via": "core"}),
        ])
        .await;
        let (mut ws, _) = s.edge.session(hello("b1")).await;
        let mut hb = heartbeat("b1", time.now(), 3000, 0);
        hb["applied"] = json!({"grants": {id: "made"}});
        send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
        let grant = || async { get(c, "/allow-grants").await.1["items"][0].clone() };
        until("the allow made", || async { grant().await["state"] == "made" }).await;
        let g = grant().await;
        assert_eq!(g["allow_state"], "active", "{hours}: {g}");
        assert_eq!(g["allow_expires_at"], picket_core::util::ts(&end), "{hours}: {g}");
        // While core's clock is ahead for a moment it still counts as active, so that it can be revoked: the
        // edge says when it has ended.
        let hour = jiff::SignedDuration::from_hours(1);
        c.state.clock.last_step();
        time.step_wall(hour);
        assert_eq!(grant().await["allow_state"], "active", "{hours}");
        let (_, active) = get(c, "/temp-allows?state=active").await;
        assert_eq!(active["items"][0]["allow_id"], id, "{hours}: {active}");
        time.step_wall(-hour);
        // Without its word, the clock counts once it has been steady.
        assert_eq!(grant().await["allow_state"], "active", "{hours}");
        time.advance(std::time::Duration::from_secs(1800));
        assert_eq!(grant().await["allow_state"], "active", "{hours}");
        time.advance(std::time::Duration::from_secs(1800));
        let g = grant().await;
        assert_eq!(g["allow_state"], "expired", "{hours}: {g}");
    }
}

/// A-26: a grant revoked while its edge is offline stays revoked once the revoke's
/// temporary-allow row goes with retention (72 h after the edge acknowledged the revoke list,
/// while the grant runs for days more): the grant stores the revoke, so the edge's object never
/// lists it again. Deleting the edge deletes its grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_grant_stays_revoked_past_temp_allow_retention() {
    use common::edge::{heartbeat, hello, send};
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    // Before now: a log search's range ends at now, exclusive, and the clock stands still.
    common::unifi::assign(c, &s.edge, "p1", &[]).await;
    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut b = s.block("b1", 1, at, "ads.example", "ads.example");
    b["mac"] = json!(common::unifi::CLIENT);
    b["device"] = json!(common::unifi::CLIENT);
    b["network"] = json!("lan");
    b["reason"]["block_id"] = json!("blk1");
    s.post(vec![b]).await;
    let (_, logs) = get(c, "/logs?profile=p1&limit=10").await;
    let record = logs["items"][0]["id"]
        .as_str()
        .expect("the block's record")
        .to_string();
    let bypass = |max: &str| {
        json!({"id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
               "ttl": {"min": 30, "max": 120}, "temporary_allows": {"self_service": true, "max_duration": max}})
    };
    let r = ui(c, Method::PUT, "/settings")
        .json(&json!({"retention": {"short_term": "1d"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    common::bundles::put_entity(c, "profiles", "p1", bypass("3d")).await;
    let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
        .json(&json!({"record": record, "duration_s": 3 * 24 * 3600}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let g = r.json::<Value>().await.unwrap()["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let object = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = s
            .scalar_core(&format!(
                "SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"
            ))
            .await;
        (cur, serde_json::from_str::<Value>(&body).unwrap())
    };
    let listed = |o: &Value| o["requests"]["granted_allows"].as_array().map_or(0, Vec::len);
    until("the grant listed", || async { listed(&object().await.1) == 1 }).await;
    // Revoked while the edge is offline (it has no session).
    let r = ui(c, Method::POST, &format!("/edges/{edge}/allows/{g}/revoke"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let request_id = r.json::<Value>().await.unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    until("revoked, not granted", || async {
        let (_, o) = object().await;
        listed(&o) == 0 && o["requests"]["revoked_allows"]["allows"] == json!([g.clone()])
    })
    .await;
    // The edge comes back and applies the revoke list (it never knew the grant's allow).
    let (mut ws, _) = s.edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({"revoked_allows": request_id});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("the revoke acknowledged", || async {
        s.scalar_core::<i64>("SELECT count(*) FROM temp_allows WHERE revoke_acked_at IS NOT NULL")
            .await
            == 1
    })
    .await;
    // Past temporary-allow retention (1d): the revoke's row goes, the grant (2 days left) stays. The
    // wall clock steps: UI sessions and timers run on the monotonic one.
    time.step_wall(jiff::SignedDuration::from_hours(25));
    // Nothing goes for its age until the clock has been steady for an hour.
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(3600));
    common::logs::run_retention(c).await;
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM temp_allows").await,
        0,
        "the revoke's row went"
    );
    assert_eq!(
        s.scalar_core::<i64>("SELECT count(*) FROM edge_grants").await,
        1,
        "the grant is kept"
    );
    // A change re-renders the edge's object: the grant stays off it.
    let (before, _) = object().await;
    common::bundles::put_entity(c, "profiles", "p1", bypass("2d")).await;
    until("the object re-rendered", || async { object().await.0 != before }).await;
    let (_, o) = object().await;
    assert_eq!(
        listed(&o),
        0,
        "a revoked grant never comes back: {}",
        o["requests"]["granted_allows"]
    );
    let (_, v) = get(c, &format!("/allow-grants?edge={edge}")).await;
    assert_eq!(v["items"][0]["id"], g.as_str(), "{v}");
    assert_eq!(v["items"][0]["state"], "revoked", "{v}");
    // Deleting the edge deletes its grants: an edge added later under its id gets none.
    drop(ws);
    let r = ui(c, Method::DELETE, &format!("/edges/{edge}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(s.scalar_core::<i64>("SELECT count(*) FROM edge_grants").await, 0);
    let (_, v) = get(c, "/allow-grants").await;
    assert!(v["items"].as_array().unwrap().is_empty(), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn granted_allow_carries_blocked_query_link_index() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    common::unifi::assign(c, &s.edge, "p1", &[]).await;
    let at = time.now() - jiff::SignedDuration::from_secs(1);

    let mut with_link = s.block("b1", 1, at, "linked.example", "linked.example");
    with_link["mac"] = json!(common::unifi::CLIENT);
    with_link["device"] = json!(common::unifi::CLIENT);
    with_link["network"] = json!("lan");
    with_link["reason"]["block_id"] = json!("blk-link");
    with_link["link"] = json!(42);
    let mut no_link = s.block("b1", 2, at, "unlinked.example", "unlinked.example");
    no_link["mac"] = json!(common::unifi::CLIENT);
    no_link["device"] = json!(common::unifi::CLIENT);
    no_link["network"] = json!("lan");
    no_link["reason"]["block_id"] = json!("blk-none");
    no_link["link"] = json!(0);
    s.post(vec![with_link, no_link]).await;

    let (_, logs) = get(c, "/logs?profile=p1&limit=10").await;
    let items = logs["items"].as_array().unwrap();
    let id_of = |q: &str| {
        items.iter().find(|i| i["qname"] == q).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let bypass = json!({
        "id": "p1", "name": "p1", "block": ["b1"], "trial_bundles": ["trial-b"],
        "ttl": {"min": 30, "max": 120},
        "temporary_allows": {"self_service": true, "max_duration": "1h"}
    });
    common::bundles::put_entity(c, "profiles", "p1", bypass).await;

    for (q, expected_link) in [("linked.example", Some(42u32)), ("unlinked.example", None)] {
        let r = ui(c, Method::POST, &format!("/edges/{edge}/allows"))
            .json(&json!({"record": id_of(q), "duration_s": 300}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{q}");
        let g = r.json::<Value>().await.unwrap()["grant"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let manifest = || async {
            let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
            let body: String = s
                .scalar_core(&format!(
                    "SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"
                ))
                .await;
            serde_json::from_str::<Value>(&body).unwrap()
        };
        until("grant listed with expected link", || async {
            let m = manifest().await;
            m["requests"]["granted_allows"]
                .as_array()
                .is_some_and(|a| a.iter().any(|item| item["id"] == g.as_str()))
        })
        .await;
        let m = manifest().await;
        let entry = m["requests"]["granted_allows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == g.as_str())
            .unwrap();
        match expected_link {
            Some(link) => assert_eq!(entry["link"], json!(link), "{entry}"),
            None => assert!(entry.get("link").is_none(), "link=0 must be omitted: {entry}"),
        }
    }
}

/// #249: host swap series carry host scope, split disk vs. zram lines, report size limits when
/// non-zero, and older heartbeats without swap fields omit them rather than reporting zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_swap_series_have_host_scope_and_split_backings() {
    use common::edge::{heartbeat, hello};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "ucg").await;
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["host"] = json!({
        "mem_total": 3_000_000_000u64,
        "swap_disk_size": 2_000_000_000u64,
        "swap_disk_used": 1_100_000_000u64,
        "swap_zram_size": 1_500_000_000u64,
        "swap_zram_used": 0u64,
        "zram_mem_used": 12_288u64,
    });
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;

    let query = || async {
        get(
            &c,
            &format!(
                "/metrics?series=host_swap_size,host_swap_used,host_zram_mem_used,core_host_swap_size,core_host_swap_used,core_host_zram_mem_used&window=1h&edge={}",
                edge.id
            ),
        )
        .await
    };
    until("the swap heartbeat stored", || async {
        let (_, chart) = query().await;
        chart["series"]
            .as_array()
            .is_some_and(|s| s.iter().any(|l| l["name"] == "host_swap_used"))
    })
    .await;

    let (st, chart) = query().await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    for name in [
        "host_swap_size",
        "host_swap_used",
        "host_zram_mem_used",
        "core_host_swap_size",
        "core_host_swap_used",
        "core_host_zram_mem_used",
    ] {
        assert_eq!(chart["scopes"][name], "host", "scope for {name}: {chart}");
    }
    let series = chart["series"].as_array().unwrap();
    let has_line = |name: &str, backing: Option<&str>| {
        series.iter().any(|l| {
            l["name"] == name
                && match backing {
                    Some(b) => l["labels"]["backing"] == b,
                    None => l["labels"].as_object().is_some_and(serde_json::Map::is_empty),
                }
        })
    };
    assert!(has_line("host_swap_size", Some("disk")), "{chart}");
    assert!(has_line("host_swap_size", Some("zram")), "{chart}");
    assert!(has_line("host_swap_used", Some("disk")), "{chart}");
    assert!(has_line("host_swap_used", Some("zram")), "{chart}");
    assert!(has_line("host_zram_mem_used", None), "{chart}");

    let limits: Vec<&Value> = chart["boundaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["series"] == "host_swap_used" && b["kind"] == "limit")
        .collect();
    assert_eq!(limits.len(), 2, "{limits:?}");
    assert!(
        limits
            .iter()
            .any(|b| b["label"] == "Disk swap size" && b["value"] == 2_000_000_000.0),
        "{limits:?}"
    );
    assert!(
        limits
            .iter()
            .any(|b| b["label"] == "Zram swap size" && b["value"] == 1_500_000_000.0),
        "{limits:?}"
    );

    // An older edge that omits swap fields produces no swap points or swap limit boundaries.
    let older = FakeEdge::registered(&c, "legacy").await;
    let (mut ws2, _) = older.session(hello("b1")).await;
    let mut hb2 = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb2["host"] = json!({"mem_total": 1_000_000_000u64});
    common::edge::send(&mut ws2, json!({"type": "heartbeat", "data": hb2})).await;
    until("legacy heartbeat stored", || async {
        let (_, ch) = get(
            &c,
            &format!("/metrics?series=host_mem_size&window=1h&edge={}", older.id),
        )
        .await;
        ch["series"].as_array().is_some_and(|s| !s.is_empty())
    })
    .await;
    let (st, ch) = get(
        &c,
        &format!(
            "/metrics?series=host_swap_size,host_swap_used,host_zram_mem_used&window=1h&edge={}",
            older.id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    assert!(ch["series"].as_array().unwrap().is_empty(), "{ch}");
    assert!(ch["boundaries"].as_array().unwrap().is_empty(), "{ch}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn firewall_set_series_split_by_set_and_bound_per_set() {
    use common::edge::{heartbeat, hello};
    let c = core().await;
    let edge = FakeEdge::registered(&c, "ucg-fw").await;
    let (mut ws, _) = edge.session(hello("b1")).await;
    let mut hb = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb["fw"] = json!({
        "sets": {
            "picket4": {"entries": 262_144u64, "max": 262_144u64},
            "picket6": {"entries": 0u64, "max": 262_144u64},
            "picket-g4": {"entries": 0u64, "max": 262_144u64},
            "picket-g6": {"entries": 0u64, "max": 262_144u64},
        },
        "rejects": 5u64,
        "mon_rejects": 0u64,
    });
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;

    let query = || async {
        get(
            &c,
            &format!("/metrics?series=fw.entries,fw.max&window=1h&edge={}", edge.id),
        )
        .await
    };
    until("the firewall heartbeat stored", || async {
        let (_, chart) = query().await;
        chart["series"]
            .as_array()
            .is_some_and(|s| s.iter().any(|l| l["name"] == "fw.entries"))
    })
    .await;

    let (st, chart) = query().await;
    assert_eq!(st, StatusCode::OK, "{chart}");
    let series = chart["series"].as_array().unwrap();
    for set in ["picket4", "picket6", "picket-g4", "picket-g6"] {
        assert!(
            series
                .iter()
                .any(|l| l["name"] == "fw.entries" && l["labels"]["set"] == set),
            "missing fw.entries for {set}: {chart}"
        );
        assert!(
            series
                .iter()
                .any(|l| l["name"] == "fw.max" && l["labels"]["set"] == set),
            "missing fw.max for {set}: {chart}"
        );
    }
    let last_val = |name: &str, set: &str| {
        series
            .iter()
            .find(|l| l["name"] == name && l["labels"]["set"] == set)
            .and_then(|l| l["points"].as_array())
            .and_then(|pts| pts.iter().rev().find_map(|p| p[1].as_f64()))
    };
    assert_eq!(last_val("fw.entries", "picket4"), Some(262_144.0));
    assert_eq!(last_val("fw.entries", "picket6"), Some(0.0));
    assert_eq!(last_val("fw.max", "picket4"), Some(262_144.0));

    // All four sets share max=262_144: one per-set limit line at 262_144 (never the 4x sum).
    let limits: Vec<&Value> = chart["boundaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["series"] == "fw.entries" && b["kind"] == "limit")
        .collect();
    assert_eq!(limits.len(), 1, "{limits:?}");
    assert_eq!(limits[0]["label"], "Firewall set size");
    assert_eq!(limits[0]["value"], 262_144.0);

    // Differing set caps on another edge emit one labelled limit per set.
    let mixed = FakeEdge::registered(&c, "ucg-mixed").await;
    let (mut ws2, _) = mixed.session(hello("b1")).await;
    let mut hb2 = heartbeat("b1", jiff::Timestamp::now(), 3000, 0);
    hb2["fw"] = json!({
        "sets": {
            "picket4": {"entries": 100u64, "max": 65_536u64},
            "picket6": {"entries": 50u64, "max": 262_144u64},
        },
        "rejects": 0u64,
        "mon_rejects": 0u64,
    });
    common::edge::send(&mut ws2, json!({"type": "heartbeat", "data": hb2})).await;
    until("mixed firewall heartbeat stored", || async {
        let (_, ch) = get(
            &c,
            &format!("/metrics?series=fw.entries&window=1h&edge={}", mixed.id),
        )
        .await;
        ch["series"]
            .as_array()
            .is_some_and(|s| s.iter().any(|l| l["name"] == "fw.entries"))
    })
    .await;
    let (st, ch) = get(
        &c,
        &format!("/metrics?series=fw.entries&window=1h&edge={}", mixed.id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ch}");
    let mixed_limits: Vec<&Value> = ch["boundaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["series"] == "fw.entries" && b["kind"] == "limit")
        .collect();
    assert_eq!(mixed_limits.len(), 2, "{mixed_limits:?}");
    assert!(
        mixed_limits
            .iter()
            .any(|b| b["label"] == "Firewall set size (picket4)" && b["value"] == 65_536.0),
        "{mixed_limits:?}"
    );
    assert!(
        mixed_limits
            .iter()
            .any(|b| b["label"] == "Firewall set size (picket6)" && b["value"] == 262_144.0),
        "{mixed_limits:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profile_dns_name_can_be_edited_independently_of_id() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "gateway").await;
    // Omitting dns_name on creation defaults it to id.
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["entity"]["id"], "kids");
    assert_eq!(out["entity"]["dns_name"], "kids");

    let (st, resolved) = get(&c, "/profiles/kids/resolved").await;
    assert_eq!(st, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["stored"]["dns_name"], "kids");
    assert_eq!(resolved["effective"]["dns_name"], "kids");
    assert!(resolved["inherited"].get("dns_name").is_none());
    assert!(resolved["provenance"].get("dns_name").is_none());

    // Edit dns_name separately from id: id stays, effects target the edge, and the edge config
    // carries the updated dns_name under the unchanged profile id.
    let mut stored = resolved["stored"].clone();
    stored["dns_name"] = json!("children");
    let (st, out) = send(&c, Method::PUT, "/profiles/kids", stored).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["entity"]["id"], "kids");
    assert_eq!(out["entity"]["dns_name"], "children");
    assert_eq!(out["effects"]["edges"], json!([edge.id]), "{out}");

    let target = out["effects"]["edge_configs"][&edge.id]
        .as_str()
        .expect("edge config id")
        .to_string();
    let cfg_path = format!("/objects/configs/{}/{target}.json", edge.fp_path);
    common::bundles::wait("edge config published with updated dns_name", || async {
        let r = edge.get(&cfg_path).await;
        if !r.status().is_success() {
            return false;
        }
        let body: Value = r.json().await.unwrap();
        body["profiles"]["kids"]["dns_name"] == "children"
    })
    .await;

    // Another profile cannot take a duplicate or invalid dns_name, regardless of id sort order,
    // but may take the old one.
    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "adults", "name": "Adults", "dns_name": "children"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    assert!(
        out["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "adults" && i["code"] == "duplicate_dns_name"),
        "{out}"
    );

    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "teens", "name": "Teens", "dns_name": "Bad_Name"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    assert_eq!(out["error"]["issues"][0]["code"], "bad_dns_name");

    let (st, out) = send(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "teens", "name": "Teens", "dns_name": "kids"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["entity"]["id"], "teens");
    assert_eq!(out["entity"]["dns_name"], "kids");

    // Journal records the dns_name change.
    let (st, changes) = get(&c, "/config-changes?entity=profile&entity_id=kids&limit=5").await;
    assert_eq!(st, StatusCode::OK, "{changes}");
    assert!(
        changes["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["diff"]["changes"]["dns_name"] == json!({"before": "kids", "after": "children"})),
        "{changes}"
    );
}

/// #2488: while core holds an edge's newest config back, a grant must be permitted by the one the edge
/// runs too. #2496: a lookup scope that names a bundle without a build is such a hold, but not for a new
/// edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_during_a_hold_is_judged_by_the_config_the_edge_runs() {
    use picket_core::edges::publish::HeldReason;
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    let publisher = &c.state.edges.publisher;
    const MAC: &str = "02:00:00:00:00:44";
    let profile = |id: &'static str, allows: Value, lookups: Value| async move {
        let body = json!({"id": id, "name": id, "block": ["b1"], "temporary_allows": allows,
            "lookup_providers": lookups});
        common::bundles::put_entity(c, "profiles", id, body).await;
    };
    let up_to = |max: &str| json!({"self_service": true, "max_duration": max});
    profile("p1", up_to("10m"), json!([])).await;
    profile("p2", json!({"self_service": false}), json!([])).await;
    common::unifi::connect(c, &edge).await;
    time.step_wall(jiff::SignedDuration::from_secs(1));
    let at = picket_api::time::format_micros(&time.now());
    let read = json!({
        "read_id": "r-1", "started_at": at, "observed_at": at, "clock_synced": true, "complete": true,
        "capabilities": {"groups": true, "tags": true, "adoption": true},
        "site": {
            "id": "s1", "name": "default", "desc": "Home",
            "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate",
                "subnets": ["192.0.2.1/24"], "enabled": true}],
            "clients": [{"id": "c-a", "mac": MAC, "name": "Tablet", "network_id": "lan",
                "ips": ["192.0.2.20"], "active": true}],
            "devices": [], "groups": [], "tags": []
        }
    });
    let (st, v) = common::unifi::post_read(c, &s.edge, &read).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    for (id, additional) in [("p1", false), ("p2", true)] {
        let b = json!({"object": "lan", "profile": id, "additional": additional});
        common::unifi::bind(c, &s.edge, b).await;
    }
    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let blocked = |seq: u64, name: &str, profile: &str| {
        let mut q = s.block("b1", seq, at, name, name);
        q["profile"] = json!(profile);
        q["source_addr"] = json!("192.0.2.20");
        q["mac"] = json!(MAC);
        q["network"] = json!("lan");
        q["reason"]["block_id"] = json!(format!("blk-{seq}"));
        q
    };
    s.post(vec![
        blocked(1, "short.example", "p1"),
        blocked(2, "long.example", "p1"),
        blocked(3, "off.example", "p2"),
    ])
    .await;
    let (_, logs) = get(c, "/logs?limit=10").await;
    let record = |name: &str| {
        let items = logs["items"].as_array().unwrap();
        let r = items.iter().find(|r| r["qname"] == name).unwrap();
        r["id"].as_str().unwrap().to_owned()
    };
    let grant = |name: &str, duration_s: u64| {
        let body = json!({"record": record(name), "duration_s": duration_s});
        let path = format!("/edges/{edge}/allows");
        async move { common::unifi::send_ui(c, Method::POST, &path, Some(body)).await }
    };

    let (_ws, _) = s.edge.session(common::edge::hello("b1")).await;

    // Held: the scope of a new lookup names a bundle that has no build.
    common::bundles::put_entity(
        c,
        "bundles",
        "unbuilt",
        json!({"id": "unbuilt", "name": "unbuilt", "purpose": "lookup_scope", "feeds": []}),
    )
    .await;
    s.without_head("unbuilt").await;
    common::settled(c).await;
    publisher.render(&c.state, None).await.unwrap();
    let before = publisher.current(&edge).unwrap();
    common::bundles::put_entity(
        c,
        "lookup-providers",
        "lp",
        json!({"id": "lp", "name": "lp", "module": "http_json", "recheck": {"enabled": false},
            "config": {"url": "https://lookup.example/{domain}",
                "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "scope": {"include_bundles": [], "exclude_bundles": ["unbuilt"]}}),
    )
    .await;
    let lookups = json!([{"provider": "lp", "timing": "before_answer"}]);
    profile("p1", up_to("2h"), lookups).await;
    profile("p2", up_to("2h"), json!([])).await;
    publisher.render(&c.state, None).await.unwrap();
    let (served, decision) = publisher.served(&edge);
    assert_eq!(served.unwrap().config_id, before.config_id, "it keeps its config");
    let held = decision.held.unwrap();
    assert_eq!(held.reason, HeldReason::UnbuiltBundle);
    assert!(held.message.contains("unbuilt,"), "{}", held.message);
    // It gets another name meanwhile.
    common::bundles::rename(c, "bundles", "unbuilt", "Names to look up").await;
    let why = held.message.to_string().replace("unbuilt,", "Names to look up,");
    // A new edge gets its first config all the same.
    let new = FakeEdge::registered(c, "new").await;
    let (_new_ws, _) = new.session(common::edge::hello("new")).await;
    publisher.render(&c.state, None).await.unwrap();
    let served = publisher.current(&new.id).unwrap();
    assert_eq!(served.missing_heads, ["unbuilt"]);
    assert!(served.config.lookup_providers.contains_key("lp"));
    assert_eq!(publisher.served(&new.id).1.held, None, "nor do later ones wait");

    // What the running config permits goes out. The rest is refused at once, with the hold as the reason.
    let (st, v) = grant("short.example", 600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    publisher.render(&c.state, None).await.unwrap();
    let sent = publisher.current(&edge).unwrap();
    assert_eq!(sent.config_id, before.config_id);
    assert_eq!(
        json!(sent.manifest.requests.granted_allows[0].id),
        v["grant"]["id"]
    );
    for (name, limit) in [
        ("long.example", "at most 600 seconds"),
        ("off.example", "doesn't permit"),
    ] {
        let (st, v) = grant(name, 3600).await;
        assert_eq!(st, StatusCode::CONFLICT, "{name}: {v}");
        assert_eq!(v["error"]["code"], "config_held", "{name}: {v}");
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.contains(limit) && message.contains(&why), "{v}");
    }
    let (_, d) = get(c, &format!("/logs/{}", enc(&record("long.example")))).await;
    assert_eq!(d["temporary_allow"]["max_duration_s"], 600, "{d}");
    let (_, d) = get(c, &format!("/logs/{}", enc(&record("off.example")))).await;
    assert_eq!(d["temporary_allow"]["eligible"], false, "{d}");

    // The first build ends the hold.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET head_id = (SELECT head_id FROM bundle_versions
                     WHERE bundle_id = 'unbuilt') WHERE bundle_id = 'unbuilt'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    for name in ["long.example", "off.example"] {
        let (st, v) = grant(name, 3600).await;
        assert_eq!(st, StatusCode::OK, "{name}: {v}");
    }
    assert_eq!(publisher.served(&edge).1.held, None);
}

/// Issue #1059: `POST /edges/{id}/allows` enforces governing profiles, duration bounds (1m–72h, 0s deny),
/// verified UniFi identity, stale records, and offline-gateway policy rechecks across profile edits,
/// UniFi binding changes, and inventory moves, raising linked refusal alerts and supporting revoke/expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allow_grants_enforce_governing_profiles_policy_rechecks_and_stale_records() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let fake_edge = &s.edge;
    let edge = fake_edge.id.clone();
    let other_edge = common::edge::FakeEdge::registered(c, "e-other").await;

    // Single-switch 72h profile (p1), tighter governing profile (p2, 1h), disabled profile (strict), and 0s-denied profile.
    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"], "trial_bundles": ["trial-b"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "72h"}
        }),
    )
    .await;
    let put_new_profile = |id: &str, ta: Value| {
        let id = id.to_owned();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                Method::POST,
                "/profiles",
                Some(json!({
                    "id": id, "name": id, "block": ["b1"],
                    "ttl": {"min": 30, "max": 120},
                    "temporary_allows": ta
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{id}: {v}");
        }
    };
    common::bundles::put_entity(
        c,
        "profiles",
        "p2",
        json!({
            "id": "p2", "name": "p2", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": false, "max_duration": "1h"}
        }),
    )
    .await;
    put_new_profile("strict", json!({"self_service": false})).await;
    put_new_profile(
        "zero-deny",
        json!({"self_service": true, "ips": true, "max_duration": "0s"}),
    )
    .await;

    const MAC_A: &str = "02:00:00:00:00:44";
    const GATEWAY: &str = "02:00:00:00:00:01";
    common::unifi::connect(c, &edge).await;
    let upload_inventory = |read_id: &str, client_net: &str, client_ip: &str| {
        time.step_wall(jiff::SignedDuration::from_secs(1));
        let at = picket_api::time::format_micros(&time.now());
        let read = json!({
            "read_id": read_id, "started_at": at, "observed_at": at,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s1", "name": "default", "desc": "Home",
                "networks": [
                    {"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.1/24"], "enabled": true},
                    {"id": "guest", "name": "Guest", "purpose": "corporate", "subnets": ["10.9.0.1/24"], "enabled": true}
                ],
                "clients": [
                    {"id": "c-a", "mac": MAC_A, "name": "Tablet", "network_id": client_net, "ips": [client_ip], "active": true}
                ],
                "devices": [{"id": "d-1", "mac": GATEWAY, "name": "Gateway", "type": "udm", "adoption": "adopted",
                             "is_gateway": true, "connected": true}],
                "groups": [],
                "tags": [{"id": "t-1", "name": "Picket:Default:p1", "members": [GATEWAY]}]
            }
        });
        async move {
            let (st, v) = common::unifi::post_read(c, fake_edge, &read).await;
            assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        }
    };
    upload_inventory("r-1", "lan", "192.0.2.20").await;
    // Bind LAN default -> p2 (1h max), additional named -> p1 (72h max).
    let lan_default = common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "p2", "additional": false}),
    )
    .await;
    let lan_default_id = lan_default["id"].as_str().unwrap().to_string();
    let lan_p1 = common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "p1", "additional": true}),
    )
    .await;
    let lan_p1_id = lan_p1["id"].as_str().unwrap().to_string();
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "guest", "profile": "none", "additional": false}),
    )
    .await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blk_no_mac = s.block("b1", 1, at, "nomac.example", "nomac.example");
    blk_no_mac["device"] = Value::Null;
    blk_no_mac["reason"]["block_id"] = json!("blk-nomac");
    let mut blk_named = s.block("b1", 2, at, "ads.example", "ads.example");
    blk_named["source_addr"] = json!("192.0.2.20");
    blk_named["mac"] = json!(MAC_A);
    blk_named["device"] = Value::Null;
    blk_named["network"] = json!("lan");
    blk_named["reason"]["block_id"] = json!("blk-named");
    let mut blk_zero = s.block("b1", 3, at, "zero.example", "zero.example");
    blk_zero["profile"] = json!("zero-deny");
    blk_zero["source_addr"] = json!("192.0.2.20");
    blk_zero["mac"] = json!(MAC_A);
    blk_zero["network"] = json!("lan");
    blk_zero["reason"]["block_id"] = json!("blk-zero");
    let mut blk_gateway = s.block("b1", 4, at, "gateway.example", "gateway.example");
    blk_gateway["mac"] = json!(GATEWAY);
    blk_gateway["reason"]["block_id"] = json!("blk-gateway");
    s.post(vec![blk_no_mac, blk_named, blk_zero, blk_gateway]).await;

    let (_, logs) = get(c, "/logs?limit=10").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let rec_no_mac = id_of("nomac.example");
    let rec_named = id_of("ads.example");
    let rec_zero = id_of("zero.example");

    let post_grant = |target_edge: &str, record: &str, duration_s: u64, subdomains: bool| {
        let target_edge = target_edge.to_owned();
        let record = record.to_owned();
        async move {
            common::unifi::send_ui(
                c,
                Method::POST,
                &format!("/edges/{target_edge}/allows"),
                Some(json!({"record": record, "duration_s": duration_s, "subdomains": subdomains})),
            )
            .await
        }
    };

    // Missing verified MAC on UniFi-backed edge -> LogDetail reports ineligible, POST -> 403.
    let (st, det) = get(c, &format!("/logs/{}", enc(&rec_no_mac))).await;
    assert_eq!(st, StatusCode::OK, "{det}");
    assert_eq!(det["temporary_allow"]["eligible"], false, "{det}");
    assert!(
        det["temporary_allow"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("MAC")),
        "{det}"
    );
    let (st, v) = post_grant(&edge, &rec_no_mac, 600, false).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    // The gateway's own query: the edge never makes an allow for it.
    let rec_gateway = id_of("gateway.example");
    let (st, det) = get(c, &format!("/logs/{}", enc(&rec_gateway))).await;
    assert_eq!(st, StatusCode::OK, "{det}");
    let reason = det["temporary_allow"]["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("gateway's own"), "{det}");
    let (st, v) = post_grant(&edge, &rec_gateway, 600, false).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    // Malformed record -> 422; stale/missing record -> 404; wrong gateway -> 422; duration < 60s -> 422.
    let (st, v) = post_grant(&edge, "not-a-record-id", 600, false).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let stale_id = picket_core::logs::record::record_id("2020-01-01T00:00:00Z", &edge, "b0", 999);
    let (st, v) = post_grant(&edge, &stale_id, 600, false).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
    let (st, v) = post_grant(&other_edge.id, &rec_named, 600, false).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (st, v) = post_grant(&edge, &rec_named, 30, false).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    // GET /logs/{id} reports Core's live governing profiles and 1h cap (p2 limits p1).
    let (st, det) = get(c, &format!("/logs/{}", enc(&rec_named))).await;
    assert_eq!(st, StatusCode::OK, "{det}");
    assert_eq!(det["temporary_allow"]["eligible"], true, "{det}");
    assert_eq!(det["temporary_allow"]["max_duration_s"], 3600, "{det}");
    assert_eq!(det["temporary_allow"]["limiting_profile"], "p2", "{det}");
    let gov_ids: Vec<&str> = det["temporary_allow"]["governing_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(gov_ids, vec!["p1", "p2"], "{det}");

    // Governing ordinary profile p2 (1h) caps a block from named profile p1 (72h): 2h -> 409 too_long.
    let (st, v) = post_grant(&edge, &rec_named, 7200, false).await;
    assert_eq!(
        (st, v["error"]["code"].clone()),
        (StatusCode::CONFLICT, json!("too_long")),
        "{v}"
    );

    // 1h succeeds while the gateway is offline; MAC is stored even when log.device was null.
    let (st, v) = post_grant(&edge, &rec_named, 3600, true).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g1 = v["grant"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["grant"]["state"], "requested");
    assert_eq!(v["grant"]["device"], MAC_A);
    assert_eq!(v["grant"]["device_id"], "c-a");
    assert_eq!(v["grant"]["subdomains"], true);
    let initial_exp = v["grant"]["expires_at"].as_str().unwrap().to_string();

    let grant_row = |gid: &str| {
        let gid = gid.to_owned();
        let edge_id = edge.clone();
        async move {
            let (_, list) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };

    // Policy recheck 1: tightening governing profile p2 max_duration to 15m clamps pending grant expiry.
    common::bundles::put_entity(
        c,
        "profiles",
        "p2",
        json!({
            "id": "p2", "name": "p2", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": false, "max_duration": "15m"}
        }),
    )
    .await;
    let clamped = grant_row(&g1).await;
    assert_eq!(clamped["state"], "requested");
    assert!(
        clamped["expires_at"].as_str().unwrap() < initial_exp.as_str(),
        "tightened max_duration must clamp pending grant expires_at: before={initial_exp} after={clamped}"
    );

    // One asked for while core's clock ran ahead keeps its duration, up to the new longest.
    let ahead = |db: &mut rusqlite::Connection| {
        let sql = "UPDATE edge_grants SET requested_at = '2099-01-01T00:00:00.000000Z',
                       expires_at = '2099-01-01T00:12:00.000000Z' WHERE state = 'requested'";
        Ok::<_, anyhow::Error>(db.execute(sql, [])?)
    };
    assert_eq!(c.state.db.write(ahead).await.unwrap(), 1);
    for (longest, ends) in [
        ("13m", "2099-01-01T00:12:00.000000Z"),
        ("10m", "2099-01-01T00:10:00.000000Z"),
    ] {
        common::bundles::put_entity(
            c,
            "profiles",
            "p2",
            json!({
                "id": "p2", "name": "p2", "block": ["b1"],
                "ttl": {"min": 30, "max": 120},
                "temporary_allows": {"self_service": true, "ips": false, "max_duration": longest}
            }),
        )
        .await;
        assert_eq!(grant_row(&g1).await["expires_at"], ends);
    }

    // Policy recheck 2: changing LAN's UniFi binding to `strict` (self_service: false) immediately
    // refuses the pending grant and links an exact temporary_allow_refused alert.
    let rebind_lan = |profile: &str, delete: Vec<String>| {
        let edge_id = edge.clone();
        let lan_default_id = lan_default_id.clone();
        let profile = profile.to_owned();
        async move {
            let gen_id = common::unifi::generation(c, fake_edge).await;
            let body = json!({
                "delete": delete,
                "upsert": [{"id": lan_default_id, "edge": edge_id, "generation": gen_id, "object": "lan", "profile": profile, "additional": false}]
            });
            let (st, res) = common::unifi::save_bindings(c, body).await;
            assert_eq!(st, StatusCode::OK, "{res}");
        }
    };
    rebind_lan("strict", vec![]).await;
    let g1_refused = grant_row(&g1).await;
    assert_eq!(g1_refused["state"], "refused", "{g1_refused}");
    assert_eq!(g1_refused["refusal"], "bypass_off", "{g1_refused}");
    let alert1 = g1_refused["alert_id"]
        .as_i64()
        .expect("binding recheck must link refusal alert");
    let (st, detail1) = get(c, &format!("/alerts/{alert1}")).await;
    assert_eq!(st, StatusCode::OK, "{detail1}");
    assert_eq!(detail1["alert"]["kind"], "temporary_allow_refused");
    assert_eq!(detail1["alert"]["details"]["grant"], g1);

    // 0s-denied profile fails closed in both LogDetail preview and grant creation.
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "zero-deny", "additional": true}),
    )
    .await;
    rebind_lan("p1", vec![lan_p1_id]).await;
    let (st, det) = get(c, &format!("/logs/{}", enc(&rec_zero))).await;
    assert_eq!(st, StatusCode::OK, "{det}");
    assert_eq!(det["temporary_allow"]["eligible"], false, "{det}");
    let (st, v) = post_grant(&edge, &rec_zero, 600, false).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "0s max_duration must deny grants: {v}");

    // Full 72h single-switch grant succeeds when LAN uses p1 (72h).
    let (st, v) = post_grant(&edge, &rec_named, 72 * 3600, false).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g2 = v["grant"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["grant"]["state"], "requested");

    // Policy recheck 3: moving client in UniFi inventory off LAN onto `guest` (`none`) immediately
    // refuses the pending grant (stale rec_network must not keep it authorised).
    upload_inventory("r-2", "guest", "10.9.0.50").await;
    let g2_refused = grant_row(&g2).await;
    assert_eq!(g2_refused["state"], "refused", "{g2_refused}");
    assert_eq!(g2_refused["refusal"], "bypass_off", "{g2_refused}");
    let alert2 = g2_refused["alert_id"]
        .as_i64()
        .expect("inventory move must link refusal alert");
    assert_ne!(alert1, alert2);

    // Client returns to LAN -> grant created while offline -> revoked while offline -> state == revoked.
    upload_inventory("r-3", "lan", "192.0.2.20").await;
    let (st, v) = post_grant(&edge, &rec_named, 600, false).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g3 = v["grant"]["id"].as_str().unwrap().to_string();
    let (st, v) = common::unifi::send_ui(
        c,
        Method::POST,
        &format!("/edges/{edge}/allows/{g3}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(grant_row(&g3).await["state"], "revoked");

    // Another grant expires when time passes without gateway confirmation -> state == expired.
    let (st, v) = post_grant(&edge, &rec_named, 120, false).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g4 = v["grant"]["id"].as_str().unwrap().to_string();
    time.step_wall(jiff::SignedDuration::from_secs(180));
    assert_eq!(grant_row(&g4).await["state"], "expired");

    // Once query-log retention ages out `rec_named`, requesting a grant for it fails with 404.
    let (st, v) = common::unifi::send_ui(
        c,
        Method::PUT,
        "/settings",
        Some(json!({"retention": {"short_term": "1d"}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    time.step_wall(jiff::SignedDuration::from_hours(26));
    // Nothing goes for its age until the clock has been steady for an hour.
    c.state.clock.last_step();
    time.advance(std::time::Duration::from_secs(3600));
    common::logs::run_retention(c).await;
    let (st, v) = post_grant(&edge, &rec_named, 600, false).await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "expired query record must be rejected: {v}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allow_grant_allow_state_edge_refusal_profile_delete_and_unifi_rechecks() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();
    let fake_edge = &s.edge;

    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "72h"}
        }),
    )
    .await;
    let (st, v) = common::unifi::send_ui(
        c,
        Method::POST,
        "/profiles",
        Some(json!({
            "id": "p-del", "name": "Temp Profile", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "2h"}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    const MAC_B: &str = "02:00:00:00:00:55";
    let mk_block = |seq: u64, name: &str, profile: &str, net: &str| {
        let mut r = s.block("b1", seq, at, name, name);
        r["profile"] = json!(profile);
        r["source_addr"] = json!("192.0.2.30");
        r["mac"] = json!(MAC_B);
        r["device"] = json!(MAC_B);
        r["network"] = json!(net);
        r["reason"]["block_id"] = json!(format!("blk-{seq}"));
        r
    };
    s.post(vec![
        mk_block(1, "rev.example", "p1", "lan"),
        mk_block(2, "end.example", "p1", "lan"),
        mk_block(3, "exp.example", "p1", "lan"),
        mk_block(4, "ref.example", "p1", "lan"),
        mk_block(5, "del.example", "p-del", "lan"),
        mk_block(6, "retire-plain.example", "p1", "lan"),
        mk_block(7, "retire-pol.example", "p1", "lan2"),
        mk_block(8, "site.example", "p1", "lan3"),
        mk_block(9, "ctrl.example", "p1", "lan"),
    ])
    .await;

    let (_, logs) = get(c, "/logs?limit=20").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let post_grant = |record: &str, duration_s: u64| {
        let edge_id = edge.clone();
        let record = record.to_owned();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                Method::POST,
                &format!("/edges/{edge_id}/allows"),
                Some(json!({"record": record, "duration_s": duration_s, "subdomains": false})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["grant"]["id"].as_str().unwrap().to_string()
        }
    };
    let grant_row = |gid: &str| {
        let gid = gid.to_owned();
        let edge_id = edge.clone();
        async move {
            let (_, list) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };

    // Configure a real UniFi controller and assignment before Part 1 so grant creation uses the
    // same verified-device and assignment prerequisites as the gateway. Authorise `p-del` via a
    // client group so deleting `/profiles/p-del` is not blocked by `unifi_bindings`.
    common::unifi::connect(c, &edge).await;
    let post_site_with_groups = |read_id: &str, site_id: &str, nets: Value, clients: Value, groups: Value| {
        time.step_wall(jiff::SignedDuration::from_secs(1));
        let at = picket_api::time::format_micros(&time.now());
        let read = json!({
            "read_id": read_id, "started_at": at, "observed_at": at,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": site_id, "name": "default", "desc": "Home",
                "networks": nets,
                "clients": clients,
                "devices": [], "groups": groups, "tags": []
            }
        });
        async move { common::unifi::post_read(c, fake_edge, &read).await }
    };
    let post_site = |read_id: &str, site_id: &str, nets: Value, clients: Value| {
        post_site_with_groups(read_id, site_id, nets, clients, json!([]))
    };
    let net_lan = json!({"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.1/24"], "enabled": true});
    let net_lan2 = json!({"id": "lan2", "name": "LAN2", "purpose": "corporate", "subnets": ["10.10.0.1/24"], "enabled": true});
    let net_lan3 = json!({"id": "lan3", "name": "LAN3", "purpose": "corporate", "subnets": ["10.11.0.1/24"], "enabled": true});
    let net_guest = json!({"id": "guest", "name": "Guest", "purpose": "corporate", "subnets": ["10.9.0.1/24"], "enabled": true});
    let client_on = |net: &str, ip: &str| json!([{"id": "c-b", "mac": MAC_B, "name": "Phone", "network_id": net, "ips": [ip], "active": true}]);

    let (st, v) = post_site_with_groups(
        "r-u0",
        "s1",
        json!([net_lan, net_lan2, net_guest]),
        json!([{"id": "c-b", "mac": MAC_B, "name": "Phone", "network_id": "lan", "ips": ["192.0.2.30"], "groups": ["g-pdel"], "active": true}]),
        json!([{"id": "g-pdel", "name": "Picket:Allow:p-del", "members": [MAC_B]}]),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "p1", "additional": false}),
    )
    .await;

    // 1. Edge reports made + refused (`applied.grants`), offline revoke of a `made` grant,
    //    reconnect ack, early Edge end, expiry, and profile delete (`profile_gone`).
    let g_rev = post_grant(&id_of("rev.example"), 3600).await;
    let g_end = post_grant(&id_of("end.example"), 3600).await;
    let g_exp = post_grant(&id_of("exp.example"), 120).await;
    let g_ref = post_grant(&id_of("ref.example"), 600).await;
    let g_del = post_grant(&id_of("del.example"), 600).await;

    let (mut ws, _) = s.edge.session(common::edge::hello("b1")).await;
    let mut hb = common::edge::heartbeat("b1", time.now(), 3000, 0);
    hb["applied"] = json!({
        "grants": {
            g_rev.clone(): "made",
            g_end.clone(): "made",
            g_exp.clone(): "made",
            g_ref.clone(): "bypass_off",
        }
    });
    common::edge::send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    until("edge grant acks applied", || async {
        grant_row(&g_ref).await["state"] == "refused"
    })
    .await;

    let ref_row = grant_row(&g_ref).await;
    assert_eq!(ref_row["refusal"], "bypass_off", "{ref_row}");
    let ref_alert = ref_row["alert_id"].as_i64().expect("edge refusal links alert");
    let (st, alert_detail) = get(c, &format!("/alerts/{ref_alert}")).await;
    assert_eq!(st, StatusCode::OK, "{alert_detail}");
    assert_eq!(alert_detail["alert"]["details"]["grant"], g_ref);

    assert_eq!(grant_row(&g_rev).await["allow_state"], "active");
    assert_eq!(grant_row(&g_end).await["allow_state"], "active");

    // Disconnect gateway (offline), then revoke the `made` grant -> allow_state == revoke_pending.
    drop(ws);
    let (st, rev_res) = common::unifi::send_ui(
        c,
        Method::POST,
        &format!("/edges/{edge}/allows/{g_rev}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_res}");
    let revoke_req_id = rev_res["request_id"].as_str().unwrap().to_string();
    let rev_pending = grant_row(&g_rev).await;
    assert_eq!(rev_pending["state"], "made", "{rev_pending}");
    assert_eq!(rev_pending["allow_state"], "revoke_pending", "{rev_pending}");

    // Reconnect gateway and acknowledge the revoke list in hello -> allow_state == revoked.
    let mut h2 = common::edge::hello("b1");
    h2["applied"] = json!({"revoked_allows": revoke_req_id});
    let (ws2, _) = s.edge.session(h2).await;
    until("revoke acked", || async {
        grant_row(&g_rev).await["allow_state"] == "revoked"
    })
    .await;
    drop(ws2);

    // Edge logs an early allow end without an operator revoke -> allow_state == ended.
    s.post(vec![json!({
        "t": "allow", "ts": common::logs::ts(time.now()), "boot": "b1", "seq": 50,
        "action": "revoked", "allow_id": g_end, "source_addr": "192.0.2.30", "device": MAC_B,
        "kind": "dns", "target": "end.example",
        "expires_at": picket_api::time::format_micros(&(time.now() + jiff::SignedDuration::from_secs(3600))),
        "via": "core"
    })])
    .await;
    until("early end recorded", || async {
        grant_row(&g_end).await["allow_state"] == "ended"
    })
    .await;

    // Deleting `p-del` refuses pending `g_del` with `profile_gone` and links an alert.
    let (st, v) = common::unifi::send_ui(c, Method::DELETE, "/profiles/p-del", None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let del_row = grant_row(&g_del).await;
    assert_eq!(del_row["state"], "refused", "{del_row}");
    assert_eq!(del_row["refusal"], "profile_gone", "{del_row}");
    assert!(del_row["alert_id"].as_i64().is_some(), "{del_row}");

    // Advancing clock past `g_exp`'s expiry marks `allow_state == expired`.
    time.advance(std::time::Duration::from_secs(180));
    assert_eq!(grant_row(&g_exp).await["allow_state"], "expired");

    // 2. UniFi recheck paths: retire_deleted_networks (delete-only + config-apply), site_changed (409),
    //    and put_controller generation change (`lan -> p1` is already bound under this generation).
    let (st, v) = post_site(
        "r-u1",
        "s1",
        json!([net_lan, net_lan2, net_guest]),
        client_on("lan", "192.0.2.30"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan2", "profile": "p1", "additional": false}),
    )
    .await;
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "guest", "profile": "none", "additional": false}),
    )
    .await;

    // 2a. Delete-only branch of retire_deleted_networks (no saved network policy on `lan`).
    let g_retire_plain = post_grant(&id_of("retire-plain.example"), 600).await;
    let (st, v) = post_site(
        "r-u2",
        "s1",
        json!([net_lan2, net_guest]),
        client_on("guest", "10.9.0.30"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let r_plain = grant_row(&g_retire_plain).await;
    assert_eq!(r_plain["state"], "refused", "{r_plain}");
    assert_eq!(r_plain["refusal"], "bypass_off", "{r_plain}");
    assert!(r_plain["alert_id"].as_i64().is_some(), "{r_plain}");
    // It counts as deleted an hour later. The console's session doesn't last that long without a request.
    let an_hour = async || {
        for _ in 0..2 {
            time.advance(std::time::Duration::from_secs(1800));
            assert_eq!(get(c, "/unifi/status").await.0, StatusCode::OK);
        }
    };
    an_hour().await;
    let nets = json!([net_lan2, net_guest]);
    let (st, v) = post_site("r-u2-later", "s1", nets, client_on("guest", "10.9.0.30")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let (_, bindings) = get(c, &format!("/unifi/bindings?edge={edge}")).await;
    assert!(
        !bindings.as_array().unwrap().iter().any(|b| b["object"] == "lan"),
        "retired lan binding must be deleted: {bindings}"
    );

    // 2b. Config-apply branch of retire_deleted_networks (saved network policy on `lan2`).
    let (st, v) = post_site(
        "r-u3",
        "s1",
        json!([net_lan2, net_guest]),
        client_on("lan2", "10.10.0.30"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    // What the edge sets itself stays as it is through both writes of its network policies.
    let stored = async || {
        let (st, v) = get(c, &format!("/edges/{edge}/resolved")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["stored"].clone()
    };
    let own = [
        ("query_waterfall", json!(true)),
        ("ssd_spool_max_mib", json!(2048)),
    ];
    let mut sets = stored().await;
    for (key, value) in &own {
        sets["logging"][key] = value.clone();
    }
    let (st, v) = common::unifi::send_ui(c, Method::PUT, &format!("/edges/{edge}"), Some(sets)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let keeps_its_own = async |after: &str| {
        let now = stored().await;
        for (key, value) in &own {
            assert_eq!(&now["logging"][key], value, "{after}: {now}");
        }
    };
    let gen_id = common::unifi::generation(c, fake_edge).await;
    let (st, v) = common::unifi::send_ui(
        c,
        Method::PUT,
        "/unifi/network-policies",
        Some(json!({
            "edge": edge,
            "generation": gen_id,
            "base": {"network": "lan2"},
            "policy": {
                "network": "lan2",
                "destination": "enforce",
                "add_entries": true
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    keeps_its_own("a policy was saved").await;
    let g_retire_pol = post_grant(&id_of("retire-pol.example"), 600).await;
    let (st, v) = post_site("r-u4", "s1", json!([net_guest]), client_on("guest", "10.9.0.30")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let r_pol = grant_row(&g_retire_pol).await;
    assert_eq!(r_pol["state"], "refused", "{r_pol}");
    assert_eq!(r_pol["refusal"], "bypass_off", "{r_pol}");
    assert!(r_pol["alert_id"].as_i64().is_some(), "{r_pol}");
    an_hour().await;
    let nets = json!([net_guest]);
    let (st, v) = post_site("r-u4-later", "s1", nets, client_on("guest", "10.9.0.30")).await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    let (_, np) = get(c, &format!("/unifi/network-policies?edge={edge}")).await;
    assert!(
        !np.as_array().unwrap().iter().any(|p| p["network"] == "lan2"),
        "retired lan2 network policy must be pruned: {np}"
    );
    keeps_its_own("its network was retired").await;

    // 2c. put_controller changing the controller starts a new generation and refuses pending grants.
    let (st, v) = post_site(
        "r-u5",
        "s1",
        json!([net_lan, net_guest]),
        client_on("lan", "192.0.2.30"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "p1", "additional": false}),
    )
    .await;
    let g_ctrl = post_grant(&id_of("ctrl.example"), 600).await;
    let (st, v) = common::unifi::send_ui(
        c,
        Method::PUT,
        &format!("/unifi/controllers/{edge}"),
        Some(json!({"url": "https://192.0.2.2", "api_key_secret": "unifi_test_key"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let r_ctrl = grant_row(&g_ctrl).await;
    assert_eq!(r_ctrl["state"], "refused", "{r_ctrl}");
    assert_eq!(r_ctrl["refusal"], "bypass_off", "{r_ctrl}");
    assert!(r_ctrl["alert_id"].as_i64().is_some(), "{r_ctrl}");

    // 2d. Ingest site_changed branch returns 409 Conflict AND refuses pending grants with alert.
    let (st, v) = post_site(
        "r-u6",
        "s1",
        json!([net_lan3, net_guest]),
        client_on("lan3", "10.11.0.30"),
    )
    .await;
    assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan3", "profile": "p1", "additional": false}),
    )
    .await;
    let g_site = post_grant(&id_of("site.example"), 600).await;
    let (st, v) = post_site(
        "r-u7",
        "s2",
        json!([net_lan3, net_guest]),
        client_on("lan3", "10.11.0.30"),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "site change must return 409: {v}");
    let r_site = grant_row(&g_site).await;
    assert_eq!(r_site["state"], "refused", "{r_site}");
    assert_eq!(r_site["refusal"], "bypass_off", "{r_site}");
    assert!(r_site["alert_id"].as_i64().is_some(), "{r_site}");
}

/// Preview, grant creation, and pending rechecks enforce the same prerequisites as the gateway:
/// a configured UniFi controller, a usable unexpired assignment, a verified device MAC, and
/// preserved network context when the client is absent from UniFi inventory and its address alone
/// cannot identify the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allow_eligibility_and_rechecks_match_gateway_requirements() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();

    let set_p1 = |name: &str, self_service: bool, max: &str| {
        let name = name.to_owned();
        let max = max.to_owned();
        async move {
            common::bundles::put_entity(
                c,
                "profiles",
                "p1",
                json!({
                    "id": "p1", "name": name, "block": ["b1"],
                    "ttl": {"min": 30, "max": 120},
                    "temporary_allows": {"self_service": self_service, "ips": true, "max_duration": max}
                }),
            )
            .await;
        }
    };
    set_p1("Home", true, "2h").await;

    const MAC_OFF_INV: &str = "02:00:00:00:00:77";
    let at = time.now() - jiff::SignedDuration::from_secs(1);

    let mut blk_link_local = s.block("b1", 1, at, "ll.example", "ll.example");
    blk_link_local["source_addr"] = json!("fe80::1234");
    blk_link_local["mac"] = json!(MAC_OFF_INV);
    blk_link_local["device"] = json!(MAC_OFF_INV);
    blk_link_local["network"] = json!("lan");
    blk_link_local["reason"]["block_id"] = json!("blk-ll");

    let mut blk_link_local2 = s.block("b1", 2, at, "ll2.example", "ll2.example");
    blk_link_local2["source_addr"] = json!("fe80::1234");
    blk_link_local2["mac"] = json!(MAC_OFF_INV);
    blk_link_local2["device"] = json!(MAC_OFF_INV);
    blk_link_local2["network"] = json!("lan");
    blk_link_local2["reason"]["block_id"] = json!("blk-ll2");

    let mut blk_no_mac = s.block("b1", 3, at, "nomac.example", "nomac.example");
    blk_no_mac["source_addr"] = json!("192.0.2.50");
    blk_no_mac["device"] = json!("tablet");
    blk_no_mac["network"] = json!("lan");
    blk_no_mac["reason"]["block_id"] = json!("blk-nomac");

    s.post(vec![blk_link_local, blk_link_local2, blk_no_mac]).await;
    let (_, logs) = get(c, "/logs?limit=10").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let rec_ll = id_of("ll.example");
    let rec_ll2 = id_of("ll2.example");
    let rec_nomac = id_of("nomac.example");

    let post_grant = |record: &str, duration_s: u64| {
        let edge_id = edge.clone();
        let record = record.to_owned();
        async move {
            common::unifi::send_ui(
                c,
                Method::POST,
                &format!("/edges/{edge_id}/allows"),
                Some(json!({"record": record, "duration_s": duration_s})),
            )
            .await
        }
    };
    let preview = |record: &str| {
        let record = record.to_owned();
        async move {
            let (st, v) = get(c, &format!("/logs/{}", enc(&record))).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["temporary_allow"].clone()
        }
    };
    let grant_row = |gid: &str| {
        let gid = gid.to_owned();
        let edge_id = edge.clone();
        async move {
            let (_, list) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };
    let manifest_grants = || async {
        let cur = c.state.edges.publisher.current(&edge).unwrap().id.clone();
        let body: String = s
            .scalar_core(&format!(
                "SELECT body_json FROM edge_manifests WHERE manifest_id = '{cur}'"
            ))
            .await;
        let m: Value = serde_json::from_str(&body).unwrap();
        m["requests"]["granted_allows"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|g| g["id"].as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };

    // 1. Without a UniFi controller, preview and creation both refuse (503) and queue nothing.
    let prev = preview(&rec_ll).await;
    assert_eq!(prev["eligible"], false, "{prev}");
    assert!(
        prev["reason"]
            .as_str()
            .is_some_and(|r| r.contains("UniFi controller")),
        "{prev}"
    );
    let (st, v) = post_grant(&rec_ll, 600).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(s.scalar_core::<i64>("SELECT count(*) FROM edge_grants").await, 0);

    // 2. Configure controller with short max_age_s=900; before any read, assignment is unavailable.
    let (st, v) = common::unifi::send_ui(
        c,
        Method::PUT,
        "/secrets/unifi_test_key",
        Some(json!({"value": "k-test"})),
    )
    .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = common::unifi::send_ui(
        c,
        Method::PUT,
        &format!("/unifi/controllers/{edge}"),
        Some(json!({
            "url": "https://192.0.2.1",
            "api_key_secret": "unifi_test_key",
            "refresh_s": 300,
            "max_age_s": 900
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(preview(&rec_ll).await["eligible"], false);
    let (st, v) = post_grant(&rec_ll, 600).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");

    // Post a complete read with `lan` (192.0.2.0/24) and EMPTY client inventory: `MAC_OFF_INV` is
    // absent from inventory and its link-local IP `fe80::1234` cannot match `192.0.2.0/24`.
    let post_empty_clients_read = |read_id: &str| {
        let fake_edge = &s.edge;
        let at_s = picket_api::time::format_micros(&time.now());
        let body = json!({
            "read_id": read_id, "started_at": at_s, "observed_at": at_s,
            "clock_synced": true, "complete": true,
            "capabilities": {"groups": true, "tags": true, "adoption": true},
            "site": {
                "id": "s1", "name": "default", "desc": "Home",
                "networks": [{"id": "lan", "name": "LAN", "purpose": "corporate", "subnets": ["192.0.2.1/24"], "enabled": true}],
                "clients": [],
                "devices": [], "groups": [], "tags": []
            }
        });
        async move {
            let (st, v) = common::unifi::post_read(c, fake_edge, &body).await;
            assert_eq!((st, &v["stored"]), (StatusCode::OK, &json!(true)), "{v}");
        }
    };
    post_empty_clients_read("r1").await;
    common::unifi::bind(
        c,
        &s.edge,
        json!({"object": "lan", "profile": "p1", "additional": false}),
    )
    .await;

    // 3. Missing verified MAC is refused by both preview and creation (403).
    let prev_nomac = preview(&rec_nomac).await;
    assert_eq!(prev_nomac["eligible"], false, "{prev_nomac}");
    assert!(
        prev_nomac["reason"].as_str().is_some_and(|r| r.contains("MAC")),
        "{prev_nomac}"
    );
    let (st, v) = post_grant(&rec_nomac, 600).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");

    // 4. Client absent from inventory with link-local IP uses preserved `network = "lan"`:
    //    preview and creation succeed, unrelated profile edit keeps it pending, and policy
    //    withdrawal refuses it and withdraws it from `granted_allows`.
    let prev_ll = preview(&rec_ll).await;
    assert_eq!(prev_ll["eligible"], true, "{prev_ll}");
    let (st, v) = post_grant(&rec_ll, 600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g1 = v["grant"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        s.scalar_core::<Option<String>>(&format!(
            "SELECT network FROM edge_grants WHERE grant_id = '{g1}'"
        ))
        .await
        .as_deref(),
        Some("lan")
    );
    until("g1 listed in granted_allows", || async {
        manifest_grants().await.contains(&g1)
    })
    .await;

    // Unrelated profile edit (renaming p1) rechecks pending grants using stored `network = "lan"`
    // and leaves `g1` pending.
    set_p1("Home Renamed", true, "2h").await;
    assert_eq!(grant_row(&g1).await["state"], "requested");
    assert!(manifest_grants().await.contains(&g1));

    // Policy withdrawal (`self_service: false`) refuses `g1` and removes it from `granted_allows`.
    set_p1("Home Renamed", false, "2h").await;
    let r1 = grant_row(&g1).await;
    assert_eq!(r1["state"], "refused", "{r1}");
    assert_eq!(r1["refusal"], "bypass_off", "{r1}");
    assert!(r1["alert_id"].as_i64().is_some(), "{r1}");
    until("g1 withdrawn after policy withdrawal", || async {
        !manifest_grants().await.contains(&g1)
    })
    .await;

    // 5. Expired assignment: refuses new preview/creation (503), and an existing pending grant waits.
    set_p1("Home", true, "2h").await;
    let (st, v) = post_grant(&rec_ll, 3600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g_exp_assign = v["grant"]["id"].as_str().unwrap().to_string();
    time.advance(std::time::Duration::from_secs(905));
    let prev_expired = preview(&rec_ll2).await;
    assert_eq!(prev_expired["eligible"], false, "{prev_expired}");
    assert!(
        prev_expired["reason"]
            .as_str()
            .is_some_and(|r| r.contains("unavailable or expired")),
        "{prev_expired}"
    );
    let (st, v) = post_grant(&rec_ll2, 600).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    // A recheck by an unrelated edit leaves `g_exp_assign` waiting: the edge makes none without an assignment
    // either, and it may only be the clock that is wrong. So also with the read dated ahead of it.
    set_p1("Home After Expiry", true, "2h").await;
    assert_eq!(grant_row(&g_exp_assign).await["state"], "requested");
    let back = jiff::SignedDuration::from_mins(20);
    time.step_wall(-back);
    set_p1("Home Clock Behind", true, "2h").await;
    assert_eq!(grant_row(&g_exp_assign).await["state"], "requested");
    time.step_wall(back);
    // With the next read it is judged again and still waits. Without the profile's leave it is refused, also
    // while there is no assignment.
    post_empty_clients_read("r1b").await;
    assert_eq!(grant_row(&g_exp_assign).await["state"], "requested");
    time.advance(std::time::Duration::from_secs(905));
    set_p1("Home After Expiry", false, "2h").await;
    let r_exp = grant_row(&g_exp_assign).await;
    assert_eq!(r_exp["state"], "refused", "{r_exp}");
    assert_eq!(r_exp["refusal"], "bypass_off", "{r_exp}");
    set_p1("Home", true, "2h").await;
    time.advance(std::time::Duration::from_secs(1));

    // 6. Controller removal: fresh read allows creating `g_rm`, then removing the controller
    //    causes preview/creation to fail (503) and pending recheck to refuse `g_rm`.
    post_empty_clients_read("r2").await;
    let (st, v) = post_grant(&rec_ll2, 600).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let g_rm = v["grant"]["id"].as_str().unwrap().to_string();
    until("g_rm listed", || async {
        manifest_grants().await.contains(&g_rm)
    })
    .await;
    let edge_del = edge.clone();
    c.state
        .db
        .write(move |db| {
            db.execute("DELETE FROM unifi_controllers WHERE edge_id = ?1", [&edge_del])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(preview(&rec_ll).await["eligible"], false);
    let (st, v) = post_grant(&rec_ll, 600).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    set_p1("Home Controller Removed", true, "2h").await;
    let r_rm = grant_row(&g_rm).await;
    assert_eq!(r_rm["state"], "refused", "{r_rm}");
    assert_eq!(r_rm["refusal"], "bypass_off", "{r_rm}");
    until("g_rm withdrawn after controller removal", || async {
        !manifest_grants().await.contains(&g_rm)
    })
    .await;
}

/// Grant listing (`GET /allow-grants`) and repeat requests (`POST /edges/{id}/allows`) use the
/// same effective expiry (`coalesce(temp_allows.expires_at, edge_grants.expires_at)`): extending
/// 5m -> 15m stays live at minute 6 and expires by minute 16; shortening 5m -> 3m expires by
/// minute 4 and creates a new grant; revoke and end events allow immediate replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allow_grants_use_effective_expiry_for_listing_and_repeat_requests() {
    let time = picket_core::clock::ManualTime::new();
    let s = common::logs::Setup::new_at(None, &time).await;
    let c = &s.c;
    let edge = s.edge.id.clone();

    common::bundles::put_entity(
        c,
        "profiles",
        "p1",
        json!({
            "id": "p1", "name": "Home", "block": ["b1"],
            "ttl": {"min": 30, "max": 120},
            "temporary_allows": {"self_service": true, "ips": true, "max_duration": "2h"}
        }),
    )
    .await;
    common::unifi::assign(c, &s.edge, "p1", &[]).await;

    let at = time.now() - jiff::SignedDuration::from_secs(1);
    let mut blocks = Vec::new();
    for (seq, name) in [
        (1, "ext.example"),
        (2, "short.example"),
        (3, "rev.example"),
        (4, "end.example"),
        (5, "exp.example"),
    ] {
        let mut b = s.block("b1", seq, at, name, name);
        b["mac"] = json!(common::unifi::CLIENT);
        b["device"] = json!(common::unifi::CLIENT);
        b["network"] = json!("lan");
        b["reason"]["block_id"] = json!(format!("blk-{seq}"));
        blocks.push(b);
    }
    s.post(blocks).await;
    let (_, logs) = get(c, "/logs?limit=10").await;
    let id_of = |qname: &str| {
        logs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["qname"] == qname)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };

    let post_grant = |record: &str, duration_s: u64| {
        let edge_id = edge.clone();
        let record = record.to_owned();
        async move {
            let (st, v) = common::unifi::send_ui(
                c,
                Method::POST,
                &format!("/edges/{edge_id}/allows"),
                Some(json!({"record": record, "duration_s": duration_s})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v
        }
    };
    let grant_row = |gid: &str| {
        let gid = gid.to_owned();
        let edge_id = edge.clone();
        async move {
            let (_, list) = get(c, &format!("/allow-grants?edge={edge_id}")).await;
            list["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|g| g["id"] == gid.as_str())
                .cloned()
                .unwrap()
        }
    };
    let allow_log = |seq: u64, action: &str, id: &str, target: &str, expires: jiff::Timestamp| {
        json!({
            "t": "allow", "ts": common::logs::ts(time.now()), "boot": "b1", "seq": seq,
            "action": action, "allow_id": id,
            "source_addr": "192.0.2.20", "device": common::unifi::CLIENT,
            "kind": "dns", "target": target, "profile": "p1",
            "expires_at": picket_api::time::format_micros(&expires), "via": "core"
        })
    };

    // 1. 5-minute grant extended by gateway to 15 minutes: still active & deduped at minute 6,
    //    expired & replaced at minute 16.
    let rec_ext = id_of("ext.example");
    let t0 = time.now();
    let v1 = post_grant(&rec_ext, 300).await;
    assert_eq!(v1["created"], true, "{v1}");
    let g_ext = v1["grant"]["id"].as_str().unwrap().to_string();
    let exp_5m = t0 + jiff::SignedDuration::from_mins(5);
    let exp_15m = t0 + jiff::SignedDuration::from_mins(15);
    s.post(vec![allow_log(10, "created", &g_ext, "ext.example", exp_5m)])
        .await;
    time.advance(std::time::Duration::from_secs(1));
    s.post(vec![allow_log(11, "changed", &g_ext, "ext.example", exp_15m)])
        .await;

    // Minute 6: past original 5m grant expiry, still within extended 15m expiry.
    time.advance(std::time::Duration::from_secs(360));
    let row_m6 = grant_row(&g_ext).await;
    assert_eq!(row_m6["state"], "made", "{row_m6}");
    assert_eq!(row_m6["allow_state"], "active", "{row_m6}");
    assert_eq!(
        row_m6["allow_expires_at"],
        json!(picket_api::time::format_micros(&exp_15m)),
        "{row_m6}"
    );
    let repeat_m6 = post_grant(&rec_ext, 300).await;
    assert_eq!(
        repeat_m6["created"], false,
        "extended grant must dedupe at minute 6: {repeat_m6}"
    );
    assert_eq!(repeat_m6["grant"]["id"], g_ext);
    assert_eq!(repeat_m6["grant"]["allow_state"], "active");

    // Minute 16: past extended 15m expiry -> expired and repeat creates a new grant.
    time.advance(std::time::Duration::from_secs(600));
    assert_eq!(grant_row(&g_ext).await["allow_state"], "expired");
    let repeat_m16 = post_grant(&rec_ext, 300).await;
    assert_eq!(
        repeat_m16["created"], true,
        "expired extended grant must create new: {repeat_m16}"
    );
    assert_ne!(repeat_m16["grant"]["id"], g_ext);

    // 2. 5-minute grant shortened by gateway to 3 minutes: active & deduped at minute 2,
    //    expired & replaced at minute 4 (before original 5m grant expiry!).
    let rec_short = id_of("short.example");
    let t1 = time.now();
    let v2 = post_grant(&rec_short, 300).await;
    assert_eq!(v2["created"], true, "{v2}");
    let g_short = v2["grant"]["id"].as_str().unwrap().to_string();
    let exp_s5 = t1 + jiff::SignedDuration::from_mins(5);
    let exp_s3 = t1 + jiff::SignedDuration::from_mins(3);
    s.post(vec![allow_log(20, "created", &g_short, "short.example", exp_s5)])
        .await;
    time.advance(std::time::Duration::from_secs(1));
    s.post(vec![allow_log(21, "changed", &g_short, "short.example", exp_s3)])
        .await;

    // Minute 2: still active.
    time.advance(std::time::Duration::from_secs(120));
    assert_eq!(grant_row(&g_short).await["allow_state"], "active");
    let repeat_m2 = post_grant(&rec_short, 300).await;
    assert_eq!(repeat_m2["created"], false, "{repeat_m2}");
    assert_eq!(repeat_m2["grant"]["id"], g_short);

    // Minute 4: past shortened 3m expiry, still before original 5m expiry!
    time.advance(std::time::Duration::from_secs(120));
    assert_eq!(grant_row(&g_short).await["allow_state"], "expired");
    let repeat_m4 = post_grant(&rec_short, 300).await;
    assert_eq!(
        repeat_m4["created"], true,
        "shortened expired grant must not be returned at minute 4: {repeat_m4}"
    );
    assert_ne!(repeat_m4["grant"]["id"], g_short);

    // 3. Operator revoke request marks grant `revoke_pending` and allows a fresh grant.
    let rec_rev = id_of("rev.example");
    let g_rev = post_grant(&rec_rev, 300).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exp_r = time.now() + jiff::SignedDuration::from_mins(5);
    s.post(vec![allow_log(30, "created", &g_rev, "rev.example", exp_r)])
        .await;
    let (st, v) = common::unifi::send_ui(
        c,
        Method::POST,
        &format!("/edges/{edge}/allows/{g_rev}/revoke"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(grant_row(&g_rev).await["allow_state"], "revoke_pending");
    let after_rev = post_grant(&rec_rev, 300).await;
    assert_eq!(after_rev["created"], true, "{after_rev}");
    assert_ne!(after_rev["grant"]["id"], g_rev);

    // 4. Gateway early end (`revoked` without operator revoke) marks `ended` and allows a new grant.
    let rec_end = id_of("end.example");
    let g_end = post_grant(&rec_end, 300).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exp_e = time.now() + jiff::SignedDuration::from_mins(5);
    s.post(vec![allow_log(40, "created", &g_end, "end.example", exp_e)])
        .await;
    time.advance(std::time::Duration::from_secs(10));
    s.post(vec![allow_log(41, "revoked", &g_end, "end.example", exp_e)])
        .await;
    assert_eq!(grant_row(&g_end).await["allow_state"], "ended");
    let after_end = post_grant(&rec_end, 300).await;
    assert_eq!(after_end["created"], true, "{after_end}");
    assert_ne!(after_end["grant"]["id"], g_end);

    // 5. Gateway expiry log (`expired` at effective expiry) marks `expired` and allows a new grant.
    let rec_exp = id_of("exp.example");
    let g_exp = post_grant(&rec_exp, 300).await["grant"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exp_x = time.now() + jiff::SignedDuration::from_mins(5);
    s.post(vec![allow_log(50, "created", &g_exp, "exp.example", exp_x)])
        .await;
    time.advance(std::time::Duration::from_secs(300));
    s.post(vec![allow_log(51, "expired", &g_exp, "exp.example", exp_x)])
        .await;
    assert_eq!(grant_row(&g_exp).await["allow_state"], "expired");
    let after_exp = post_grant(&rec_exp, 300).await;
    assert_eq!(after_exp["created"], true, "{after_exp}");
    assert_ne!(after_exp["grant"]["id"], g_exp);
}

/// A save that core can't write says why, and `GET /attention` says so while it lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_that_cannot_be_written_names_the_cause() {
    let c = core().await;
    crate::common::bundles::manual_feed(&c, "mine", json!({})).await;
    let pragma = async |sql: &'static str| {
        let run = |db: &mut rusqlite::Connection| Ok::<_, anyhow::Error>(db.execute_batch(sql)?);
        c.state.db.write(run).await.unwrap();
    };
    let save = async || {
        let r = ui(&c, Method::POST, "/bundles")
            .json(&json!({"id": "b", "name": "b", "feeds": []}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let shown = async || {
        let (st, a) = get(&c, "/attention").await;
        assert_eq!(st, StatusCode::OK, "{a}");
        a["waiting"].as_object().unwrap()["write_fault"].clone()
    };
    assert_eq!(shown().await, Value::Null);

    // SQLite refuses every write then, as on a read-only file system.
    pragma("PRAGMA query_only = 1").await;
    let (st, v) = save().await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE, "{v}");
    assert_eq!(v["error"]["code"], "cannot_write", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("read-only"),
        "{v}"
    );
    assert_eq!(shown().await, v["error"]["message"]);
    let file = ui(&c, Method::PUT, "/feeds/mine/file")
        .header("content-type", "text/plain")
        .body("||ads.example^\n");
    let r = file.send().await.unwrap();
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["code"], "cannot_write");
    // A database another process holds says nothing of the disk.
    pragma("PRAGMA query_only = 0; PRAGMA busy_timeout = 0").await;
    let other = rusqlite::Connection::open(c.state.data_dir.join("core.db")).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(picket_core::write_fault::check(&c.state).await, None);
    assert_ne!(shown().await, Value::Null);
    other.execute_batch("ROLLBACK").unwrap();
    assert_eq!(picket_core::write_fault::check(&c.state).await, None);
    assert_eq!(shown().await, Value::Null);

    let (st, v) = save().await;
    assert!(st.is_success(), "{v}");
}
