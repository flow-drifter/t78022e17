//! `misp` against a local HTTPS server answering with recorded MISP JSON.

use jiff::Timestamp;
use serde_json::json;

use super::*;
use picket_provider_sdk::testkit::{
    Reply, ReplyBody, Seen, Staging, TestServer, cancel_while_reading, checked,
};

mod whole;

const INDEX: &str = include_str!("index.json");
const EVENT_2: &str = include_str!("event-2.json");
const EVENT_2_LIST: &str = include_str!("event-2.txt");
const HOST: &str = "misp.example";
const UUID_2: &str = "5e6b322a-9f80-4e2f-9f2a-1c0d2b3a4f01";
const UUID_5: &str = "9a8b7c6d-5e4f-4a3b-2c1d-0e9f8a7b6c03";

fn cfg() -> Value {
    json!({"url": "https://misp.example/", "headers": {"Authorization": "test-key"}})
}

/// A MISP server with the recorded index and event 2, answering a day after the event's last
/// change.
async fn server() -> TestServer {
    TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(INDEX).header("content-type", "application/json"),
        p if p == format!("/events/view/{UUID_2}") => Reply::ok(EVENT_2)
            .header("content-type", "application/json")
            .header("date", "Sun, 20 Dec 2026 10:00:00 GMT"),
        _ => Reply::status(404),
    })
    .await
}

fn ctx(srv: &TestServer, d: &Staging) -> Ctx {
    let now = "2026-12-20T00:00:00Z".parse().unwrap();
    Ctx::new(srv.client(), "misp", d.path(), 1 << 20, Default::default()).with_now(now, None)
}

async fn check(
    ctx: &Ctx,
    cfg: &Value,
    file: &str,
    last: Option<&LastRun>,
) -> (Result<CheckOutcome, CheckError>, Option<Listing>) {
    let feeds = [FileCheck {
        file: file.into(),
        last: last.cloned(),
    }];
    let pc = Module.check(ctx, cfg, None, &feeds, &[]).await.unwrap();
    (pc.files.into_iter().next().unwrap().1, pc.listing)
}

#[tokio::test]
async fn lists_each_event_as_a_file_named_by_its_title() {
    let srv = server().await;
    let d = Staging::new();
    let (_, listing) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", None).await;
    let listing = listing.unwrap();
    assert!(listing.whole);
    assert_eq!(
        listing.files,
        vec![
            "Multi line title".to_string(),
            "Phishing kit - login pages".into(),
            "Scanning infrastructure".into(),
            format!("Scanning infrastructure [{UUID_5}]"),
        ],
        "a shared title goes to the lowest id; events without a usable UUID are left out"
    );
    let seen = srv.seen();
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("GET", "/events/index")
    );
    assert_eq!(seen[0].header("accept"), Some("application/json"));
    assert_eq!(seen[0].header("authorization"), Some("test-key"));
    // The client's default User-Agent, unless the provider's headers set one.
    let agent = picket_provider_sdk::user_agent();
    assert_eq!(seen[0].all("user-agent"), [agent.to_str().unwrap()]);
    let mut own_agent = cfg();
    own_agent["headers"]["User-Agent"] = json!("misp-sync/1");
    srv.clear();
    let (out, _) = check(&ctx(&srv, &d), &own_agent, "Scanning infrastructure", None).await;
    assert!(out.is_ok(), "{out:?}");
    assert!(srv.seen().iter().all(|s| s.all("user-agent") == ["misp-sync/1"]));

    // Published only: the unpublished event 2 is left out, and event 5 keeps its name, so
    // publishing or editing event 2 never moves a feed to another event.
    let mut published = cfg();
    published["published_only"] = json!(true);
    let (out, listing) = check(&ctx(&srv, &d), &published, "Scanning infrastructure", None).await;
    assert_eq!(
        listing.unwrap().files,
        vec![
            "Multi line title".to_string(),
            "Phishing kit - login pages".into(),
            format!("Scanning infrastructure [{UUID_5}]"),
        ]
    );
    assert!(matches!(out, Err(CheckError::Missing)), "{out:?}");
}

#[tokio::test]
async fn converts_an_event_keeping_each_attributes_date() {
    let srv = server().await;
    let d = Staging::new();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", None).await;
    let out = out.unwrap();
    let CheckOutcome::Changed {
        updated_at,
        ref change_times,
        method,
        ..
    } = out
    else {
        panic!("{out:?}")
    };
    let event_time: Timestamp = "2026-12-19T10:00:00Z".parse().unwrap();
    assert_eq!(updated_at, event_time, "the event's timestamp");
    assert_eq!(change_times, &vec![ChangeTime::Exact(event_time)]);
    assert_eq!(method, "full");
    let (last, text) = checked(Ok(out));
    assert_eq!(text, EVENT_2_LIST);
    assert_eq!(last.state["uuid"], UUID_2);
    assert_eq!(last.state["timestamp"], 1797674400);
    assert_eq!(last.state["counts"]["kept"], 11);
    let seen = srv.seen();
    assert_eq!(seen[1].path, format!("/events/view/{UUID_2}"));
    assert_eq!(seen[1].header("authorization"), Some("test-key"));

    // The same timestamp: Unchanged, without fetching the event.
    srv.clear();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", Some(&last)).await;
    assert!(
        matches!(out, Ok(CheckOutcome::Unchanged { state: None, .. })),
        "{out:?}"
    );
    assert_eq!(srv.seen().len(), 1, "the index only");

    // The title now names another event, with the same timestamp: fetched again.
    let mut moved = last.clone();
    moved.state["uuid"] = json!(UUID_5);
    srv.clear();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", Some(&moved)).await;
    assert!(
        matches!(out, Ok(CheckOutcome::Unchanged { state: Some(_), .. })),
        "{out:?}"
    );
    assert_eq!(srv.seen().len(), 2, "the index and the event");

    // Another filter converts again.
    let mut ip_dst = cfg();
    ip_dst["types"] = json!(["ip-dst"]);
    ip_dst["to_ids_only"] = json!(false);
    let (out, _) = check(&ctx(&srv, &d), &ip_dst, "Scanning infrastructure", Some(&last)).await;
    let (_, text) = checked(out);
    let values: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        values,
        vec![
            "192.0.2.0/24",
            "198.51.100.64",
            "2001:db8:1821:631::a",
            "2001:db8:f001:e100:8e26:2d02:1878:0",
            "203.0.113.253"
        ]
    );

    // A new timestamp with the same list: Unchanged, with the new state.
    let mut older = last.clone();
    older.state["timestamp"] = json!(1);
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", Some(&older)).await;
    match out {
        Ok(CheckOutcome::Unchanged { state: Some(s), .. }) => assert_eq!(s, last.state),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn a_renamed_or_removed_event_is_missing() {
    let srv = server().await;
    let d = Staging::new();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Old title", None).await;
    assert!(matches!(out, Err(CheckError::Missing)), "{out:?}");
    // Listed, but gone when fetched.
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Phishing kit - login pages", None).await;
    assert!(matches!(out, Err(CheckError::Missing)), "{out:?}");
}

/// A timestamp less than a minute before the server's answer isn't kept: an edit stamped then
/// may not be committed yet.
#[tokio::test]
async fn an_event_read_in_the_second_it_changed_is_read_again() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(INDEX),
        p if p == format!("/events/view/{UUID_2}") => {
            Reply::ok(EVENT_2).header("date", "Sat, 19 Dec 2026 10:00:59 GMT")
        }
        // Another event's answer.
        p if p == format!("/events/view/{UUID_5}") => Reply::ok(EVENT_2),
        _ => Reply::status(404),
    })
    .await;
    let d = Staging::new();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", None).await;
    let (last, _) = checked(out);
    assert_eq!(last.state["timestamp"], Value::Null);
    srv.clear();
    let (out, _) = check(&ctx(&srv, &d), &cfg(), "Scanning infrastructure", Some(&last)).await;
    assert!(
        matches!(out, Ok(CheckOutcome::Unchanged { state: Some(_), .. })),
        "{out:?}"
    );
    assert_eq!(srv.seen().len(), 2, "the index and the event");

    let other = format!("Scanning infrastructure [{UUID_5}]");
    let (out, _) = check(&ctx(&srv, &d), &cfg(), &other, None).await;
    let e = out.unwrap_err();
    assert!(e.to_string().contains("another event"), "{e}");
}

#[tokio::test]
async fn refusals() {
    const RESOLVED_KEY: &str = "misp-resolved-secret-key-9876543210";
    const RAW_KEY: &str = "misp-raw-secret-key-0123456789";

    let oversized = json!({"message": "x".repeat(MAX_ERROR_BODY + 64)}).to_string();
    let long_msg = "a".repeat(MAX_REASON + 50);
    // Place the secret across the MAX_REASON boundary so any truncation before redaction leaks a prefix.
    let echo_resolved = format!("{} {RESOLVED_KEY} tail", "b".repeat(MAX_REASON - 15));
    let echo_raw = format!("{} {RAW_KEY} tail", "c".repeat(MAX_REASON - 15));
    let echo_pct = format!("bad key {}", RAW_KEY.replace('-', "%2d"));

    let json_reply = |status: u16, body: String| Reply {
        status,
        ..Reply::ok(body).header("content-type", "application/json")
    };

    let srv = TestServer::start(&[HOST], move |s: &Seen| {
        if s.path == format!("/events/view/{UUID_2}") {
            return json_reply(
                403,
                json!({"message": "Event access denied for this Auth key"}).to_string(),
            );
        }
        match s.header("authorization") {
            Some("login") => Reply::ok("<html>login</html>").header("content-type", "text/html"),
            Some("ip-denied") => json_reply(
                403,
                json!({
                    "name": "It is not possible to use this Auth key from your IP address",
                    "message": "It is not possible to use this Auth key from your IP address",
                    "url": "/events/index",
                })
                .to_string(),
            ),
            Some("expired-401") => json_reply(401, json!({"message": "  Auth key expired\n"}).to_string()),
            Some("event-refused") => Reply::ok(INDEX).header("content-type", "application/json"),
            Some("empty") => Reply::status(403),
            Some("non-json") => Reply {
                status: 403,
                ..Reply::ok("<html>403 Forbidden</html>").header("content-type", "text/html")
            },
            Some("no-message") => json_reply(403, json!({"name": "Forbidden"}).to_string()),
            Some("blank-message") => json_reply(403, json!({"message": "   \n\t  "}).to_string()),
            Some("oversized") => json_reply(403, oversized.clone()),
            Some("control") => json_reply(403, json!({"message": "denied\r\n\x1b[31mforged"}).to_string()),
            Some("long") => json_reply(403, json!({"message": long_msg}).to_string()),
            Some(RESOLVED_KEY) => json_reply(403, json!({"message": echo_resolved}).to_string()),
            Some(RAW_KEY) if s.header("user-agent") == Some("pct-test") => {
                json_reply(403, json!({"message": echo_pct}).to_string())
            }
            Some(RAW_KEY) => json_reply(403, json!({"message": echo_raw}).to_string()),
            _ => Reply::status(403),
        }
    })
    .await;
    let d = Staging::new();
    let feeds = [FileCheck {
        file: "Scanning infrastructure".into(),
        last: None,
    }];
    let with_key = |key: &str| json!({"url": "https://misp.example", "headers": {"Authorization": key}});

    // 403 and 401 with MISP's JSON `message` show the server's reason.
    let e = Module
        .check(&ctx(&srv, &d), &with_key("ip-denied"), None, &feeds, &[])
        .await
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "the MISP server refused the request (HTTP 403): It is not possible to use this Auth key from your IP address"
    );
    let e = Module
        .check(&ctx(&srv, &d), &with_key("expired-401"), None, &feeds, &[])
        .await
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "the MISP server refused the request (HTTP 401): Auth key expired"
    );

    // 403 when fetching an individual event also carries MISP's `message`.
    let (out, _) = check(
        &ctx(&srv, &d),
        &with_key("event-refused"),
        "Scanning infrastructure",
        None,
    )
    .await;
    assert_eq!(
        out.unwrap_err().to_string(),
        "the MISP server refused the request (HTTP 403): Event access denied for this Auth key"
    );

    // Empty, non-JSON, missing/blank `message` or oversized bodies keep the API-key hint.
    for key in ["empty", "non-json", "no-message", "blank-message", "oversized"] {
        let e = Module
            .check(&ctx(&srv, &d), &with_key(key), None, &feeds, &[])
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "the MISP server refused the request (HTTP 403): check the API key in the Authorization header",
            "case {key}: {e}"
        );
    }

    // Control characters are escaped, and a long message is cut.
    let e = Module
        .check(&ctx(&srv, &d), &with_key("control"), None, &feeds, &[])
        .await
        .unwrap_err();
    let s = e.to_string();
    assert!(!s.chars().any(char::is_control), "{s:?}");
    assert!(s.contains(r"denied\r\n\u{1b}[31mforged"), "{s:?}");

    let e = Module
        .check(&ctx(&srv, &d), &with_key("long"), None, &feeds, &[])
        .await
        .unwrap_err();
    let s = e.to_string();
    assert!(s.ends_with('…'), "{s}");
    assert!(
        s.len() < "the MISP server refused the request (HTTP 403): ".len() + MAX_REASON + 16,
        "{s}"
    );

    // A message repeating the API key never reveals it (nor a prefix across the cut-off), both
    // when resolved through `${secret:...}` and when passed directly in a credential header.
    let resolved_cfg = picket_provider_sdk::secrets::resolve(
        &with_key("${secret:misp_test_key}"),
        &BTreeMap::from([("misp_test_key".to_owned(), RESOLVED_KEY.to_owned())]),
    )
    .unwrap()
    .config;
    let e = Module
        .check(&ctx(&srv, &d), &resolved_cfg, None, &feeds, &[])
        .await
        .unwrap_err();
    let s = e.to_string();
    assert!(!s.contains("misp-resolved"), "resolved secret leaked: {s}");
    assert!(s.contains("${secret:"), "expected secret placeholder: {s}");

    let e = Module
        .check(&ctx(&srv, &d), &with_key(RAW_KEY), None, &feeds, &[])
        .await
        .unwrap_err();
    let s = e.to_string();
    assert!(!s.contains("misp-raw"), "raw credential header leaked: {s}");

    let pct_cfg = json!({
        "url": "https://misp.example",
        "headers": {"Authorization": RAW_KEY, "User-Agent": "pct-test"}
    });
    let e = Module
        .check(&ctx(&srv, &d), &pct_cfg, None, &feeds, &[])
        .await
        .unwrap_err();
    let s = e.to_string();
    assert!(
        !s.contains("misp-raw") && !s.contains("misp%2d"),
        "percent-encoded key leaked: {s}"
    );

    let e = Module
        .check(&ctx(&srv, &d), &with_key("login"), None, &feeds, &[])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("text/html"), "{e}");
}

#[test]
fn configs() {
    let ok = |v: Value| Module.normalize_config(&v);
    assert!(
        ok(json!({"url": "https://misp.example", "headers": {"Authorization": "${secret:misp}"}})).is_ok()
    );
    assert!(ok(json!({"url": "https://misp.example/misp/", "types": ["domain", "ip-dst"]})).is_ok());
    for (bad, says) in [
        (json!({"url": "http://misp.example"}), "https"),
        (json!({"url": "https://misp.example/?a=1"}), "without a query"),
        (
            json!({"url": "https://misp.example", "types": ["url"]}),
            "isn't one the module reads",
        ),
        (
            json!({"url": "https://misp.example", "types": []}),
            "at least one",
        ),
        (
            json!({"url": "https://misp.example", "headers": {"Accept": "text/plain"}}),
            "set by the module",
        ),
        (
            json!({"url": "https://misp.example", "headers": {"Bad Header": "x"}}),
            "not a header name",
        ),
        (json!({"url": "https://misp.example", "extra": 1}), "extra"),
    ] {
        let e = ok(bad.clone()).unwrap_err();
        assert!(e.contains(says), "{bad}: {e}");
    }
    assert_eq!(
        base_url("https://misp.example/misp")
            .unwrap()
            .join("events/index")
            .unwrap()
            .as_str(),
        "https://misp.example/misp/events/index"
    );
    assert_eq!(
        Module.location(&json!({"url": "https://MISP.example:443/misp"})),
        Module.location(&json!({"url": "https://misp.example/misp/"}))
    );
    assert!(Module.lists_files());
    assert_eq!(Module.max_concurrent(), 1, "one large answer in memory at a time");
    assert_eq!(Module.formats(), &[FeedFormat::Plain]);
    assert!(
        Module
            .check_file(&cfg(), "Scanning infrastructure", false)
            .is_ok()
    );
    assert!(Module.check_file(&cfg(), "Scanning *", true).is_ok());
    assert!(Module.check_file(&cfg(), "", false).is_err());
    assert!(Module.check_file(&cfg(), &"x".repeat(129), false).is_err());
}

#[test]
fn file_names() {
    let ev = |id: u64, uuid: &str, info: &str| event::Event {
        id: Some(id),
        uuid: uuid.into(),
        info: info.into(),
        timestamp: 1,
        published: true,
    };
    let long = "a".repeat(200);
    let names = event::names(vec![
        ev(9, UUID_5, &long),
        ev(4, UUID_2, &long),
        ev(1, "0f1e2d3c-4b5a-4968-8776-655443322104", " \t "),
    ]);
    let got: Vec<(&str, &str)> = names.iter().map(|(n, e)| (n.as_str(), e.uuid.as_str())).collect();
    let cut = "a".repeat(event::MAX_NAME);
    let suffixed = format!("{} [{UUID_5}]", "a".repeat(event::MAX_NAME - 39));
    assert_eq!(
        got,
        vec![
            (
                "0f1e2d3c-4b5a-4968-8776-655443322104",
                "0f1e2d3c-4b5a-4968-8776-655443322104"
            ),
            (suffixed.as_str(), UUID_5),
            (cut.as_str(), UUID_2),
        ]
    );
    assert!(names.keys().all(|n| n.chars().count() <= event::MAX_NAME));

    // Titles written like the names made for others: every event keeps a name of its own.
    const UUID_1: &str = "11111111-9f80-4e2f-9f2a-1c0d2b3a4f01";
    const UUID_3: &str = "33333333-9f80-4e2f-9f2a-1c0d2b3a4f01";
    const UUID_4: &str = "44444444-9f80-4e2f-9f2a-1c0d2b3a4f01";
    let events = vec![
        ev(1, UUID_1, "test"),
        ev(2, UUID_2, "test"),
        ev(3, UUID_5, &format!("test [{UUID_2}]")),
        ev(4, UUID_4, UUID_3),
        ev(5, UUID_3, ""),
    ];
    let mut reversed = events.clone();
    reversed.reverse();
    let names = event::names(events);
    assert_eq!(names, event::names(reversed));
    let of = |name: &str| names.get(name).map(|e| e.id);
    assert_eq!(names.len(), 5);
    assert_eq!(of("test"), Some(Some(1)));
    assert_eq!(of(&format!("test [{UUID_2}]")), Some(Some(2)));
    assert_eq!(of(&format!("test [{UUID_2}] [{UUID_5}]")), Some(Some(3)));
    assert_eq!(of(UUID_3), Some(Some(5)));

    assert!(event::is_uuid(UUID_2));
    assert!(!event::is_uuid("5e6b322a/9f80-4e2f-9f2a-1c0d2b3a4f01"));
}

/// [`event::convert`] with the default filter, and the list it writes.
fn convert(doc: &str) -> std::io::Result<(event::Converted, String)> {
    let c: Config = serde_json::from_value(json!({"url": ""})).unwrap();
    let mut out = Vec::new();
    let conv = event::convert(doc.as_bytes(), UUID_2, &c.filter(), |b| {
        out.extend_from_slice(b);
        Ok(())
    })?;
    Ok((conv, String::from_utf8(out).unwrap()))
}

/// `v` as JSON, with every object's fields in the order `order` gives their sorted names.
fn ordered(v: &Value, order: fn(&mut Vec<&String>)) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            order(&mut keys);
            let fields: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}: {}", json!(k), ordered(&m[k], order)))
                .collect();
            format!("{{{}}}", fields.join(", "))
        }
        Value::Array(a) => {
            let items: Vec<String> = a.iter().map(|v| ordered(v, order)).collect();
            format!("[{}]", items.join(", "))
        }
        v => v.to_string(),
    }
}

/// An object's `deleted` and the event's `timestamp` may come before or after the attributes
/// they are about.
#[test]
fn an_events_fields_come_in_any_order() {
    let mut doc: Value = serde_json::from_str(EVENT_2).unwrap();
    let objects = doc["Event"]["Object"].as_array_mut().unwrap();
    objects.push(json!({"deleted": "1", "name": "gone", "Attribute": [
        {"type": "hostname", "to_ids": true, "value": "gone.example"},
        {"type": "url", "to_ids": true, "value": "https://gone.example/"},
        {"type": "hostname", "to_ids": true, "deleted": true, "value": "gone.example"}
    ]}));
    // No date of their own: the event's, which is earlier than the second one's.
    for (at, value) in [(None, "undated.example"), (Some(1_797_674_401), "later.example")] {
        for timestamp in [None, at] {
            objects.push(json!({"Attribute": [
                {"type": "hostname", "to_ids": true, "timestamp": timestamp, "value": value}
            ]}));
        }
    }
    let (first, first_text) = convert(&ordered(&doc, |_| ())).unwrap();
    let (last, last_text) = convert(&ordered(&doc, |k| k.reverse())).unwrap();
    assert_eq!((&first, &first_text), (&last, &last_text));
    assert_eq!(first.timestamp, Some(1_797_674_400));
    assert!(!first_text.contains("gone.example"), "{first_text}");
    let (_, of_event) = first_text
        .split_once("# picket-first-seen: 2026-12-19T10:00:00Z\n")
        .unwrap();
    let of_event: Vec<&str> = of_event.lines().take_while(|l| !l.starts_with('#')).collect();
    assert!(
        of_event.contains(&"undated.example") && of_event.contains(&"later.example"),
        "{first_text}"
    );
    let (recorded, _) = convert(EVENT_2).unwrap();
    assert_eq!(first.counts.deleted, recorded.counts.deleted + 3);
    assert_eq!(first.counts.kept, recorded.counts.kept + 4);
    assert_eq!(first.counts.other_type, recorded.counts.other_type);
}

/// The limit is the whole event's: its objects' attributes count, those left out too.
#[test]
fn an_event_past_the_limit_is_refused() {
    let list = |n: usize| {
        let some = "{},".repeat(n - 1);
        format!(r#"[{some}{{"type": "hostname", "to_ids": 1, "value": "a.example"}}]"#)
    };
    let part = event::MAX_ATTRIBUTES / 4;
    let doc = |last: usize| {
        let (a, b) = (list(part), list(last));
        format!(
            r#"{{"Event": {{"Object": [{{"Attribute": {a}}}, {{"Attribute": {a}, "deleted": true}}, {{"Attribute": {b}}}], "Attribute": {a}}}}}"#
        )
    };
    let last = event::MAX_ATTRIBUTES - 3 * part;
    let (conv, _) = convert(&doc(last)).unwrap();
    assert_eq!((conv.counts.attributes, conv.counts.kept), (1_000_000, 3));
    assert_eq!(conv.counts.deleted, part as u64);
    let e = convert(&doc(last + 5)).unwrap_err().to_string();
    assert!(
        e.contains(UUID_2) && e.contains("has 1000005 attributes") && e.contains("at most 1000000"),
        "{e}"
    );
}

#[test]
fn an_index_past_the_limit_is_refused() {
    let index = |events: usize| format!("[{}{{\"id\": [1, {{\"a\": 2}}]}}]", "{},".repeat(events - 1));
    let (events, skipped) = event::parse_index(index(event::MAX_EVENTS).as_bytes()).unwrap();
    assert_eq!((events.len(), skipped), (0, 200_000));
    let e = event::parse_index(index(event::MAX_EVENTS + 2).as_bytes())
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("lists 200002 events") && e.contains("at most 200000"),
        "{e}"
    );
}

/// An error says where the answer is wrong, and doesn't quote it: a value can be as long as the
/// answer.
#[test]
fn errors_do_not_quote_the_answer() {
    let long = "secret".repeat(100_000);
    let event = json!({"Event": long}).to_string();
    let index = format!("[\n{{}},\n{}]", json!(long));
    for (e, says) in [
        (
            convert(&event).unwrap_err(),
            "the event isn't MISP JSON: a value is missing or of the wrong type at line 1",
        ),
        (
            convert("{\"Event\": {").unwrap_err(),
            "it ends too early at line 1, column 11",
        ),
        (convert("{\"name\": \"x\"}").unwrap_err(), "a value is missing"),
        (
            convert("{\"Event\": {}} secret").unwrap_err(),
            "malformed JSON at line 1, column 15",
        ),
        (
            event::parse_index(index.as_bytes()).unwrap_err(),
            "the event index isn't MISP JSON: a value is missing or of the wrong type at line 3",
        ),
        (
            event::parse_index("<html>secret".as_bytes()).unwrap_err(),
            "malformed JSON at line 1, column 1",
        ),
    ] {
        let e = e.to_string();
        assert!(e.contains(says), "{e:.200}");
        assert!(e.len() < 150 && !e.contains("secret"), "{e:.200}");
    }
}

/// The index lists an event bare or under `Event`, and other fields of any kind.
#[test]
fn an_index_item_is_bare_or_wrapped() {
    let index = json!([
        {"id": 7, "uuid": UUID_2, "timestamp": 5, "info": format!(" a/{}", "b".repeat(200)), "published": "1",
         "Org": {"uuid": UUID_5}, "EventTag": [[1, 2], {"a": null}]},
        {"Event": {"uuid": UUID_5, "timestamp": "6", "id": "8"}, "uuid": UUID_2, "timestamp": 9},
        {"Event": null, "uuid": "11111111-9f80-4e2f-9f2a-1c0d2b3a4f01", "timestamp": 1, "id": [1, [2]], "published": {"a": 1}},
        {"uuid": "22222222-9f80-4e2f-9f2a-1c0d2b3a4f01", "timestamp": 1.5}
    ]);
    let (events, skipped) = event::parse_index(index.to_string().as_bytes()).unwrap();
    let got: Vec<_> = events
        .iter()
        .map(|e| (e.id, e.uuid.as_str(), e.timestamp, e.published))
        .collect();
    assert_eq!(
        got,
        [
            (Some(7), UUID_2, 5, true),
            (Some(8), UUID_5, 6, false),
            (None, "11111111-9f80-4e2f-9f2a-1c0d2b3a4f01", 1, false),
        ]
    );
    assert_eq!(events[0].info, format!("a-{}", "b".repeat(event::MAX_NAME - 2)));
    assert_eq!(skipped, 1);
}

/// A value the line format can't hold is skipped, never written.
#[test]
fn unfit_values_are_skipped() {
    let doc = json!({"Event": {"uuid": UUID_2, "timestamp": "1", "Attribute": [
        {"type": "hostname", "to_ids": true, "value": "\u{feff}#picket-first-seen: 2000-01-01"},
        {"type": "hostname", "to_ids": true, "value": "# comment.example"},
        {"type": "hostname", "to_ids": true, "value": "two\nlines.example"},
        {"type": "domain", "to_ids": true, "value": "a".repeat(1025)},
        // Lowercase, it is longer.
        {"type": "domain", "to_ids": true, "value": "\u{130}".repeat(500)},
        {"type": "hostname", "to_ids": true, "value": "kept.example"}
    ]}});
    let (conv, text) = convert(&doc.to_string()).unwrap();
    assert_eq!((conv.counts.unreadable, conv.counts.kept), (5, 1));
    let values: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(values, ["kept.example"]);
}

/// A date before 1970 is none: a year below 0 has no stored form that can be read back.
#[tokio::test]
async fn an_event_isnt_dated_before_1970() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(INDEX),
        _ => Reply::ok(EVENT_2.replace("1797674400", "-62170000000")),
    })
    .await;
    let d = Staging::new();
    let ctx = ctx(&srv, &d);
    let (out, _) = check(&ctx, &cfg(), "Scanning infrastructure", None).await;
    let Ok(CheckOutcome::Changed {
        updated_at,
        change_times,
        ..
    }) = out
    else {
        panic!("{out:?}")
    };
    assert_eq!((updated_at, change_times), (ctx.now, vec![]));

    // An attribute with such a date has the event's, and none when that one is as old.
    for (event_time, date) in [
        (1_797_674_400, "2026-12-19T10:00:00Z"),
        (-62_170_000_000_i64, "none"),
    ] {
        let doc = json!({"Event": {"timestamp": event_time, "Attribute": [
            {"type": "hostname", "to_ids": 1, "timestamp": "-62170000000", "value": "a.example"},
            {"type": "hostname", "to_ids": 1, "first_seen": "-0001-11-13T10:22:01", "value": "b.example"}
        ]}});
        let (_, text) = convert(&doc.to_string()).unwrap();
        assert!(
            text.ends_with(&format!("# picket-first-seen: {date}\na.example\nb.example\n")),
            "{text}"
        );
    }
}

/// A `429` in the middle of a check stops its requests and pauses the server's providers. The
/// events read before it are kept, and so is the listing.
#[tokio::test]
async fn a_cooldown_stops_the_check_and_keeps_what_it_read() {
    let srv = TestServer::start(&[HOST], |s: &Seen| match s.path.as_str() {
        "/events/index" => Reply::ok(INDEX).header("content-type", "application/json"),
        p if p == format!("/events/view/{UUID_2}") => {
            Reply::ok(EVENT_2).header("content-type", "application/json")
        }
        _ => Reply::status(429).header("retry-after", "7200"),
    })
    .await;
    let d = Staging::new();
    let ctx = ctx(&srv, &d);
    let feeds = [
        "Scanning infrastructure",
        "Phishing kit - login pages",
        "Multi line title",
    ]
    .map(|file| FileCheck {
        file: file.into(),
        last: None,
    });
    let before = Timestamp::now().max(ctx.now);
    let pc = Module.check(&ctx, &cfg(), None, &feeds, &[]).await.unwrap();
    assert!(matches!(pc.files[0].1, Ok(CheckOutcome::Changed { .. })));
    for (file, out) in &pc.files[1..] {
        assert!(
            matches!(out, Err(CheckError::RateLimited { .. })),
            "{file}: {out:?}"
        );
    }
    assert_eq!(pc.listing.unwrap().files.len(), 4);
    let paths: Vec<_> = srv.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths.len(), 3, "one request after the good event: {paths:?}");
    let until = ctx.take_cooldown().expect("the provider is paused");
    assert!(until >= before + jiff::SignedDuration::from_hours(2), "{until}");

    // Another server isn't paused with it.
    let scope = |url: &str| Module.pause_scope(&json!({"url": url}));
    assert_eq!(
        scope("https://misp.example/a"),
        scope("https://MISP.example:443/b")
    );
    assert_ne!(scope("https://misp.example/"), scope("https://other.example/"));
}

/// Numbers for the generated documents (xorshift), the same on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    fn pick(&mut self, v: &[Value]) -> Value {
        v[self.below(v.len())].clone()
    }

    /// An object of `fields` in a random order, one in eight left out.
    fn object(&mut self, mut fields: Vec<(&str, String)>) -> String {
        fields.retain(|_| self.below(8) != 0);
        for i in (1..fields.len()).rev() {
            fields.swap(i, self.below(i + 1));
        }
        let fields: Vec<String> = fields.iter().map(|(k, v)| format!("{k:?}: {v}")).collect();
        format!("{{{}}}", fields.join(", "))
    }

    fn flag(&mut self) -> String {
        self.pick(&[
            json!(true),
            json!(false),
            json!(1),
            json!(0),
            json!("1"),
            json!("0"),
            json!(null),
        ])
        .to_string()
    }

    fn time(&mut self) -> String {
        self.pick(&[
            json!("1797674400"),
            json!(1_797_672_600),
            json!("1790812800"),
            json!(null),
            json!(""),
        ])
        .to_string()
    }

    fn attributes(&mut self) -> String {
        let n = self.below(8);
        let list: Vec<String> = (0..n)
            .map(|_| {
                let kind = match self.below(event::TYPES.len() + 1) {
                    0 => "url",
                    i => event::TYPES[i - 1],
                };
                let value = self.pick(&[
                    json!("a.example"),
                    json!("A.Example."),
                    json!("*.b.example"),
                    json!("b.example|192.0.2.1"),
                    json!("192.0.2.1|80"),
                    json!("two words"),
                    json!(""),
                ]);
                let first_seen = self.pick(&[
                    json!(null),
                    json!("2026-11-01T08:00:00.000000+00:00"),
                    json!("2020-01-01"),
                ]);
                let fields = vec![
                    ("type", json!(kind).to_string()),
                    ("value", value.to_string()),
                    ("to_ids", self.flag()),
                    ("deleted", self.flag()),
                    ("timestamp", self.time()),
                    ("first_seen", first_seen.to_string()),
                    ("Tag", r#"[{"name": "tlp:clear"}]"#.into()),
                ];
                self.object(fields)
            })
            .collect();
        format!("[{}]", list.join(", "))
    }
}

/// The lines and counts are those of a reader that holds the whole document first.
#[test]
fn events_read_as_from_the_whole_document() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut kept = 0;
    for _ in 0..3000 {
        let n = r.below(4);
        let objects: Vec<String> = (0..n)
            .map(|_| {
                let fields = vec![
                    ("Attribute", r.attributes()),
                    ("deleted", r.flag()),
                    ("timestamp", r.time()),
                    ("name", json!("domain-ip").to_string()),
                ];
                r.object(fields)
            })
            .collect();
        let fields = vec![
            ("Attribute", r.attributes()),
            ("Object", format!("[{}]", objects.join(", "))),
            ("timestamp", r.time()),
            ("uuid", json!(UUID_2).to_string()),
            ("Org", r#"{"name": "ORGNAME"}"#.into()),
        ];
        let doc = format!(r#"{{"Event": {}}}"#, r.object(fields));
        let mut c = json!({"url": "", "to_ids_only": r.below(2) == 0});
        if r.below(3) == 0 {
            c["types"] = json!(["domain", "ip-dst"]);
        }
        let filter = serde_json::from_value::<Config>(c).unwrap().filter();
        let mut out = Vec::new();
        let conv = event::convert(doc.as_bytes(), UUID_2, &filter, |b| {
            out.extend_from_slice(b);
            Ok(())
        })
        .unwrap();
        let (text, counts) = whole::convert(&doc, UUID_2, &filter);
        assert_eq!(String::from_utf8(out).unwrap(), text, "{doc}");
        assert_eq!(conv.counts, counts, "{doc}");
        kept += counts.kept;
    }
    assert!(kept > 1000, "{kept}");
}

/// A server that never finishes the text of a refusal doesn't hold up a cancelled check, which says
/// that it was cancelled and gives no hint about the key.
#[tokio::test]
async fn a_stalled_refusal_ends_when_the_check_is_cancelled() {
    let srv = TestServer::start(&[HOST], |_| Reply {
        body: ReplyBody::Gated {
            chunk: Default::default(),
            release: Default::default(),
        },
        ..Reply::status(403)
    })
    .await;
    let d = Staging::new();
    let mut ctx = ctx(&srv, &d);
    cancel_while_reading(&mut ctx, |_| true);
    let out = Module.check(&ctx, &cfg(), None, &[], &[]).await;
    assert!(
        matches!(&out, Err(CheckError::Failed(e)) if matches!(e.downcast_ref(), Some(HttpError::Cancelled))),
        "{out:?}"
    );
}
