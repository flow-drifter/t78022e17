//! System → Diagnostics (#369): core's lines and the sources, admin only.

use crate::common;
use common::bundles::get;
use common::edge::{FakeEdge, eventually, hello, recv_changed, recv_type, send};
use picket_core::diag::{BUFFER, Severity};
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread")]
async fn core_lines_are_admin_only_redacted_and_plain() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for path in ["/diagnostics/core", "/diagnostics/sources"] {
        let r = reqwest::get(format!("{}/api/ui/v1{path}", c.base("http")))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    BUFFER.push(
        Severity::Warn,
        "picket_core::it",
        "probe-5d1 fetch https://ann:pw@feeds.example/l?api_key=k9 \u{1b}[2Jcleared\u{7}",
    );
    BUFFER.push(Severity::Info, "picket_core::it", "probe-5d1 quiet");
    let (st, v) = get(&c, "/diagnostics/core?q=PROBE-5D1&severity=warn").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["severity"], json!("warn"));
    assert_eq!(
        (&items[0]["area"], &items[0]["plugin"]),
        (&json!("system"), &Value::Null)
    );
    for (component, count) in [("system,plugin:x", 2), ("feeds", 0), ("plugin:x", 0)] {
        let (_, v) = get(
            &c,
            &format!("/diagnostics/core?q=probe-5d1&component={component}"),
        )
        .await;
        assert_eq!(v["items"].as_array().unwrap().len(), count, "{component}: {v}");
    }
    let (st, _) = get(&c, "/diagnostics/core?component=nothing").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(items[0]["target"], json!("picket_core::it"));
    assert_eq!(
        items[0]["text"],
        json!("probe-5d1 fetch https://[redacted]@feeds.example/l?api_key=[redacted] cleared")
    );
    assert_eq!(v["next_cursor"], Value::Null);

    let (st, v) = get(&c, "/diagnostics/core?q=probe-5d1&limit=1").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["text"], json!("probe-5d1 quiet"));
    let cursor = v["next_cursor"].as_str().unwrap().to_owned();
    let (_, v) = get(
        &c,
        &format!("/diagnostics/core?q=probe-5d1&limit=1&cursor={cursor}"),
    )
    .await;
    assert!(
        v["items"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("probe-5d1 fetch"),
        "{v}"
    );

    // `q` is at most 256 characters, however many bytes they take.
    let (st, v) = get(&c, &format!("/diagnostics/core?q={}", "%C3%A9".repeat(256))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = get(&c, &format!("/diagnostics/core?q={}", "a".repeat(257))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

    for bad in [
        "cursor=nope",
        "limit=201",
        "limit=0",
        "from=yesterday",
        "severity=loud",
    ] {
        let (st, v) = get(&c, &format!("/diagnostics/core?{bad}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sources_list_core_then_edges_with_their_connectivity() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let on = FakeEdge::registered(&c, "on").await;
    let _off = FakeEdge::registered(&c, "off").await;
    let (mut ws, _) = on.session(hello("b1")).await;
    let online = |v: &Value| {
        v.as_array().is_some_and(|a| {
            a.iter()
                .any(|s| s["name"] == json!("on") && s["online"] == json!(true))
        })
    };
    assert!(eventually(|| async { online(&get(&c, "/diagnostics/sources").await.1) }).await);
    let (st, v) = get(&c, "/diagnostics/sources").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let a = v.as_array().unwrap();
    assert_eq!(a.len(), 3, "{v}");
    assert_eq!(
        (&a[0]["kind"], &a[0]["id"], &a[0]["available"], &a[0]["online"]),
        (&json!("core"), &json!("core"), &json!(true), &json!(true))
    );
    let on = a.iter().find(|s| s["name"] == json!("on")).unwrap();
    assert_eq!((&on["kind"], &on["available"]), (&json!("edge"), &json!(true)));
    assert!(on["last_seen"].is_string(), "{v}");
    let off = a.iter().find(|s| s["name"] == json!("off")).unwrap();
    assert_eq!((&off["online"], &off["last_seen"]), (&json!(false), &Value::Null));
    assert_eq!(off["available"], json!(false));
    assert_eq!(
        (&a[0]["diag_log"], &off["diag_log"]),
        (&Value::Null, &Value::Null)
    );

    // Where an edge's lines go, as its heartbeat says.
    let mut hb = common::edge::heartbeat("b1", jiff::Timestamp::now(), 1000, 1);
    hb["diag_log"] = json!({"destination": "journal", "reason": "unmounted", "lost": 2});
    send(&mut ws, json!({"type": "heartbeat", "data": hb})).await;
    let reported = |v: &Value| {
        v.as_array().is_some_and(|a| {
            a.iter().any(|s| {
                s["name"] == json!("on")
                    && s["diag_log"] == json!({"destination": "journal", "reason": "unmounted", "lost": 2})
            })
        })
    };
    assert!(eventually(|| async { reported(&get(&c, "/diagnostics/sources").await.1) }).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn core_lines_export_as_an_uncached_text_file() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let url = format!("{}/api/ui/v1/diagnostics/core/export", c.base("http"));
    assert_eq!(
        reqwest::get(&url).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    BUFFER.push(Severity::Info, "picket_core::it", "export-8c2 first n=1");
    BUFFER.push(Severity::Error, "picket_core::it", "export-8c2 second");
    let r = common::bundles::ui(&c, reqwest::Method::GET, "/diagnostics/core/export?q=export-8c2")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers().clone();
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(h["cache-control"], "no-store");
    let cd = h["content-disposition"].to_str().unwrap();
    assert!(
        cd.starts_with("attachment; filename=\"picket-core-diagnostics-") && cd.ends_with(".txt\""),
        "{cd}"
    );
    let body = r.text().await.unwrap();
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 2, "{body}");
    assert!(
        lines[0].ends_with(" INFO  picket_core::it: export-8c2 first n=1"),
        "{body}"
    );
    assert!(
        lines[1].ends_with(" ERROR picket_core::it: export-8c2 second"),
        "{body}"
    );

    let r = common::bundles::ui(
        &c,
        reqwest::Method::GET,
        "/diagnostics/core/export?q=export-8c2&severity=error",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.text().await.unwrap().lines().count(), 1);
    let (st, v) = get(&c, "/diagnostics/core/export?from=soon").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
}

/// A download that stops reading holds the one export slot only until it has taken no chunk for
/// the download bound: then a later export runs, and the stalled response ends in error rather
/// than as a short file. (nextest runs each test in its own process, so the process-wide slot
/// isn't shared with another test's export.)
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_core_export_gives_up_its_slot_and_fails() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state
        .recovery
        .set_stream_idle(std::time::Duration::from_secs(2));
    // About 7 MB: more than the socket buffers and the transport's own hold.
    let pad = "lorem ipsum ".repeat(40);
    for n in 0..15_000 {
        BUFFER.push(
            Severity::Info,
            "picket_core::it",
            &format!("stall-5f3 n={n} {pad}"),
        );
    }

    // A client that reads the response's head and then nothing, with a small receive buffer.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let mut stalled = sock.connect(c.web()).await.unwrap();
    let req = format!(
        "GET /api/ui/v1/diagnostics/core/export?q=stall-5f3 HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Cookie: {}\r\nX-Picket-UI: 1\r\n\r\n",
        c.cookie()
    );
    stalled.write_all(req.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut buf = [0u8; 1024];
        let n = stalled.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed before the head");
        got.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");

    let (st, v) = get(&c, "/diagnostics/core/export?q=nothing-5f3").await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("busy")),
        "{v}"
    );
    // Once the bound has passed the slot is free again.
    assert!(
        eventually(|| async {
            let r = common::bundles::ui(&c, reqwest::Method::GET, "/diagnostics/core/export?q=nothing-5f3")
                .send()
                .await
                .unwrap();
            r.status() == StatusCode::OK
        })
        .await
    );

    // What the stalled client reads now ends without the chunked body's last chunk.
    assert!(head.contains("transfer-encoding: chunked"), "{head}");
    let rest = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let mut buf = vec![0u8; 64 << 10];
        loop {
            match stalled.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(rest.is_ok(), "the stalled response never ended");
    assert!(
        !got.ends_with(b"\r\n0\r\n\r\n"),
        "the stalled response ended as if whole"
    );
}

/// Reads `path` on its own task, so the fake edge can answer meanwhile.
fn read(c: &common::Core, path: String) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    let ui = common::bundles::ui(c, reqwest::Method::GET, &path);
    tokio::spawn(async move {
        let r = ui.send().await.unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    })
}

fn reply(id: &Value, items: Value, next_cursor: Value) -> Value {
    json!({"type": "diag_reply", "data": {"id": id, "page": {"items": items, "next_cursor": next_cursor, "gaps": ["removed"]}}})
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edges_page_is_read_from_it_over_its_session() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let a = FakeEdge::registered(&c, "a").await;
    let (st, v) = get(&c, &format!("/diagnostics/edges/{}", a.id)).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("offline")),
        "{v}"
    );
    for path in ["/diagnostics/edges/%FF", "/diagnostics/edges/%FF/export"] {
        let (st, v) = get(&c, path).await;
        assert_eq!(
            (st, &v["error"]["code"]),
            (StatusCode::BAD_REQUEST, &json!("bad_request")),
            "{path}: {v}"
        );
    }
    let (st, _) = get(&c, "/diagnostics/edges/no-such-edge").await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (mut ws, _) = a.session(hello("b1")).await;
    let pending = read(
        &c,
        format!(
            "/diagnostics/edges/{}?process=helper&severity=warn&q=Probe&limit=5&cursor=c1",
            a.id
        ),
    );
    let req = recv_type(&mut ws, "diag_request").await.expect("diag_request");
    let q = &req["query"];
    assert_eq!(
        (
            &q["source"],
            &q["severity"],
            &q["text"],
            &q["limit"],
            &q["cursor"]
        ),
        (
            &json!("helper"),
            &json!("warn"),
            &json!("Probe"),
            &json!(5),
            &json!("c1")
        ),
        "{req}"
    );
    let line = json!({"id": "f1.2.3", "at": "2026-12-10T10:00:00.000000Z", "severity": "error", "text": "probe failed"});
    send(&mut ws, reply(&req["id"], json!([line]), json!("c2"))).await;
    let (st, v) = pending.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({"items": [{"id": "f1.2.3", "at": "2026-12-10T10:00:00.000000Z", "severity": "error", "text": "probe failed"}],
               "next_cursor": "c2", "gaps": ["removed"]})
    );

    // The edge's own refusal of a cursor.
    let pending = read(&c, format!("/diagnostics/edges/{}?cursor=old", a.id));
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"], "error": "bad_cursor"}}),
    )
    .await;
    assert_eq!(pending.await.unwrap().0, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_read_holds_up_nothing_else_and_one_edge_takes_one_at_a_time() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let first = read(&c, format!("/diagnostics/edges/{}", a.id));
    let req = recv_type(&mut ws, "diag_request").await.unwrap();

    // While the edge hasn't answered: a second read of it is busy …
    let (st, v) = get(&c, &format!("/diagnostics/edges/{}", a.id)).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("busy")),
        "{v}"
    );
    // … a config change still goes out at once, and a heartbeat is still taken.
    assert!(c.state.edges.hub.live(&a.id).heartbeat.is_none());
    c.state
        .config
        .apply(
            picket_core::config::model::EntityKind::Profile,
            picket_core::config::Op::Create(json!({"id": "diag", "name": "diag"})),
            picket_core::config::Actor::cli(),
            None,
        )
        .await
        .unwrap();
    recv_changed(&mut ws, "")
        .await
        .expect("changed while a read is pending");
    send(
        &mut ws,
        json!({"type": "heartbeat", "data": common::edge::heartbeat("b1", jiff::Timestamp::now(), 1000, 1)}),
    )
    .await;
    assert!(eventually(|| async { c.state.edges.hub.live(&a.id).heartbeat.is_some() }).await);

    send(&mut ws, reply(&req["id"], json!([]), Value::Null)).await;
    assert_eq!(first.await.unwrap().0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_session_ends_its_read_and_its_late_reply_is_dropped() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let a = FakeEdge::registered(&c, "a").await;
    let (mut old, _) = a.session(hello("b1")).await;
    let pending = read(&c, format!("/diagnostics/edges/{}", a.id));
    let stale = recv_type(&mut old, "diag_request").await.unwrap();

    let (mut ws, _) = a.session(hello("b1")).await;
    let (st, v) = pending.await.unwrap();
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("offline")),
        "{v}"
    );

    // The new session's read takes only its own reply: the old request's id is dropped.
    let pending = read(&c, format!("/diagnostics/edges/{}", a.id));
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    assert_ne!(req["id"], stale["id"]);
    let line =
        |t: &str| json!([{"id": t, "at": "2026-12-10T10:00:00.000000Z", "severity": "info", "text": t}]);
    send(&mut ws, reply(&stale["id"], line("late"), Value::Null)).await;
    send(&mut ws, reply(&req["id"], line("fresh"), Value::Null)).await;
    let (st, v) = pending.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["text"], json!("fresh"), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edges_export_pages_through_it_oldest_first_one_at_a_time() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let a = FakeEdge::registered(&c, "a").await;
    let (mut ws, _) = a.session(hello("b1")).await;
    let path = format!("/diagnostics/edges/{}/export?process=updater&q=lock", a.id);
    let export = {
        let ui = common::bundles::ui(&c, reqwest::Method::GET, &path);
        tokio::spawn(async move {
            let r = ui.send().await.unwrap();
            let cd = r.headers()["content-disposition"].to_str().unwrap().to_owned();
            (r.status(), cd, r.text().await.unwrap())
        })
    };
    let line = |n: u32, sev: &str| json!({"id": format!("f{n}"), "at": format!("2026-12-10T10:00:0{n}.000000Z"), "severity": sev, "text": format!("lock {n}")});
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    let q = &req["query"];
    assert_eq!(
        (&q["source"], &q["text"], &q["cursor"]),
        (&json!("updater"), &json!("lock"), &Value::Null),
        "{req}"
    );
    let from: jiff::Timestamp = q["from"].as_str().unwrap().parse().unwrap();
    let span = jiff::Timestamp::now().duration_since(from);
    assert!((span.as_secs() - 72 * 3600).abs() < 60, "{span:?}");

    // A second export of the same edge waits for none: it's refused.
    let (st, v) = get(&c, &path).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("busy")),
        "{v}"
    );

    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"],
               "page": {"items": [line(3, "error"), line(2, "info")], "next_cursor": "c2"}}}),
    )
    .await;
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    assert_eq!(req["query"]["cursor"], json!("c2"));
    send(&mut ws, json!({"type": "diag_reply", "data": {"id": req["id"], "page": {"items": [line(1, "warn")], "next_cursor": null, "gaps": ["restarted", "removed", "unreadable"]}}})).await;
    let (st, cd, body) = export.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        cd.starts_with("attachment; filename=\"picket-edge-update-diagnostics-"),
        "{cd}"
    );
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(
        lines,
        [
            "[gap: lines are missing here: the edge could not read a diagnostic file]",
            "[gap: lines are missing here: a log file was deleted by the edge's retention]",
            "2026-12-10T10:00:01.000000Z WARN  picket-edge-update: lock 1",
            "[gap: lines are missing here: the edge restarted: lines it kept in memory are gone]",
            "2026-12-10T10:00:02.000000Z INFO  picket-edge-update: lock 2",
            "2026-12-10T10:00:03.000000Z ERROR picket-edge-update: lock 3",
        ]
    );

    // Retention removal on the oldest page places its gap marker before the oldest exported line,
    // while cursor-file deletion between pages with older buffered lines places its marker between
    // the pages.
    let export2 = {
        let ui = common::bundles::ui(
            &c,
            reqwest::Method::GET,
            &format!("/diagnostics/edges/{}/export", a.id),
        );
        tokio::spawn(async move {
            let r = ui.send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        })
    };
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"],
               "page": {"items": [line(2, "info")], "next_cursor": "c2", "gaps": []}}}),
    )
    .await;
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    let mem_line =
        json!({"id": "m1.1", "at": "2026-12-10T10:00:01.000000Z", "severity": "warn", "text": "buffered 1"});
    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"],
               "page": {"items": [mem_line], "next_cursor": null, "gaps": ["removed", "dropped"]}}}),
    )
    .await;
    let (st, body) = export2.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{body}");
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(
        lines,
        [
            "[gap: lines are missing here: the edge's in-memory buffer dropped older lines]",
            "2026-12-10T10:00:01.000000Z WARN  picket-edge: buffered 1",
            "[gap: lines are missing here: a log file was deleted by the edge's retention]",
            "2026-12-10T10:00:02.000000Z INFO  picket-edge: lock 2",
        ]
    );

    // Continuing past an unreadable newest/intermediate rotation forwards both the unreadable gap
    // marker and the readable older pages into the exported text.
    let export3 = {
        let ui = common::bundles::ui(
            &c,
            reqwest::Method::GET,
            &format!("/diagnostics/edges/{}/export", a.id),
        );
        tokio::spawn(async move {
            let r = ui.send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        })
    };
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"],
               "page": {"items": [line(2, "warn")], "next_cursor": "c2", "gaps": ["unreadable"]}}}),
    )
    .await;
    let req = recv_type(&mut ws, "diag_request").await.unwrap();
    assert_eq!(req["query"]["cursor"], json!("c2"));
    send(
        &mut ws,
        json!({"type": "diag_reply", "data": {"id": req["id"],
               "page": {"items": [line(1, "info")], "next_cursor": null, "gaps": []}}}),
    )
    .await;
    let (st, body) = export3.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{body}");
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(
        lines,
        [
            "2026-12-10T10:00:01.000000Z INFO  picket-edge: lock 1",
            "[gap: lines are missing here: the edge could not read a diagnostic file]",
            "2026-12-10T10:00:02.000000Z WARN  picket-edge: lock 2",
        ]
    );

    // Dropping a stalled export request releases the server's per-edge export slot so a
    // subsequent export succeeds rather than staying permanently busy.
    let stalled = {
        let ui = common::bundles::ui(
            &c,
            reqwest::Method::GET,
            &format!("/diagnostics/edges/{}/export", a.id),
        );
        tokio::spawn(async move {
            drop(ui.send().await);
        })
    };
    let stalled_req = recv_type(&mut ws, "diag_request").await.unwrap();
    stalled.abort();
    assert!(stalled.await.unwrap_err().is_cancelled());
    // Retry until the server observes the dropped TCP stream and releases both the export slot
    // and the pending diagnostic request slot.
    let mut retry = common::wait::Retry::new(
        std::time::Duration::from_secs(5),
        std::time::Duration::from_millis(25),
        std::time::Duration::from_millis(100),
    );
    let next_export = loop {
        let ui = common::bundles::ui(
            &c,
            reqwest::Method::GET,
            &format!("/diagnostics/edges/{}/export", a.id),
        );
        let mut probe = tokio::spawn(async move {
            let r = ui.send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        });
        tokio::select! {
            req = recv_type(&mut ws, "diag_request") => {
                let req = req.expect("edge session must stay open");
                assert_ne!(req["id"], stalled_req["id"]);
                send(
                    &mut ws,
                    json!({"type": "diag_reply", "data": {"id": req["id"],
                           "page": {"items": [line(4, "info")], "next_cursor": null, "gaps": []}}}),
                )
                .await;
                break probe.await.unwrap();
            }
            res = &mut probe => {
                let (st, body) = res.unwrap();
                assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
                assert!(
                    retry.again().await,
                    "stalled export slot must release after client cancel"
                );
            }
        }
    };
    let (st, body) = next_export;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.contains("lock 4"), "{body}");
}
