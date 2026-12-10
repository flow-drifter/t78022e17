//! System → Diagnostics (#369): core's lines and the sources, admin only.

use crate::common;
use common::bundles::get;
use common::edge::{FakeEdge, eventually, hello};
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
    let (_ws, _) = on.session(hello("b1")).await;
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
    assert_eq!((&on["kind"], &on["available"]), (&json!("edge"), &json!(false)));
    assert!(on["last_seen"].is_string(), "{v}");
    let off = a.iter().find(|s| s["name"] == json!("off")).unwrap();
    assert_eq!((&off["online"], &off["last_seen"]), (&json!(false), &Value::Null));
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
