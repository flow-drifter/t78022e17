//! Every `limit` and bound the UI API takes is the one core enforces (api.md §7).

use crate::common;
use common::Core;
use common::bundles::{get, ui};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    c.state.clock.pin(true);
    c
}

/// A core whose paths' objects exist (system feeds and bundles, and an added feed provider `p`),
/// and its OpenAPI document.
async fn core_and_doc() -> (Core, Value) {
    let c = core().await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "p", "name": "P", "module": "http", "enabled": false,
                      "config": {"url": "https://lists.example/p.txt"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let (st, doc) = get(&c, "/openapi.json").await;
    assert_eq!(st, StatusCode::OK);
    (c, doc)
}

/// A GET path of the document relative to the API, and a query string start for it naming an
/// object that exists and holding its other required parameters with a value they accept.
fn base(path: &str, params: &[Value]) -> (String, String) {
    let rel = path.trim_start_matches("/api/ui/v1");
    let id = if rel.starts_with("/feeds/") {
        "manual-allow"
    } else if rel.starts_with("/bundles/") {
        "block-common"
    } else if rel.starts_with("/feed-providers/") {
        "p"
    } else if rel.starts_with("/alerts/") {
        // No alert: one core raises in the background would otherwise take a small id.
        "9223372036854775807"
    } else {
        "1"
    };
    let mut base = rel.replace("{id}", id) + "?";
    for p in params
        .iter()
        .filter(|p| p["in"] == "query" && p["required"] == true)
    {
        let v = p["schema"]["enum"][0].as_str().unwrap_or("x");
        base += &format!("{}={v}&", p["name"].as_str().unwrap());
    }
    (rel.to_string(), base)
}

/// Whether a GET of `rel` answered as one that read its object: `alerts/{id}/evidence` has no alert
/// to read, `diagnostics/edges/1` no edge, and `bundles/block-common/suricata-coverage` no
/// published generated Suricata archive yet.
fn read(rel: &str, st: StatusCode) -> bool {
    st == StatusCode::OK
        || (matches!(
            rel,
            "/alerts/{id}/evidence" | "/diagnostics/edges/{id}" | "/bundles/{id}/suricata-coverage"
        ) && st == StatusCode::NOT_FOUND)
}

/// F7 (api.md §7: the UI's client is generated from the OpenAPI document; README §2 Untrusted
/// input): every `limit` the document declares has the bounds core enforces: 0 and one past the
/// maximum are refused (`400` naming the range, nothing quietly clamped), the maximum is taken.
/// So are the backtest's `days` and `k`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_limit_has_the_bounds_core_enforces() {
    let (c, doc) = core_and_doc().await;
    let mut checked = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        let Some(params) = item["get"]["parameters"].as_array() else {
            continue;
        };
        let Some(limit) = params.iter().find(|p| p["name"] == "limit") else {
            continue;
        };
        assert_eq!(limit["schema"]["minimum"], 1, "{path}");
        let max = limit["schema"]["maximum"]
            .as_u64()
            .unwrap_or_else(|| panic!("{path}: no maximum"));
        let (rel, base) = base(path, params);
        for bad in [0, max + 1] {
            let (st, v) = get(&c, &format!("{base}limit={bad}")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{base}limit={bad}: {v}");
            assert_eq!(v["error"]["message"], format!("limit: 1 to {max}"), "{base}: {v}");
        }
        let (st, v) = get(&c, &format!("{base}limit={max}")).await;
        assert!(read(&rel, st), "{base}limit={max}: {st} {v}");
        checked.push(rel.to_string());
    }
    assert!(checked.len() >= 25, "{checked:?}");
    for p in [
        "/top",
        "/logs",
        "/alerts/{id}/evidence",
        "/temp-allows",
        "/dnssec/queue",
        "/feeds",
    ] {
        assert!(checked.iter().any(|c| c == p), "{p}: {checked:?}");
    }
    for (q, ok) in [
        ("days=0", false),
        ("days=61", false),
        ("days=60", true),
        ("k=0.05", false),
        ("k=50.5", false),
        ("k=0.1", true),
    ] {
        let (st, v) = get(&c, &format!("/feed-providers/p/backtest?{q}")).await;
        assert_eq!(st == StatusCode::OK, ok, "{q}: {st} {v}");
        if !ok {
            assert_eq!(st, StatusCode::BAD_REQUEST, "{q}: {v}");
        }
    }
}

/// #413: a paged list's `cursor`, when sent, is one the list gave: an empty one is refused like
/// any other it didn't give (the document says `minLength: 1`), and leaving it out reads the
/// first page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_cursor_refuses_an_empty_one() {
    let (c, doc) = core_and_doc().await;
    let mut checked = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        let Some(params) = item["get"]["parameters"].as_array() else {
            continue;
        };
        let Some(cursor) = params.iter().find(|p| p["name"] == "cursor") else {
            continue;
        };
        assert_eq!(cursor["schema"]["minLength"], 1, "{path}");
        let (rel, base) = base(path, params);
        let (st, v) = get(&c, &format!("{base}cursor=")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{base}cursor=: {v}");
        let (st, v) = get(&c, &base).await;
        assert!(read(&rel, st), "{base}: {st} {v}");
        checked.push(rel);
    }
    assert!(checked.len() >= 20, "{checked:?}");
    for p in [
        "/temp-allows",
        "/logs",
        "/alerts",
        "/devices",
        "/dnssec/results",
        "/feeds/{id}/entries",
    ] {
        assert!(checked.iter().any(|c| c == p), "{p}: {checked:?}");
    }
}

/// #413: a query parameter whose schema declares an enum takes only its values: an unknown or an
/// empty value is refused, unless `""` is one of them; leaving it out takes its default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_enum_filter_refuses_other_values() {
    let (c, doc) = core_and_doc().await;
    let mut checked = Vec::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        let Some(params) = item["get"]["parameters"].as_array() else {
            continue;
        };
        let (rel, base) = base(path, params);
        // Only where the path's object exists (`queues/1` doesn't): else a not found comes first.
        if get(&c, &base).await.0 != StatusCode::OK {
            continue;
        }
        for p in params
            .iter()
            .filter(|p| p["in"] == "query" && p["required"] != true)
        {
            let Some(values) = p["schema"]["enum"].as_array() else {
                continue;
            };
            let name = p["name"].as_str().unwrap();
            for bad in ["", "nope"] {
                if values.iter().any(|v| v == bad) {
                    continue;
                }
                let (st, v) = get(&c, &format!("{base}{name}={bad}")).await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "{base}{name}={bad}: {v}");
            }
            checked.push(format!("{rel} {name}"));
        }
    }
    for p in [
        "/alerts kind",
        "/feeds/{id}/entries rule_type",
        "/logs match",
        "/logs/totals match",
    ] {
        assert!(checked.iter().any(|c| c == p), "{p}: {checked:?}");
    }
    // `decision` accepts comma-separated `LogDecision` values rather than a single enum token.
    for path in ["/logs", "/logs/totals"] {
        let (st, v) = get(&c, &format!("{path}?decision=block,servfail")).await;
        assert_eq!(st, StatusCode::OK, "{path}?decision=block,servfail: {v}");
        for bad in ["", "nope", "block,", ",block", "block,nope"] {
            let (st, v) = get(&c, &format!("{path}?decision={bad}")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{path}?decision={bad}: {v}");
        }
    }
}
