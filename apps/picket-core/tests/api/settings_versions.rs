//! A settings write from a stale read is refused (`base_version`, api.md §7).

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

/// ui/API-NEEDS A-50: `PUT settings?base_version=…` is refused (409 `settings_changed`) when the
/// settings changed since the read whose `version` it names; without it the write is
/// unconditional, and a write that changes nothing keeps the version.
#[tokio::test(flavor = "multi_thread")]
async fn a_settings_write_from_a_stale_read_is_refused() {
    let c = core().await;
    let (_, read) = get(&c, "/settings").await;
    let v1 = read["version"].as_str().unwrap().to_string();
    let put = |base: Option<&str>, body: Value| {
        let mut path = "/settings".to_string();
        if let Some(b) = base {
            path.push_str(&format!("?base_version={b}"));
        }
        ui(&c, Method::PUT, &path).json(&body).send()
    };
    // From the current version: applied, with a new version.
    let r = put(Some(&v1), json!({"alerts": {"feed_stale_days": 40}}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v2 = r.json::<Value>().await.unwrap()["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(v1, v2);
    // A second tab still holding v1: refused, nothing changes.
    let r = put(Some(&v1), json!({"alerts": {"feed_stale_days": 10}}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    assert_eq!(c.state.settings().alerts.feed_stale_days, 40);
    let (_, read) = get(&c, "/settings").await;
    assert_eq!(read["version"], v2.as_str());
    // An empty patch from a stale read is refused too; from the current one it passes.
    let r = put(Some(&v1), json!({})).await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    let r = put(Some(&v2), json!({})).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap()["version"], v2.as_str());
    // A write that changes nothing keeps the version; one without a base is unconditional.
    let r = put(Some(&v2), json!({"alerts": {"feed_stale_days": 40}}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.json::<Value>().await.unwrap()["version"], v2.as_str());
    let r = put(None, json!({"alerts": {"feed_stale_days": 12}}))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(c.state.settings().alerts.feed_stale_days, 12);
}

/// #249: pinning a setting at its current default, or removing that pin, changes what core stores
/// but no value. Either gives a new version, so a save from a read made before it is refused and
/// doesn't undo it.
#[tokio::test(flavor = "multi_thread")]
async fn a_pin_or_unpin_at_the_default_makes_an_older_read_stale() {
    const KEY: &str = "crosscheck.max_per_minute";
    let c = core().await;
    let read = || async {
        let (_, v) = get(&c, "/settings").await;
        assert_eq!(v["settings"]["crosscheck"]["max_per_minute"], 60, "{v}");
        let pinned = v["stored"].as_array().unwrap().contains(&json!(KEY));
        (v["version"].as_str().unwrap().to_string(), pinned)
    };
    let put = |base: &str, body: Value| {
        let path = format!("/settings?base_version={base}");
        let send = ui(&c, Method::PUT, &path).json(&body).send();
        async move {
            let r = send.await.unwrap();
            (r.status(), r.json::<Value>().await.unwrap())
        }
    };
    let pin = json!({"crosscheck": {"max_per_minute": 60}});
    let unpin = json!({"crosscheck": {"max_per_minute": null}});
    let (inherited, stored) = read().await;
    assert!(!stored);

    // Another write pins it: the save's answer and the next read agree on the new version.
    let (st, body) = put(&inherited, pin.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["stored"].as_array().unwrap().contains(&json!(KEY)), "{body}");
    let (pinned, stored) = read().await;
    assert!(stored);
    assert_ne!(pinned, inherited);
    assert_eq!(body["version"], pinned.as_str());
    // A reset of the section from the first read is refused, and the pin stays.
    let (st, body) = put(&inherited, json!({"crosscheck": null})).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    assert_eq!(read().await, (pinned.clone(), true));

    // The same pin again and an empty patch change nothing, the version included.
    for same in [pin.clone(), json!({})] {
        let (st, body) = put(&pinned, same).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["version"], pinned.as_str(), "{body}");
    }

    // The reverse: the pin is removed, and a save from the read that had it is refused.
    let (st, body) = put(&pinned, unpin).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(read().await, (inherited, false));
    for stale in [pin, json!({})] {
        let (st, body) = put(&pinned, stale).await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "settings_changed", "{body}");
    }
    assert!(!read().await.1);
}

/// #373: the journal records a pin at the default and its removal, although no value changes,
/// and an identical save as no change.
#[tokio::test(flavor = "multi_thread")]
async fn the_journal_records_a_pin_and_an_unpin_at_the_default() {
    const KEY: &str = "crosscheck.max_per_minute";
    let c = core().await;
    let put = |body: Value| {
        let send = ui(&c, Method::PUT, "/settings").json(&body).send();
        async move { assert_eq!(send.await.unwrap().status(), StatusCode::OK) }
    };
    let latest = || async {
        let (st, page) = get(&c, "/config-changes?entity=settings&entity_id=settings").await;
        assert_eq!(st, StatusCode::OK, "{page}");
        page["items"][0]["diff"]["changes"].clone()
    };
    let pinned = |list: &Value| list.as_array().unwrap().contains(&json!(KEY));

    put(json!({"crosscheck": {"max_per_minute": 60}})).await;
    let pin = latest().await;
    assert_eq!(
        pin.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["stored"],
        "{pin}"
    );
    assert!(
        !pinned(&pin["stored"]["before"]) && pinned(&pin["stored"]["after"]),
        "{pin}"
    );

    put(json!({"crosscheck": {"max_per_minute": 60}})).await;
    assert_eq!(latest().await, json!({}), "an identical save changes nothing");

    put(json!({"crosscheck": {"max_per_minute": null}})).await;
    let unpin = latest().await;
    assert_eq!(
        unpin.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["stored"],
        "{unpin}"
    );
    assert!(
        pinned(&unpin["stored"]["before"]) && !pinned(&unpin["stored"]["after"]),
        "{unpin}"
    );
}
