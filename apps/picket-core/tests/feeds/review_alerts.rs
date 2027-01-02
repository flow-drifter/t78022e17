//! `feed_added` resolved by hand: it can be reopened while the feed still waits for review, and
//! no longer once the feed is reviewed (it joined a bundle), as nothing would resolve it again.

use crate::common;

use common::bundles::{manual_feed, put_entity, ui};
use common::{Core, start_core};
use picket_core::alerts::{AlertState, RaiseSpec, Severity};
use reqwest::{Method, StatusCode};
use serde_json::json;

/// Posts `/alerts/{id}/{action}` (`resolve` or `reopen`) through the UI API; returns its status.
async fn post(c: &Core, id: i64, action: &str) -> StatusCode {
    ui(c, Method::POST, &format!("/alerts/{id}/{action}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feed_added_alert_resolved_by_hand_is_not_reopened_once_the_feed_joins_a_bundle() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "fa", json!({})).await;
    let spec = RaiseSpec::new("feed_added", Severity::Info, "feed_added:fa", "fa", json!({})).feed("fa");
    let id = c.state.alerts.raise(spec).await.unwrap().id;

    // Still enabled and in no bundle: reopening stays possible.
    assert!(post(&c, id, "resolve").await.is_success());
    picket_core::feeds::select::resolve_reviewed(&c.state).await;
    assert!(c.state.alerts.get(id).await.unwrap().0.resolved_by_hand);
    assert_eq!(post(&c, id, "reopen").await, StatusCode::OK);

    // Resolved by hand, then the feed joins a bundle.
    assert!(post(&c, id, "resolve").await.is_success());
    put_entity(
        &c,
        "bundles",
        "fb",
        json!({"id": "fb", "name": "fb", "feeds": [{"feed": "fa"}]}),
    )
    .await;
    picket_core::feeds::select::resolve_reviewed(&c.state).await;
    let a = c.state.alerts.get(id).await.unwrap().0;
    assert_eq!(a.state, AlertState::Resolved, "{a:?}");
    assert!(!a.resolved_by_hand, "{a:?}");
    assert_eq!(post(&c, id, "reopen").await, StatusCode::CONFLICT);
}

/// The alerts about files that got no feed, resolved by hand, stay so at the next reload of the feeds,
/// until another file is skipped.
#[tokio::test(flavor = "multi_thread")]
async fn alerts_about_skipped_files_wait_for_another_file() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    common::settled(&c).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "p", "name": "P", "module": "github", "enabled": false,
            "config": {"owner": "o", "repo": "r"}, "files": [{"match": "*.txt"}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let announced = async |files: &[&str]| {
        let past_cap = json!(files).to_string();
        let no_room = json!({"count": files.len(), "sample": files}).to_string();
        c.state
            .db
            .write(move |db| {
                db.execute(
                    "UPDATE feed_provider_state SET skipped_json = ?1, capacity_skipped_json = ?2
                     WHERE provider_id = 'p'",
                    [past_cap, no_room],
                )?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        picket_core::feeds::select::announce(&c.state).await;
        let mut found = Vec::new();
        for key in ["feed_added:provider:p", "feed_limit_reached:p"] {
            found.push(c.state.alerts.get_by_key(key).await.unwrap().unwrap());
        }
        found
    };
    for a in announced(&["a.txt", "b.txt"]).await {
        assert_eq!(a.state, AlertState::Open, "{a:?}");
        c.state.alerts.resolve_id(a.id).await.unwrap();
    }
    for files in [&["a.txt", "b.txt"][..], &["b.txt"]] {
        for a in announced(files).await {
            assert!(a.resolved_by_hand && a.count == 1, "{files:?}: {a:?}");
        }
    }
    for a in announced(&["b.txt", "c.txt"]).await {
        assert_eq!(a.state, AlertState::Open, "{a:?}");
    }
    // More than the alerts name: one that goes lets the next be named, which is nothing new.
    let many: Vec<String> = (0..120).map(|i| format!("{i:03}.txt")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for a in announced(&many).await {
        c.state.alerts.resolve_id(a.id).await.unwrap();
    }
    for a in announced(&many[1..]).await {
        assert!(a.resolved_by_hand, "{a:?}");
        assert!(a.title.starts_with("Feed provider P: "), "{a:?}");
    }
    // Two of those that weren't named go. One that comes between the named ones is new.
    let mut fewer = many[1..118].to_vec();
    fewer.insert(1, "001a.txt");
    for a in announced(&fewer).await {
        assert_eq!(a.state, AlertState::Open, "{a:?}");
    }
    // A provider that can't list its files has them in another order. The alert sorts them, so the next to be
    // named is nothing new here either.
    let other: Vec<&str> = many.iter().rev().copied().collect();
    let past_cap = announced(&other).await.remove(0);
    assert_eq!(past_cap.details["skipped"], json!(many[..100]));
    c.state.alerts.resolve_id(past_cap.id).await.unwrap();
    let past_cap = announced(&other[1..]).await.remove(0);
    assert!(past_cap.resolved_by_hand, "{past_cap:?}");
}

/// The alerts about a provider's files end when it reads another source, those resolved by hand too: the
/// same trouble there is a new one.
#[tokio::test(flavor = "multi_thread")]
async fn alerts_about_files_end_with_their_source() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let provider = |repo: &str| {
        json!({"id": "p", "name": "P", "module": "github", "enabled": false,
            "config": {"owner": "o", "repo": repo}, "files": [{"match": "*.txt"}]})
    };
    let sent = ui(&c, Method::POST, "/feed-providers")
        .json(&provider("one"))
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), StatusCode::CREATED);
    common::settled(&c).await;
    let mut ids = Vec::new();
    for kind in ["feed_provider_listing_incomplete", "feed_files_failing"] {
        let spec = RaiseSpec::new(kind, Severity::Warning, format!("{kind}:p"), "t", json!({}));
        let id = c.state.alerts.raise(spec.feed_provider("p")).await.unwrap().id;
        c.state.alerts.resolve_id(id).await.unwrap();
        ids.push(id);
    }
    let by_hand = async || {
        let mut left = 0;
        for id in &ids {
            left += usize::from(c.state.alerts.get(*id).await.unwrap().0.resolved_by_hand);
        }
        left
    };
    assert_eq!(by_hand().await, 2);
    let sent = ui(&c, Method::PUT, "/feed-providers/p")
        .json(&provider("two"))
        .send()
        .await
        .unwrap();
    assert!(sent.status().is_success(), "{}", sent.text().await.unwrap());
    common::feeds::wait_until("the alerts to end", || async { by_hand().await == 0 }).await;
}
