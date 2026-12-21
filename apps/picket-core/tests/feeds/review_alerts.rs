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
