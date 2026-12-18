//! #664: a profile's trial of one feed, each operation one configuration change. A start creates
//! the one-feed bundle and its trial membership together and leaves what the profile blocks as it
//! was; a promotion into another block bundle and keeping the trial bundle both end the trial; a
//! stop deletes a bundle its start created unless something else names it, and never one made
//! otherwise. A stale or refused operation changes nothing.

use crate::common;

use common::bundles::{get, manual_feed, put_entity};
use common::feeds::ui;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn send(c: &common::Core, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut r = ui(c, method, path);
    if let Some(body) = body {
        r = r.json(&body);
    }
    let r = r.send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// The profile's revision, as its resolved view gives it.
async fn revision(c: &common::Core, profile: &str) -> String {
    let (st, v) = get(c, &format!("/profiles/{profile}/resolved")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v["revision"].as_str().unwrap().to_owned()
}

/// The profile's block and trial bundles.
async fn lists(c: &common::Core, profile: &str) -> (Value, Value) {
    let (_, p) = get(c, &format!("/profiles/{profile}")).await;
    (p["block"].clone(), p["trial_bundles"].clone())
}

/// The bundle, or null when there is none.
async fn bundle(c: &common::Core, id: &str) -> Value {
    let (st, v) = get(c, &format!("/bundles/{id}")).await;
    if st == StatusCode::NOT_FOUND {
        return Value::Null;
    }
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

/// Every bundle's id.
async fn bundle_ids(c: &common::Core) -> Vec<String> {
    let (_, v) = get(c, "/bundles?limit=500").await;
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap().to_owned())
        .collect()
}

fn feeds(b: &Value) -> Vec<&str> {
    b["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["feed"].as_str().unwrap())
        .collect()
}

/// A core with feeds `ads` and `malware`, block bundle `base` of `malware`, allow bundle `allowed`
/// of `ads`, and profile `kids` blocking with `base`.
async fn setup() -> common::Core {
    let c = common::views::core().await;
    for feed in ["ads", "malware"] {
        manual_feed(&c, feed, json!({})).await;
    }
    put_entity(
        &c,
        "bundles",
        "base",
        json!({"id": "base", "name": "Base", "purpose": "block", "feeds": [{"feed": "malware"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "allowed",
        json!({"id": "allowed", "name": "Allowed", "purpose": "allow", "feeds": [{"feed": "ads"}]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "kids",
        json!({"id": "kids", "name": "Kids", "block": ["base"]}),
    )
    .await;
    c
}

/// Starts a trial of `feed` on `kids` at its revision now; its outcome.
async fn start(c: &common::Core, feed: &str) -> Value {
    let path = format!(
        "/profiles/kids/trials?base_revision={}",
        revision(c, "kids").await
    );
    let (st, out) = send(c, Method::POST, &path, Some(json!({"feed": feed}))).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    out
}

const STALE: &str = "00000000000000000000000000000000";

#[tokio::test(flavor = "multi_thread")]
async fn a_trial_starts_without_enforcing_and_stops_without_leftovers() {
    let c = setup().await;
    let before = (revision(&c, "kids").await, bundle_ids(&c).await);
    // A stale revision, or an unknown feed or profile: nothing is created.
    let path = format!("/profiles/kids/trials?base_revision={STALE}");
    let (st, v) = send(&c, Method::POST, &path, Some(json!({"feed": "ads"}))).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );
    for (profile, feed, want) in [
        ("kids", "nope", StatusCode::UNPROCESSABLE_ENTITY),
        ("nope", "ads", StatusCode::NOT_FOUND),
    ] {
        let path = format!("/profiles/{profile}/trials");
        let (st, v) = send(&c, Method::POST, &path, Some(json!({"feed": feed}))).await;
        assert_eq!(st, want, "{v}");
    }
    assert_eq!((revision(&c, "kids").await, bundle_ids(&c).await), before);

    let out = start(&c, "ads").await;
    let trial = out["bundle"].as_str().unwrap().to_owned();
    assert!(trial.starts_with("trial-ads-"), "{out}");
    assert_eq!(
        (&out["profile"], &out["deleted"]),
        (&json!("kids"), &json!(false)),
        "{out}"
    );
    assert_eq!(out["revision"], json!(revision(&c, "kids").await));
    assert!(
        out["effects"]["builds"]
            .as_array()
            .unwrap()
            .contains(&json!(trial)),
        "{out}"
    );
    let b = bundle(&c, &trial).await;
    assert_eq!(
        (&b["purpose"], &b["trial_profile"]),
        (&json!("block"), &json!("kids")),
        "{b}"
    );
    assert_eq!(feeds(&b), ["ads"]);
    // What the profile blocks is as it was.
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([trial])));
    // A second trial of the feed gets a bundle of its own; a save can't take the trial's mark.
    let second = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    assert_ne!(second, trial);
    put_entity(
        &c,
        "bundles",
        "mine",
        json!({"id": "mine", "name": "Mine", "purpose": "block", "feeds": [{"feed": "ads"}], "trial_profile": "kids"}),
    )
    .await;
    assert!(bundle(&c, "mine").await["trial_profile"].is_null());

    // A stale stop changes nothing; a stop deletes the bundle its start created.
    let stop = format!("/profiles/kids/trials/{trial}");
    let (st, _) = send(&c, Method::DELETE, &format!("{stop}?base_revision={STALE}"), None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let path = format!("{stop}?base_revision={}", revision(&c, "kids").await);
    let (st, out) = send(&c, Method::DELETE, &path, None).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(
        (&out["bundle"], &out["deleted"]),
        (&json!(trial), &json!(true)),
        "{out}"
    );
    assert!(bundle(&c, &trial).await.is_null());
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([second])));
    let (st, v) = send(&c, Method::DELETE, &stop, None).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{v}"
    );
    // A stop sent again with the revision it read is stale, not a trial gone.
    let (st, v) = send(&c, Method::DELETE, &path, None).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );
    // A trial started again never takes the id, and so the results, of the one that ended.
    assert_ne!(start(&c, "ads").await["bundle"], json!(trial));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trial_ends_promoted_into_a_block_bundle_or_kept() {
    let c = setup().await;
    let trial = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    // Refused, or stale: the trial, its bundle and the target stay as they were.
    let promote = format!("/profiles/kids/trials/{trial}/promote");
    // Not another trial's bundle either: that trial's end could delete what the promotion added.
    let other = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    for into in ["allowed", trial.as_str(), "nope", other.as_str()] {
        let (st, v) = send(&c, Method::POST, &promote, Some(json!({"into": into}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{into}: {v}");
    }
    let stale = format!("{promote}?base_revision={STALE}");
    let (st, _) = send(&c, Method::POST, &stale, Some(json!({"into": "base"}))).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let keep = format!("/profiles/kids/trials/{trial}/keep");
    let (st, _) = send(&c, Method::POST, &format!("{keep}?base_revision={STALE}"), None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([trial, other])));
    assert_eq!(feeds(&bundle(&c, "base").await), ["malware"]);
    assert!(!bundle(&c, &trial).await.is_null());
    let (st, v) = send(
        &c,
        Method::DELETE,
        &format!("/profiles/kids/trials/{other}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    // Promoted: the feed joins the block bundle, the trial ends and its bundle goes.
    let path = format!("{promote}?base_revision={}", revision(&c, "kids").await);
    let (st, out) = send(&c, Method::POST, &path, Some(json!({"into": "base"}))).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(
        (&out["into"], &out["deleted"]),
        (&json!("base"), &json!(true)),
        "{out}"
    );
    assert_eq!(feeds(&bundle(&c, "base").await), ["malware", "ads"]);
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([])));
    assert!(bundle(&c, &trial).await.is_null());

    // Kept: the profile blocks with the trial bundle itself, now an ordinary bundle.
    let trial = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    let path = format!(
        "/profiles/kids/trials/{trial}/keep?base_revision={}",
        revision(&c, "kids").await
    );
    let (st, out) = send(&c, Method::POST, &path, None).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["deleted"], false);
    assert_eq!(lists(&c, "kids").await, (json!(["base", trial]), json!([])));
    let b = bundle(&c, &trial).await;
    assert!(b["trial_profile"].is_null(), "{b}");
    let (st, _) = send(
        &c,
        Method::POST,
        &format!("/profiles/kids/trials/{trial}/keep"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn ending_a_trial_keeps_bundles_used_elsewhere_or_made_by_hand() {
    let c = setup().await;
    // A bundle made by hand and put on trial is never deleted.
    put_entity(
        &c,
        "bundles",
        "mine",
        json!({"id": "mine", "name": "Mine", "purpose": "block", "feeds": [{"feed": "ads"}]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "kids",
        json!({"id": "kids", "name": "Kids", "block": ["base"], "trial_bundles": ["mine"]}),
    )
    .await;
    let (st, out) = send(&c, Method::DELETE, "/profiles/kids/trials/mine", None).await;
    assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(false)), "{out}");
    assert!(!bundle(&c, "mine").await.is_null());

    // A trial's bundle another profile blocks with stays, whether the trial stops or is promoted.
    for promote in [false, true] {
        let trial = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
        put_entity(
            &c,
            "profiles",
            "teens",
            json!({"id": "teens", "name": "Teens", "block": [trial]}),
        )
        .await;
        let (st, out) = if promote {
            let path = format!("/profiles/kids/trials/{trial}/promote");
            send(&c, Method::POST, &path, Some(json!({"into": "base"}))).await
        } else {
            send(
                &c,
                Method::DELETE,
                &format!("/profiles/kids/trials/{trial}"),
                None,
            )
            .await
        };
        assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(false)), "{out}");
        // It stays as an ordinary bundle: no later trial's end deletes it.
        assert!(bundle(&c, &trial).await["trial_profile"].is_null());
        assert_eq!(lists(&c, "kids").await.1, json!([]));
        assert_eq!(lists(&c, "teens").await.0, json!([trial]));
    }

    // Another profile's trial of it never deletes a bundle kids' trial created.
    let trial = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({"id": "teens", "name": "Teens", "trial_bundles": [trial]}),
    )
    .await;
    let path = format!("/profiles/teens/trials/{trial}");
    let (st, out) = send(&c, Method::DELETE, &path, None).await;
    assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(false)), "{out}");
    assert_eq!(bundle(&c, &trial).await["trial_profile"], "kids");
    assert_eq!(lists(&c, "kids").await.1, json!([trial]));
}

/// A profile whose stored intent can't be read is refused: rewriting it would drop what it sets.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_with_an_unreadable_intent_starts_no_trial() {
    let c = setup().await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE profiles SET intent_json = '{broken' WHERE id = 'kids'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let before = bundle_ids(&c).await;
    let (st, v) = send(
        &c,
        Method::POST,
        "/profiles/kids/trials",
        Some(json!({"feed": "ads"})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_unreadable")),
        "{v}"
    );
    assert_eq!(bundle_ids(&c).await, before);
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([])));
}
