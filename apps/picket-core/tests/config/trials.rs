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

/// A second session replaces the feed without changing the profile the first session read.
async fn edit_trial(c: &common::Core, session: &str, trial: &str) -> Value {
    let mut b = bundle(c, trial).await;
    let rev = b["revision"].as_str().unwrap().to_owned();
    b["feeds"] = json!([{"feed": "ads"}]);
    let path = format!("/bundles/{trial}?base_revision={rev}");
    let response = common::client()
        .put(common::feeds::url(c, &path))
        .header("cookie", common::cookie_for(session))
        .header("X-Picket-UI", "1")
        .json(&b)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let edited = bundle(c, trial).await;
    assert_ne!(edited["revision"], rev);
    assert_eq!(edited["trial_profile"], "kids");
    assert_eq!(feeds(&edited), ["ads"]);
    edited
}

async fn profile_cleanup_after_bundle_edit(method: Method) {
    let c = setup().await;
    let unchanged = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    let shared = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({"id":"teens", "name":"Teens", "block":[shared]}),
    )
    .await;
    let started = start(&c, "malware").await;
    let trial = started["bundle"].as_str().unwrap();
    let rev = revision(&c, "kids").await;
    let session = common::new_session(&c.state);
    let edited = edit_trial(&c, &session, trial).await;
    edit_trial(&c, &session, &shared).await;
    assert_eq!(revision(&c, "kids").await, rev);

    let (status, result) = if method == Method::PUT {
        send(
            &c,
            method.clone(),
            &format!("/profiles/kids?base_revision={rev}"),
            Some(json!({"name":"Kids", "block":["base"], "trial_bundles":[]})),
        )
        .await
    } else {
        send(&c, method.clone(), "/profiles/kids", None).await
    };
    assert_eq!(status, StatusCode::OK, "{result}");

    let immediate = get(&c, &format!("/bundles/{trial}")).await;
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let restarted = common::start_core_in(dir, c.init.clone(), Default::default()).await;
    let persisted = get(&restarted, &format!("/bundles/{trial}")).await;
    assert_eq!((immediate.0, persisted.0), (StatusCode::OK, StatusCode::OK));
    assert_eq!(immediate.1, persisted.1);
    assert_eq!(feeds(&persisted.1), ["ads"]);
    assert!(persisted.1["trial_profile"].is_null());
    assert_ne!(persisted.1["revision"], edited["revision"]);
    assert_eq!(
        bundle_changes(&restarted, trial).await[0]["diff"]["changes"],
        json!({"trial_profile":{"before":"kids", "after":null}})
    );
    assert!(bundle(&restarted, &unchanged).await.is_null());
    let retained = bundle(&restarted, &shared).await;
    assert_eq!(feeds(&retained), ["ads"]);
    assert!(retained["trial_profile"].is_null());
    assert_eq!(lists(&restarted, "teens").await.0, json!([shared]));
    if method == Method::PUT {
        assert_eq!(lists(&restarted, "kids").await, (json!(["base"]), json!([])));
    } else {
        assert_eq!(get(&restarted, "/profiles/kids").await.0, StatusCode::NOT_FOUND);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_removal_keeps_only_independently_edited_trial_bundles() {
    let c = setup().await;
    let untouched = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    let edited = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    let mut b = bundle(&c, &edited).await;
    b["name"] = json!("Deliberate edit");
    put_entity(&c, "bundles", &edited, b).await;

    let (st, res) = send(&c, Method::DELETE, "/feeds/malware", None).await;
    assert_eq!(st, StatusCode::OK, "{res}");
    assert!(feeds(&bundle(&c, &untouched).await).is_empty());
    assert!(feeds(&bundle(&c, &edited).await).is_empty());
    let (st, res) = send(&c, Method::DELETE, "/profiles/kids", None).await;
    assert_eq!(st, StatusCode::OK, "{res}");
    assert!(bundle(&c, &untouched).await.is_null());
    let kept = bundle(&c, &edited).await;
    assert_eq!(kept["name"], "Deliberate edit");
    assert!(kept["trial_profile"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_put_preserves_another_sessions_trial_edit() {
    profile_cleanup_after_bundle_edit(Method::PUT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_delete_preserves_another_sessions_trial_edit() {
    profile_cleanup_after_bundle_edit(Method::DELETE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deliberate_trial_actions_use_the_edited_bundle_revision() {
    let c = setup().await;
    let session = common::new_session(&c.state);
    for (method, suffix, body) in [
        (Method::DELETE, "", None),
        (Method::POST, "/keep", None),
        (Method::POST, "/promote", Some(json!({"into": "base"}))),
    ] {
        let started = start(&c, "malware").await;
        let trial = started["bundle"].as_str().unwrap();
        let profile_rev = started["revision"].as_str().unwrap();
        let old = started["bundle_revision"].as_str().unwrap();
        let edited = edit_trial(&c, &session, trial).await;
        let current = edited["revision"].as_str().unwrap();
        let path =
            format!("/profiles/kids/trials/{trial}{suffix}?base_revision={profile_rev}&bundle_revision=");
        let (st, v) = send(&c, method.clone(), &format!("{path}{old}"), body.clone()).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["error"]["code"], "bundle_changed");
        assert_eq!(bundle(&c, trial).await, edited);
        assert_eq!(revision(&c, "kids").await, profile_rev);

        let (st, out) = send(&c, method, &format!("{path}{current}"), body).await;
        assert_eq!(st, StatusCode::OK, "{out}");
        assert_eq!(lists(&c, "kids").await.1, json!([]));
        assert_eq!(out["deleted"], suffix != "/keep");
        if suffix == "/keep" {
            let kept = bundle(&c, trial).await;
            assert_eq!(feeds(&kept), ["ads"]);
            assert!(kept["trial_profile"].is_null());
            assert_eq!(lists(&c, "kids").await.0, json!(["base", trial]));
        } else {
            assert!(bundle(&c, trial).await.is_null());
        }
    }
    assert_eq!(feeds(&bundle(&c, "base").await), ["malware", "ads"]);
}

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

/// Journal entries for one bundle, newest first.
async fn bundle_changes(c: &common::Core, id: &str) -> Vec<Value> {
    let (st, v) = get(c, &format!("/config-changes?entity=bundle&entity_id={id}")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v["items"].as_array().unwrap().clone()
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

/// #961: trial analysis checks at most 64 trial bundles per profile, so both a profile save and
/// `POST profiles/{id}/trials` refuse a 65th (`too_many`) and leave nothing created.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_refuses_more_than_the_analysis_limit_of_trial_bundles() {
    let c = setup().await;
    let max = picket_core::logs::trial::MAX_TRIAL_BUNDLES;
    let mut trial_ids = Vec::with_capacity(max + 1);
    for i in 0..=max {
        let id = format!("tb-{i}");
        put_entity(
            &c,
            "bundles",
            &id,
            json!({"id": id, "name": id, "purpose": "block", "feeds": [{"feed": "ads"}]}),
        )
        .await;
        trial_ids.push(id);
    }
    // 64 trial bundles succeed.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        Some(json!({"id": "kids", "name": "Kids", "block": ["base"], "trial_bundles": &trial_ids[..max]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");

    // A 65th via PUT profiles/{id} is refused with too_many.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        Some(json!({"id": "kids", "name": "Kids", "block": ["base"], "trial_bundles": &trial_ids})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "too_many" && i["field"] == "trial_bundles"),
        "{v}"
    );

    // A 65th via POST profiles/{id}/trials is also refused, and no bundle is left behind.
    let before_bundles = bundle_ids(&c).await;
    let (st, v) = send(
        &c,
        Method::POST,
        "/profiles/kids/trials",
        Some(json!({"feed": "ads"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["error"]["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "too_many" && i["field"] == "trial_bundles"),
        "{v}"
    );
    assert_eq!(bundle_ids(&c).await, before_bundles);
    assert_eq!(lists(&c, "kids").await.1.as_array().unwrap().len(), max);
}

/// #961: bundles carry a content revision checked by `PUT bundles/{id}?base_revision=` and by
/// trial-ending operations' `bundle_revision`, so concurrent bundle edits aren't overwritten,
/// promoted, enforced or deleted unseen.
#[tokio::test(flavor = "multi_thread")]
async fn bundle_revisions_guard_saves_and_trial_endings() {
    let c = setup().await;
    let base = bundle(&c, "base").await;
    let base_rev = base["revision"].as_str().unwrap().to_owned();
    assert_eq!(base_rev.len(), 32, "{base}");

    // GET /bundles lists revisions too.
    let (st, page) = get(&c, "/bundles?limit=50").await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let listed = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["id"] == "base")
        .unwrap();
    assert_eq!(listed["revision"], base_rev);

    // Malformed base_revision is 400; stale base_revision is 409 intent_changed and changes nothing.
    let (st, _) = send(
        &c,
        Method::PUT,
        "/bundles/base?base_revision=nope",
        Some(json!({"id": "base", "name": "Changed", "purpose": "block", "feeds": [{"feed": "malware"}]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/bundles/base?base_revision={STALE}"),
        Some(json!({"id": "base", "name": "Changed", "purpose": "block", "feeds": [{"feed": "malware"}]})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );
    assert_eq!(bundle(&c, "base").await["name"], "Base");

    // Current base_revision succeeds, ignores any `revision` sent in the body, and returns a new one.
    let (st, saved) = send(
        &c,
        Method::PUT,
        &format!("/bundles/base?base_revision={base_rev}"),
        Some(json!({"id": "base", "name": "Base 2", "purpose": "block", "feeds": [{"feed": "malware"}], "revision": STALE})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    let next_rev = saved["entity"]["revision"].as_str().unwrap().to_owned();
    assert_eq!(next_rev.len(), 32);
    assert_ne!(next_rev, base_rev);
    assert_ne!(next_rev, STALE);
    assert_eq!(bundle(&c, "base").await["revision"], next_rev);
    // The previous revision is now stale.
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/bundles/base?base_revision={base_rev}"),
        Some(json!({"id": "base", "name": "Base 3", "purpose": "block", "feeds": [{"feed": "malware"}]})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );

    // Start a trial: outcome returns the trial bundle's revision.
    let started = start(&c, "ads").await;
    let trial = started["bundle"].as_str().unwrap().to_owned();
    let trial_rev = started["bundle_revision"].as_str().unwrap().to_owned();
    assert_eq!(trial_rev, bundle(&c, &trial).await["revision"]);
    let profile_rev = started["revision"].as_str().unwrap().to_owned();

    // Another operator adds a feed to the trial bundle; a public save also cannot clear trial_profile.
    let (st, edited) = send(
        &c,
        Method::PUT,
        &format!("/bundles/{trial}?base_revision={trial_rev}"),
        Some(json!({
            "id": trial,
            "name": "ads",
            "purpose": "block",
            "feeds": [{"feed": "ads"}, {"feed": "malware"}],
            "trial_profile": null,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{edited}");
    assert_eq!(edited["entity"]["trial_profile"], "kids");
    let edited_rev = edited["entity"]["revision"].as_str().unwrap().to_owned();
    assert_ne!(edited_rev, trial_rev);

    // Promote, keep and stop with the pre-edit bundle_revision are refused with 409 bundle_changed.
    let promote = format!("/profiles/kids/trials/{trial}/promote");
    let keep = format!("/profiles/kids/trials/{trial}/keep");
    let stop = format!("/profiles/kids/trials/{trial}");
    for (method, path, body) in [
        (
            Method::POST,
            format!("{promote}?base_revision={profile_rev}&bundle_revision={trial_rev}"),
            Some(json!({"into": "base"})),
        ),
        (
            Method::POST,
            format!("{keep}?base_revision={profile_rev}&bundle_revision={trial_rev}"),
            None,
        ),
        (
            Method::DELETE,
            format!("{stop}?base_revision={profile_rev}&bundle_revision={trial_rev}"),
            None,
        ),
    ] {
        let (st, v) = send(&c, method, &path, body).await;
        assert_eq!(
            (st, &v["error"]["code"]),
            (StatusCode::CONFLICT, &json!("bundle_changed")),
            "{path}: {v}"
        );
    }
    // Nothing changed: base didn't get ads, trial is still on kids, bundle still exists.
    assert_eq!(feeds(&bundle(&c, "base").await), ["malware"]);
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([trial])));
    assert!(!bundle(&c, &trial).await.is_null());

    // Malformed bundle_revision is 400; stale base_revision takes precedence over stale bundle_revision.
    let (st, _) = send(
        &c,
        Method::POST,
        &format!("{promote}?bundle_revision=bad"),
        Some(json!({"into": "base"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, v) = send(
        &c,
        Method::POST,
        &format!("{promote}?base_revision={STALE}&bundle_revision={trial_rev}"),
        Some(json!({"into": "base"})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );

    // Re-read with the current bundle_revision: promote succeeds and returns null bundle_revision.
    let (st, out) = send(
        &c,
        Method::POST,
        &format!("{promote}?base_revision={profile_rev}&bundle_revision={edited_rev}"),
        Some(json!({"into": "base"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["deleted"], true);
    assert!(out["bundle_revision"].is_null(), "{out}");
    assert_eq!(feeds(&bundle(&c, "base").await), ["malware", "ads"]);
}

/// #961: starting a trial journals the bundle created with `trial_profile`, and ending it without
/// deleting the bundle journals clearing `trial_profile`.
#[tokio::test(flavor = "multi_thread")]
async fn trial_ownership_changes_are_journaled() {
    let c = setup().await;

    // 1. Start -> keep: create records trial_profile = "kids"; keep records clearing it to null.
    let started = start(&c, "ads").await;
    let kept = started["bundle"].as_str().unwrap().to_owned();
    let kept_rev = started["bundle_revision"].as_str().unwrap().to_owned();
    let changes = bundle_changes(&c, &kept).await;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0]["diff"]["op"], "create", "{changes:?}");
    assert_eq!(
        changes[0]["diff"]["after"]["trial_profile"], "kids",
        "{changes:?}"
    );
    assert!(
        changes[0]["diff"]["after"].get("revision").is_none(),
        "read-only revision is not journaled: {changes:?}"
    );

    let (st, out) = send(
        &c,
        Method::POST,
        &format!(
            "/profiles/kids/trials/{kept}/keep?base_revision={}&bundle_revision={kept_rev}",
            started["revision"].as_str().unwrap()
        ),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let after_keep_rev = out["bundle_revision"].as_str().unwrap().to_owned();
    assert_ne!(after_keep_rev, kept_rev);
    assert_eq!(after_keep_rev, bundle(&c, &kept).await["revision"]);
    let changes = bundle_changes(&c, &kept).await;
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(changes[0]["diff"]["op"], "update", "{changes:?}");
    assert_eq!(
        changes[0]["diff"]["changes"],
        json!({"trial_profile": {"before": "kids", "after": null}}),
        "{changes:?}"
    );

    // 2. Start -> stop/promote while another profile references the bundle: clearing is journaled.
    for promote in [false, true] {
        let started = start(&c, "ads").await;
        let trial = started["bundle"].as_str().unwrap().to_owned();
        let trial_rev = started["bundle_revision"].as_str().unwrap().to_owned();
        put_entity(
            &c,
            "profiles",
            "teens",
            json!({"id": "teens", "name": "Teens", "block": [trial]}),
        )
        .await;
        let (st, out) = if promote {
            send(
                &c,
                Method::POST,
                &format!("/profiles/kids/trials/{trial}/promote?bundle_revision={trial_rev}"),
                Some(json!({"into": "base"})),
            )
            .await
        } else {
            send(
                &c,
                Method::DELETE,
                &format!("/profiles/kids/trials/{trial}?bundle_revision={trial_rev}"),
                None,
            )
            .await
        };
        assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(false)), "{out}");
        assert_eq!(
            out["bundle_revision"],
            bundle(&c, &trial).await["revision"],
            "{out}"
        );
        let changes = bundle_changes(&c, &trial).await;
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert_eq!(changes[0]["diff"]["op"], "update", "{changes:?}");
        assert_eq!(
            changes[0]["diff"]["changes"],
            json!({"trial_profile": {"before": "kids", "after": null}}),
            "{changes:?}"
        );
        assert_eq!(changes[1]["diff"]["op"], "create", "{changes:?}");
        assert_eq!(
            changes[1]["diff"]["after"]["trial_profile"], "kids",
            "{changes:?}"
        );
    }

    // 3. Start -> stop (deleted): delete records before.trial_profile = "kids".
    let started = start(&c, "ads").await;
    let gone = started["bundle"].as_str().unwrap().to_owned();
    let (st, out) = send(&c, Method::DELETE, &format!("/profiles/kids/trials/{gone}"), None).await;
    assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(true)), "{out}");
    assert!(out["bundle_revision"].is_null(), "{out}");
    let changes = bundle_changes(&c, &gone).await;
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert_eq!(changes[0]["diff"]["op"], "delete", "{changes:?}");
    assert_eq!(
        changes[0]["diff"]["before"]["trial_profile"], "kids",
        "{changes:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_delete_and_direct_edit_clean_up_generated_trial_bundles() {
    let c = setup().await;
    // Ordinary bundle and another profile's trial bundle must survive both direct removal and
    // profile deletion of `kids`.
    put_entity(
        &c,
        "bundles",
        "ordinary",
        json!({"id": "ordinary", "name": "Ordinary", "purpose": "block", "feeds": [{"feed": "ads"}]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({"id": "teens", "name": "Teens", "block": ["base"]}),
    )
    .await;
    let (st, teens_trial_out) = send(
        &c,
        Method::POST,
        "/profiles/teens/trials",
        Some(json!({"feed": "malware"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{teens_trial_out}");
    let teens_trial = teens_trial_out["bundle"].as_str().unwrap().to_owned();

    // 1. Direct PUT removing generated trial bundles:
    //    - unused generated bundle -> deleted & journaled
    //    - generated bundle referenced elsewhere -> kept with trial_profile cleared & promotable
    //    - generated bundle moved into same profile's block list -> kept with trial_profile cleared
    //    - ordinary bundle & teens' generated trial bundle -> preserved untouched
    let direct_unused = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    let direct_shared = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    let direct_moved = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({"id": "teens", "name": "Teens", "block": ["base", direct_shared], "trial_bundles": [teens_trial]}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "kids",
        json!({
            "id": "kids",
            "name": "Kids",
            "block": ["base"],
            "trial_bundles": [direct_unused, direct_shared, direct_moved, "ordinary", teens_trial],
        }),
    )
    .await;

    // Failed writes (stale base_revision and validation failure) must leave generated bundles untouched.
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/profiles/kids?base_revision={STALE}"),
        Some(json!({"id": "kids", "name": "Kids", "block": ["base"], "trial_bundles": []})),
    )
    .await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("intent_changed")),
        "{v}"
    );
    let (st, v) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        Some(json!({"id": "kids", "name": "Kids", "block": ["no-such-bundle"], "trial_bundles": []})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    for bid in [&direct_unused, &direct_shared, &direct_moved] {
        assert_eq!(bundle(&c, bid).await["trial_profile"], "kids", "{bid}");
    }

    // Valid direct PUT removes all trial bundles and moves `direct_moved` to `block`.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/profiles/kids",
        Some(json!({"id": "kids", "name": "Kids", "block": ["base", direct_moved], "trial_bundles": []})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(bundle(&c, &direct_unused).await.is_null());
    let del_changes = bundle_changes(&c, &direct_unused).await;
    assert_eq!(del_changes[0]["diff"]["op"], "delete", "{del_changes:?}");
    assert_eq!(del_changes[0]["diff"]["before"]["trial_profile"], "kids");

    for bid in [&direct_shared, &direct_moved] {
        assert!(bundle(&c, bid).await["trial_profile"].is_null(), "{bid}");
        let ch = bundle_changes(&c, bid).await;
        assert_eq!(ch[0]["diff"]["op"], "update", "{bid}: {ch:?}");
        assert_eq!(
            ch[0]["diff"]["changes"],
            json!({"trial_profile": {"before": "kids", "after": null}}),
            "{bid}: {ch:?}"
        );
    }
    assert!(!bundle(&c, "ordinary").await.is_null());
    assert!(bundle(&c, "ordinary").await["trial_profile"].is_null());
    assert_eq!(bundle(&c, &teens_trial).await["trial_profile"], "teens");

    // A former trial bundle whose marker was cleared is accepted as a promotion target.
    let promo_source = start(&c, "malware").await["bundle"].as_str().unwrap().to_owned();
    let (st, out) = send(
        &c,
        Method::POST,
        &format!("/profiles/kids/trials/{promo_source}/promote"),
        Some(json!({"into": direct_shared})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["deleted"], true);
    assert!(bundle(&c, &promo_source).await.is_null());
    assert_eq!(feeds(&bundle(&c, &direct_shared).await), ["ads", "malware"]);

    // 2. Failed profile delete (profile bound to a UniFi network -> 409) leaves its generated
    //    trial bundle intact.
    let (st, def_trial_out) = send(
        &c,
        Method::POST,
        "/profiles/default/trials",
        Some(json!({"feed": "ads"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{def_trial_out}");
    let def_trial = def_trial_out["bundle"].as_str().unwrap().to_owned();
    c.state
        .db
        .write(|db| {
            db.execute(
                "INSERT INTO unifi_bindings(id, generation, edge_id, object_id, profile_id, additional, name_at_bind, created_at, updated_at)
                 VALUES ('b-lock', 'g1', 'e1', 'net-1', 'default', 0, 'LAN', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, v) = send(&c, Method::DELETE, "/profiles/default", None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(bundle(&c, &def_trial).await["trial_profile"], "default");

    // 3. Deleting a profile cleans up its generated trial bundles atomically, preserves ordinary
    //    and other-profile bundles, and allows reusing the deleted profile's ID cleanly.
    put_entity(
        &c,
        "profiles",
        "temp",
        json!({"id": "temp", "name": "Temp", "block": ["base"]}),
    )
    .await;
    let (st, t1) = send(
        &c,
        Method::POST,
        "/profiles/temp/trials",
        Some(json!({"feed": "ads"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t1}");
    let temp_unused = t1["bundle"].as_str().unwrap().to_owned();
    let (st, t2) = send(
        &c,
        Method::POST,
        "/profiles/temp/trials",
        Some(json!({"feed": "ads"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t2}");
    let temp_shared = t2["bundle"].as_str().unwrap().to_owned();
    // Reference `temp_shared` from `teens`, and also attach `ordinary` + `teens_trial` to `temp`.
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({
            "id": "teens",
            "name": "Teens",
            "block": ["base", direct_shared, temp_shared],
            "trial_bundles": [teens_trial],
        }),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "temp",
        json!({
            "id": "temp",
            "name": "Temp",
            "block": ["base"],
            "trial_bundles": [temp_unused, temp_shared, "ordinary", teens_trial],
        }),
    )
    .await;

    let (st, v) = send(&c, Method::DELETE, "/profiles/temp", None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(bundle(&c, &temp_unused).await.is_null());
    let del_ch = bundle_changes(&c, &temp_unused).await;
    assert_eq!(del_ch[0]["diff"]["op"], "delete", "{del_ch:?}");
    assert_eq!(del_ch[0]["diff"]["before"]["trial_profile"], "temp");

    assert!(bundle(&c, &temp_shared).await["trial_profile"].is_null());
    let clr_ch = bundle_changes(&c, &temp_shared).await;
    assert_eq!(clr_ch[0]["diff"]["op"], "update", "{clr_ch:?}");
    assert_eq!(
        clr_ch[0]["diff"]["changes"],
        json!({"trial_profile": {"before": "temp", "after": null}}),
        "{clr_ch:?}"
    );
    assert!(!bundle(&c, "ordinary").await.is_null());
    assert_eq!(bundle(&c, &teens_trial).await["trial_profile"], "teens");

    // Reusing the deleted profile ID `temp`: `temp_shared` is now an ordinary bundle, can be
    // promoted into, and trialling + stopping it on the recreated profile never retires it.
    let (st, v) = send(
        &c,
        Method::POST,
        "/profiles",
        Some(json!({"id": "temp", "name": "Temp 2", "block": ["base"], "trial_bundles": [temp_shared]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    assert!(bundle(&c, &temp_unused).await.is_null());
    assert!(bundle(&c, &temp_shared).await["trial_profile"].is_null());
    // Remove `temp_shared` from `teens` first, then stop the trial on the recreated `temp`:
    // because `temp_shared` is an ordinary bundle now, stopping it must NOT delete it.
    put_entity(
        &c,
        "profiles",
        "teens",
        json!({"id": "teens", "name": "Teens", "block": ["base", direct_shared], "trial_bundles": [teens_trial]}),
    )
    .await;
    let (st, out) = send(
        &c,
        Method::DELETE,
        &format!("/profiles/temp/trials/{temp_shared}"),
        None,
    )
    .await;
    assert_eq!((st, &out["deleted"]), (StatusCode::OK, &json!(false)), "{out}");
    assert!(!bundle(&c, &temp_shared).await.is_null());
    assert!(bundle(&c, &temp_shared).await["trial_profile"].is_null());

    let (st, reused_trial) = send(
        &c,
        Method::POST,
        "/profiles/temp/trials",
        Some(json!({"feed": "malware"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reused_trial}");
    let reused_bid = reused_trial["bundle"].as_str().unwrap().to_owned();
    let (st, promo) = send(
        &c,
        Method::POST,
        &format!("/profiles/temp/trials/{reused_bid}/promote"),
        Some(json!({"into": temp_shared})),
    )
    .await;
    assert_eq!((st, &promo["deleted"]), (StatusCode::OK, &json!(true)), "{promo}");
    assert!(bundle(&c, &reused_bid).await.is_null());
    assert_eq!(feeds(&bundle(&c, &temp_shared).await), ["ads", "malware"]);
}

/// A promotion puts the trial's feed in another bundle: one that covers subdomains asks first where
/// a lookup provider leaves that bundle out, and nothing of the trial ends until it is accepted.
#[tokio::test(flavor = "multi_thread")]
async fn promoting_a_feed_that_covers_subdomains_asks_where_lookups_are_skipped() {
    let c = setup().await;
    let wide = json!({"format": "plain", "format_options": {"domains_as": "subdomains"}});
    manual_feed(&c, "wide", wide).await;
    let lookup = json!({"id": "lp", "name": "lp", "module": "http_json",
        "config": {"url": "https://x/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        "scope": {"include_bundles": [], "exclude_bundles": ["base"]}});
    put_entity(&c, "lookup-providers", "lp", lookup).await;
    let trial = start(&c, "wide").await["bundle"].as_str().unwrap().to_owned();
    let promote = format!("/profiles/kids/trials/{trial}/promote");
    let into = || Some(json!({"into": "base"}));
    let (st, v) = send(&c, Method::POST, &promote, into()).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("subdomains_review")),
        "{v}"
    );
    assert_eq!(lists(&c, "kids").await.1, json!([trial]));
    let accept = common::accept_of(&v);
    let accepted = format!("{promote}?accept_subdomains={accept}");
    let (st, v) = send(&c, Method::POST, &accepted, into()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(feeds(&bundle(&c, "base").await).contains(&"wide"));
}

/// A bundle that holds the trial's feed for fewer rule types doesn't enforce what the trial did:
/// widening it is the administrator's choice, so the promotion is refused and the trial stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_promotion_into_a_bundle_that_takes_fewer_rule_types_is_refused() {
    let c = setup().await;
    manual_feed(&c, "ads", json!({"name": "Advertising"})).await;
    let base = |feeds: Value| json!({"id": "base", "name": "Base", "purpose": "block", "feeds": feeds});
    put_entity(
        &c,
        "bundles",
        "base",
        base(json!([{"feed": "malware"}, {"feed": "ads", "rule_types": ["ip"]}])),
    )
    .await;
    let trial = start(&c, "ads").await["bundle"].as_str().unwrap().to_owned();
    let promote = format!("/profiles/kids/trials/{trial}/promote");
    let before = bundle(&c, "base").await;
    let (st, v) = send(&c, Method::POST, &promote, Some(json!({"into": "base"}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let said = v["error"]["message"].as_str().unwrap();
    assert!(said.contains(r#"into: "Base" holds Advertising for"#), "{said}");
    assert_eq!(bundle(&c, "base").await, before);
    assert_eq!(lists(&c, "kids").await, (json!(["base"]), json!([trial])));
    assert!(!bundle(&c, &trial).await.is_null());

    // Every type the feed keeps is enough.
    let ads = json!({"modes": {"browser": {"mode": "drop"}}});
    manual_feed(&c, "ads", ads).await;
    put_entity(
        &c,
        "bundles",
        "base",
        base(json!([{"feed": "malware"}, {"feed": "ads", "rule_types": ["dns", "ip"]}])),
    )
    .await;
    let (st, v) = send(&c, Method::POST, &promote, Some(json!({"into": "base"}))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["deleted"], true, "{v}");
}
