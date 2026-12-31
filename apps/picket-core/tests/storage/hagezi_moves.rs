//! HaGeZi's lists moved from GitHub to the author's mirror on GitLab. The data of each release before
//! that, with providers of its own turned into ones of that repository, goes through the upgrade
//! (`db/upgrades/core_119.rs`).
// until-floor: 1.0.4

use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use picket_provider_sdk::testkit::TestServer;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::earlier_releases::{Release, earlier, init_outcome, options, unpacked};
use crate::common::bundles::get;
use crate::common::feeds::{check_provider, ui, wait_until};
use crate::common::gitlab::{self, GitLab};
use crate::common::{self, Core};

/// `provider0` as the preset installed it, with the feeds `provider0` and `provider1`; `provider2` without
/// the preset, in other letters, disabled, with a token and a proxy; `provider3` with the preset, on a branch.
/// All have failed many times, and were being checked `at` the end of the earlier release.
fn follow_the_repository(dir: &Path, at: &str) {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let github = |id: &str, config: Value, own: Value, preset: Option<&str>, files: &[&str]| {
        let files: Vec<Value> = files
            .iter()
            .map(|f| json!({"match": f, "feed": {"format": "adblock"}}))
            .collect();
        let n = db
            .execute(
                "UPDATE feed_providers SET module = 'github', config_json = ?2, files_json = ?5, exclude_json = '[\"x/*\"]',
                     intent_json = json_set(intent_json, '$.config', json(?3)), preset_json = ?4 WHERE id = ?1",
                rusqlite::params![
                    id,
                    config.to_string(),
                    own.to_string(),
                    preset.map(|p| json!({"id": p}).to_string()),
                    json!(files).to_string()
                ],
            )
            .unwrap();
        assert_eq!(n, 1);
    };
    let source = json!({"owner": "hagezi", "repo": "dns-blocklists"});
    github(
        "provider0",
        source,
        json!({}),
        Some("hagezi"),
        &["adblock/tif.txt", "adblock/ultimate.txt"],
    );
    let own =
        json!({"owner": "HaGeZi", "repo": "DNS-Blocklists", "branch": "main", "token": "${secret:github}"});
    github("provider2", own.clone(), own, None, &["adblock/*.txt"]);
    let branch = json!({"owner": "hagezi", "repo": "dns-blocklists", "branch": "test"});
    github(
        "provider3",
        branch,
        json!({"branch": "test"}),
        Some("hagezi"),
        &["adblock/pro.txt"],
    );
    db.execute_batch(
        r#"UPDATE feed_providers SET enabled = 0, proxy_id = 'proxy0' WHERE id = 'provider2';
           UPDATE feeds SET provider_id = 'provider0', file = 'adblock/ultimate.txt' WHERE id = 'provider1';
           UPDATE feeds SET file = 'adblock/tif.txt' WHERE id = 'provider0';
           UPDATE feeds SET file = 'adblock/light.txt' WHERE id = 'provider2';
           UPDATE feeds SET file = 'adblock/pro.txt' WHERE id = 'provider3';
           UPDATE feed_state SET last_json = json_set(last_json, '$.state', json('{"head": "a", "blob": "b"}'))
               WHERE feed_id GLOB 'provider?';
           UPDATE feed_provider_state SET state_json = '{"listed_head": "a"}', last_check_at = '2099-01-01T00:00:00.000000Z',
               next_check_at = '2099-01-01T00:00:00.000000Z', failures = 12;
           INSERT INTO preset_pending(provider_id, preset_id, bundle_id, source, files_json, created_at) VALUES
               ('provider0', 'hagezi', 'block-common', 'github' || char(10) || 'https://github.com/hagezi/dns-blocklists/#default',
                '["adblock/tif.txt", "adblock/ultimate.txt"]', '2026-12-29T00:00:00.000000Z');
           INSERT INTO feed_changes(feed_id, t_change, exact, t_seen, origin)
               SELECT id, '2026-12-01T00:00:00.000000Z', 1, '2026-12-01T00:00:00.000000Z', 'check' FROM feeds
               WHERE id GLOB 'provider?';
           INSERT INTO bundle_feeds(bundle_id, feed_id, position) VALUES ('bundle0', 'provider2', 90);
           DELETE FROM feed_providers WHERE id = 'provider1';
           DELETE FROM feed_provider_state WHERE provider_id = 'provider1';"#,
    )
    .unwrap();
    db.execute(
        "UPDATE feed_provider_state SET check_started_at = ?1, failing_since = ?1",
        [at],
    )
    .unwrap();
}

/// What is known of the four feeds and refers to them, whatever their provider: their runs, changes and
/// bundles, their own settings, and what their schedules have learned.
fn history(dir: &Path) -> Vec<String> {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let sql = "SELECT json_array('run', feed_id, id, status, blob) FROM feed_runs WHERE feed_id GLOB 'provider?'
         UNION ALL SELECT json_array('change', feed_id, t_change, exact, origin) FROM feed_changes
             WHERE feed_id GLOB 'provider?'
         UNION ALL SELECT json_array('bundle', feed_id, bundle_id, position) FROM bundle_feeds
             WHERE feed_id GLOB 'provider?'
         UNION ALL SELECT json_array('feed', id, provider_id, file, name, category, enabled, format, intent_json)
             FROM feeds WHERE id GLOB 'provider?'
         UNION ALL SELECT json_array('state', feed_id, seen_blake3, epoch_at, warm_started_at, stale_ref_json)
             FROM feed_state WHERE feed_id GLOB 'provider?'
         ORDER BY 1";
    let mut st = db.prepare(sql).unwrap();
    let rows = st.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// The content of a feed's last download.
fn last_download(dir: &Path, feed: &str) -> String {
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    let blake3: String = db
        .query_row(
            "SELECT seen_blake3 FROM feed_state WHERE feed_id = ?1",
            [feed],
            |r| r.get(0),
        )
        .unwrap();
    let mut text = String::new();
    let mut file = picket_core::blobs::open_text(dir, &blake3).unwrap();
    file.read_to_string(&mut text).unwrap();
    text
}

async fn entries(c: &Core, feed: &str) -> Vec<String> {
    let (_, v) = get(c, &format!("/feeds/{feed}/entries?limit=100")).await;
    let items = v["items"].as_array().unwrap();
    items
        .iter()
        .map(|e| e["raw"].as_str().unwrap().to_owned())
        .collect()
}

async fn runs(c: &Core, feed: &str) -> usize {
    get(c, &format!("/feeds/{feed}/runs")).await.1["items"]
        .as_array()
        .unwrap()
        .len()
}

async fn number(c: &Core, sql: &'static str) -> i64 {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?))
        .await
        .unwrap()
}

async fn moved(r: &Release) {
    let dir = unpacked(r).await;
    follow_the_repository(dir.path(), r.about["recorded_at"].as_str().unwrap());
    let same = last_download(dir.path(), "provider0");
    let known = history(dir.path());
    for kind in ["run", "change", "state", "feed"] {
        let of = |k: &&String| k.starts_with(&format!("[\"{kind}\""));
        assert!(known.iter().filter(of).count() >= 4, "{kind}: {known:?}");
    }
    let mirror = [
        ("dns-blocklists/adblock/tif.txt", same.as_str()),
        ("dns-blocklists/adblock/ultimate.txt", "||newer.example^\n"),
        ("dns-blocklists/adblock/light.txt", same.as_str()),
    ];
    let mut fake = GitLab::new("hagezi/mirror", &mirror);
    fake.down = true;
    let fake = Arc::new(Mutex::new(fake));
    let srv = TestServer::start(&["gitlab.com", "github.com"], gitlab::handler(&fake)).await;
    let start = || picket_core::run::StartOptions {
        feed_http: picket_download::testkit::http_options(&srv),
        ..options(r)
    };
    let init = init_outcome(dir.path());
    let c = common::start_core_in(dir, init, start()).await;

    // The mirror doesn't answer yet: everything is as it was but the source.
    let source =
        json!({"base_url": "https://gitlab.com", "project": "hagezi/mirror", "folder": "dns-blocklists"});
    let was = r.answers["/feed-providers"]["items"].as_array().unwrap();
    for (id, preset, files) in [
        (
            "provider0",
            json!({"id": "hagezi"}),
            json!(["adblock/tif.txt", "adblock/ultimate.txt"]),
        ),
        ("provider2", Value::Null, json!(["adblock/*.txt"])),
    ] {
        let (_, p) = get(&c, &format!("/feed-providers/{id}")).await;
        let was = was.iter().find(|p| p["id"] == id).unwrap();
        assert_eq!((&p["module"], &p["config"]), (&json!("gitlab"), &source), "{p}");
        assert_eq!(
            (p.get("preset").unwrap_or(&Value::Null), &p["exclude"]),
            (&preset, &json!(["x/*"])),
            "{p}"
        );
        let selected: Vec<&Value> = p["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| &f["match"])
            .collect();
        assert_eq!(json!(selected), files);
        for key in ["name", "trigger"] {
            assert_eq!(p[key], was[key], "{id}: {key}");
        }
        let enabled = id == "provider0";
        let proxy = if enabled { Value::Null } else { json!("proxy0") };
        assert_eq!(
            (&p["enabled"], p.get("proxy").unwrap_or(&Value::Null)),
            (&json!(enabled), &proxy),
            "{p}"
        );
        let (_, v) = get(&c, &format!("/feed-providers/{id}/resolved")).await;
        assert!(v.get("preset_problem").is_none_or(Value::is_null), "{v}");
        let from = if preset.is_null() { "override" } else { "preset" };
        assert_eq!(v["provenance"]["config.project"]["source"], from, "{v}");
        assert!(!v.to_string().contains("secret:github"), "{v}");
    }
    let (_, p) = get(&c, "/feed-providers/provider3").await;
    let kept = json!({"owner": "hagezi", "repo": "dns-blocklists", "branch": "test"});
    assert_eq!((&p["module"], &p["config"]), (&json!("github"), &kept), "{p}");
    assert!(p.get("preset").is_none_or(Value::is_null), "{p}");
    let (_, changes) = get(&c, "/config-changes?entity=feed_provider&limit=200").await;
    let changes: Vec<&Value> = changes["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["source"] == "system" || h["diff"]["source"] == "system")
        .collect();
    assert_eq!(changes.len(), 3, "{changes:?}");
    let old = ["provider0", "provider1", "provider2", "provider3"];
    assert_eq!(history(c.dir.path()), known);
    let mut before = Vec::new();
    for feed in old {
        let was = r.answers[format!("/feeds/{feed}/entries?limit=100")]["items"]
            .as_array()
            .unwrap();
        let was: Vec<&Value> = was.iter().map(|e| &e["raw"]).collect();
        assert_eq!(json!(entries(&c, feed).await), json!(was), "{feed}");
        before.push((entries(&c, feed).await, runs(&c, feed).await));
    }
    // At once, however often the checks of the old source had failed.
    wait_until("the failed first check", || async {
        number(
            &c,
            "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'provider0' AND ok = 0",
        )
        .await
            > 0
            && !c.state.feeds.is_checking("provider0")
    })
    .await;
    assert_eq!(entries(&c, "provider0").await, before[0].0);

    // The mirror answers: the same list is no update, a newer one is. Both feeds of the preset join its
    // bundle, as the unfinished install asked.
    fake.lock().unwrap().down = false;
    check_provider(&c, "provider0").await;
    wait_until("the newer list", || async {
        entries(&c, "provider1").await == ["||newer.example^"]
    })
    .await;
    wait_until("the end of the check", || async {
        !c.state.feeds.is_checking("provider0")
    })
    .await;
    assert_eq!(
        (entries(&c, "provider0").await, runs(&c, "provider0").await),
        before[0]
    );
    let (_, b) = get(&c, "/bundles/block-common").await;
    let feeds: Vec<&Value> = b["feeds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["feed"])
        .collect();
    assert!(
        feeds.contains(&&json!("provider0")) && feeds.contains(&&json!("provider1")),
        "{feeds:?}"
    );
    let mirror_only = |s: &picket_provider_sdk::testkit::Seen| {
        s.host != "github.com" && s.header("authorization").is_none()
    };
    assert!(
        srv.seen()
            .iter()
            .filter(|s| !s.path.contains("dns-blocklists.git"))
            .all(mirror_only)
    );

    // A restart changes nothing more, and the provider can be saved.
    let changes = number(&c, "SELECT count(*) FROM config_changes").await;
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    drop(c);
    let init = init_outcome(dir.path());
    let c = common::start_core_in(dir, init, start()).await;
    assert_eq!(number(&c, "SELECT count(*) FROM config_changes").await, changes);
    let (_, v) = get(&c, "/feed-providers/provider0/resolved").await;
    let mut body = v["stored"].clone();
    body["name"] = json!("Mine");
    let saved = ui(&c, Method::PUT, "/feed-providers/provider0")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK, "{}", saved.text().await.unwrap());
    let (_, p) = get(&c, "/feed-providers/provider0").await;
    assert_eq!((&p["config"], &p["preset"]), (&source, &json!({"id": "hagezi"})));
    let (_, presets) = get(&c, "/feed-presets").await;
    assert!(presets.as_array().unwrap().iter().any(|p| p["id"] == "hagezi"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hagezis_providers_read_the_mirror_after_the_upgrade() {
    // A later release has moved them already.
    let before: Vec<Release> = earlier()
        .into_iter()
        .filter(|r| r.about["schema"]["core"] == 119)
        .collect();
    assert!(!before.is_empty());
    for r in &before {
        moved(r).await;
    }
}
