//! Plugins in the place of a built-in module, here `http`: which of the two runs, and what a change between
//! them keeps.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

#[path = "../../../providers/download/gitlab/src/tests/fake.rs"]
mod fake;
#[path = "common/instance.rs"]
mod instance;
#[path = "built_in/switching.rs"]
mod switching;

use std::path::Path;

use instance::{Core, changed_offline, killed_and_started, options, provider, sql, start, until};
use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const TAG: &str = "\"one\"";

/// A list that a check with the state of an earlier one doesn't get again.
async fn server() -> TestServer {
    TestServer::start(&["lists.example"], |s| {
        if s.header("if-none-match") == Some(TAG) {
            return Reply::status(304).header("etag", TAG);
        }
        Reply::ok("one.example\n").header("etag", TAG)
    })
    .await
}

/// A provider of `http` with a secret, which was checked once.
async fn with_provider(srv: &TestServer) -> Core {
    let c = start(options(srv)).await;
    let secret = json!({"value": "the key"});
    let (status, _) = c.send(Method::PUT, "/secrets/list-key", secret).await;
    assert!(status.is_success());
    let mut body = provider("https://lists.example/list.txt");
    body["module"] = "http".into();
    body["config"]["headers"] = json!({"Authorization": "Bearer ${secret:list-key}"});
    body.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    listed(&c).await;
    c
}

/// Waits until the feed has the list of the latest check, and with it what the module remembers of it.
async fn listed(c: &Core) {
    until("the list to be read", async || {
        let db = &c.state.db;
        let count = db.read(|db| {
            let sql = "SELECT count(*) FROM feed_state s JOIN feeds f ON f.id = s.feed_id
                       WHERE f.provider_id = 'list' AND s.last_json IS NOT NULL";
            Ok::<i64, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?)
        });
        count.await.unwrap() > 0
    })
    .await;
}

/// Whether a plugin runs as `http`.
async fn plugin_runs(c: &Core) -> bool {
    let modules = c.get("/download-modules").await;
    let http = modules.as_array().unwrap().iter().find(|m| m["id"] == "http");
    assert_eq!(http.unwrap()["waiting"], Value::Null);
    http.unwrap()["plugin"] == true
}

/// What stays whichever runs: the provider's settings, and its feed with its list.
async fn kept(c: &Core) -> Value {
    let p = c.get("/feed-providers/list").await;
    let feeds = c.state.feeds.provider_feeds("list");
    let feeds: Vec<_> = feeds.iter().map(|f| (f.id.clone(), f.file.clone())).collect();
    json!([p["config"]["url"], p["config"]["headers"], format!("{feeds:?}")])
}

async fn notice(c: &Core) -> Value {
    let alerts = c.get("/alerts?limit=50").await;
    let alerts = alerts["items"].as_array().unwrap().iter();
    let notice = alerts.filter(|a| a["kind"] == "built_in_module" && a["state"] == "open");
    notice.map(|a| a["details"].clone()).next().unwrap_or_default()
}

async fn go_back(c: &Core) -> (StatusCode, Value) {
    c.send(Method::DELETE, "/plugins/http", json!({})).await
}

/// As if Core had been updated since the upload.
fn updated(dir: &Path) {
    sql(dir, "UPDATE plugins SET core_release = '0.0.1'");
}

fn program_file(dir: &Path) -> std::path::PathBuf {
    let mut files = std::fs::read_dir(dir.join("plugins")).unwrap();
    files.next().unwrap().unwrap().path()
}

/// Whether the first request since `srv` was cleared had what the check before it remembered.
fn went_on(srv: &TestServer) -> bool {
    srv.seen().first().unwrap().header("if-none-match").is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_version_goes_on_and_the_way_back_checks_in_full() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let before = kept(&c).await;
    let summary = c.upload("http", "99.0.0").await;
    assert_eq!(summary["built_in"], env!("CARGO_PKG_VERSION"), "{summary}");
    assert_eq!(
        (
            &summary["older"],
            &summary["replaces"],
            &summary["changed"],
            &summary["moved"]
        ),
        (&json!(false), &Value::Null, &json!([]), &json!([]))
    );
    assert!(plugin_runs(&c).await);
    srv.clear();
    assert!(c.check().await);
    assert!(went_on(&srv), "from what the built-in module left");

    // It stays after a start, also of a newer release, as its version is higher.
    let c = killed_and_started(c, options(&srv)).await;
    assert!(plugin_runs(&c).await);
    let c = changed_offline(c, options(&srv), updated).await;
    assert!(plugin_runs(&c).await);
    assert_eq!(notice(&c).await, Value::Null);
    assert_eq!(kept(&c).await, before);

    let look = c.get("/plugins/http/built-in").await;
    assert_eq!((&look["refused"], &look["moved"]), (&json!([]), &json!([])));
    let last = c.last_check().await;
    srv.clear();
    let (status, body) = go_back(&c).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(!plugin_runs(&c).await);
    assert!(c.plugin().await.is_null());
    assert!(c.checked_after(&last).await);
    assert!(!went_on(&srv), "a full check");
    assert_eq!(kept(&c).await, before);
    let c = killed_and_started(c, options(&srv)).await;
    assert!(!plugin_runs(&c).await);
    until("the file to go", async || c.files() == (0, 0)).await;
}

/// A version below Core's runs while Core has the release that it was uploaded on.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_release_takes_over_from_an_older_version() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let before = kept(&c).await;
    let last = c.last_check().await;
    srv.clear();
    assert_eq!(c.upload("http", "0.0.2").await["older"], true);
    assert!(c.checked_after(&last).await);
    assert!(
        !went_on(&srv),
        "a newer version may have left what this one can't read"
    );
    let c = killed_and_started(c, options(&srv)).await;
    assert!(plugin_runs(&c).await);

    let last = c.last_check().await;
    srv.clear();
    let c = changed_offline(c, options(&srv), updated).await;
    assert!(!plugin_runs(&c).await);
    let said = notice(&c).await;
    assert_eq!(
        (&said["runs"], &said["version"]),
        (&json!("built_in"), &json!("0.0.2"))
    );
    assert!(
        said["reason"].as_str().unwrap().contains("is newer than"),
        "{said}"
    );
    let journal = c.get("/config-changes?limit=20").await;
    let mut gone = journal["items"].as_array().unwrap().iter();
    let gone = gone.find(|e| e["entity"] == "plugin").unwrap();
    assert_eq!(
        (&gone["diff"]["op"], &gone["diff"]["source"]),
        (&json!("delete"), &json!("system")),
        "{gone}"
    );
    assert!(c.checked_after(&last).await);
    assert!(!went_on(&srv));
    assert_eq!(kept(&c).await, before);
    until("the file to go", async || c.files() == (0, 0)).await;
}

/// Whatever is wrong with the plugin's file, the built-in module runs. A file that only can't be read now
/// keeps its place.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_cant_run_makes_way() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let last = c.last_check().await;
    // It has a default that the built-in module doesn't know, so its provider is checked at once.
    c.upload("versions_as_http", "99.0.0").await;
    assert!(c.checked_after(&last).await);
    let mut program = vec![];
    let last = c.last_check().await;
    let c = changed_offline(c, options(&srv), |dir| {
        let file = program_file(dir);
        program = std::fs::read(&file).unwrap();
        // Its read fails, and not because there is none.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
    })
    .await;
    assert!(!plugin_runs(&c).await);
    assert_eq!(notice(&c).await["runs"], "meanwhile");
    assert_eq!(c.plugin().await["set_aside"], true);
    assert_eq!(c.get("/plugins/http/built-in").await["refused"], json!([]));
    assert!(c.checked_after(&last).await);
    // An edit that the plugin knows nothing of.
    let last = c.last_check().await;
    let mut edited = c.get("/feed-providers/list").await;
    edited["config"]["url"] = "https://lists.example/edited.txt".into();
    let edited = json!({"id": "list", "name": "The list", "module": "http", "enabled": true,
        "config": edited["config"], "trigger": edited["trigger"], "files": edited["files"]});
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", edited).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(c.checked_after(&last).await);
    let c = changed_offline(c, options(&srv), |dir| {
        let file = program_file(dir);
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, &program).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o500);
        std::fs::set_permissions(&file, mode).unwrap();
    })
    .await;
    until("the plugin to have its place back", async || {
        plugin_runs(&c).await
    })
    .await;
    assert_eq!(notice(&c).await, Value::Null);
    let config = c.get("/feed-providers/list").await["config"].clone();
    assert_eq!(
        (&config["url"], &config["part"]),
        (&json!("https://lists.example/edited.txt"), &json!("new"))
    );
    // Its default makes it another source, which is checked at once.
    until("the plugin's check", async || {
        let state = &c.state;
        let count = state.db.read(|db| {
            let sql =
                "SELECT count(*) FROM feed_provider_state WHERE provider_id = 'list' AND state_json = '1'";
            Ok::<i64, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?)
        });
        count.await.unwrap() > 0 && !state.feeds.is_checking("list")
    })
    .await;
    assert!(c.check().await);

    let last = c.last_check().await;
    let c = changed_offline(c, options(&srv), |dir| {
        std::fs::remove_file(program_file(dir)).unwrap();
    })
    .await;
    assert!(!plugin_runs(&c).await);
    let said = notice(&c).await;
    assert_eq!(said["runs"], "built_in");
    assert!(said["reason"].as_str().unwrap().contains("isn't there"), "{said}");
    assert!(c.plugin().await.is_null());
    assert!(c.checked_after(&last).await);
}

/// The built-in module refuses what only the plugin takes: then the plugin stays, or its providers wait.
#[tokio::test(flavor = "multi_thread")]
async fn the_plugin_stays_where_the_built_in_module_cant_go_on() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions_as_http", "0.0.2").await;
    let mut body = provider("");
    body["module"] = "http".into();
    body["config"] = json!({"strict": true});
    // The one that a provider of the built-in module has.
    body["files"][0]["match"] = "response".into();
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    let c = changed_offline(c, options(&srv), updated).await;
    assert!(plugin_runs(&c).await);
    let said = notice(&c).await;
    assert_eq!(said["runs"], "plugin", "{said}");
    assert!(said["reason"].as_str().unwrap().contains("The list"), "{said}");
    assert!(c.check().await);
    let look = c.get("/plugins/http/built-in").await;
    assert_eq!(look["refused"][0]["id"], "list", "{look}");
    let (status, body) = go_back(&c).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("built_in_refuses"))
    );

    let c = changed_offline(c, options(&srv), |dir| {
        std::fs::remove_file(program_file(dir)).unwrap();
    })
    .await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(
        waiting.contains("isn't there") && waiting.contains("Picket's own version can't take its place"),
        "{waiting}"
    );
    assert_eq!(notice(&c).await, Value::Null, "neither runs");
    // Settings that the built-in module takes clear the way.
    let edit = |config: Value| {
        json!({"id": "list", "name": "The list", "module": "http", "enabled": true, "config": config,
            "trigger": {"kind": "cron", "cron": picket_core::clock::far_away_schedule()}, "files": [{"match": "response", "feed": {"format": "plain"}}]})
    };
    let (status, body) = c
        .send(
            Method::PUT,
            "/feed-providers/list",
            edit(json!({"strict": false})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body.to_string().contains("can't take these settings either"),
        "{body}"
    );
    let config = json!({"url": "https://lists.example/list.txt"});
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", edit(config)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = go_back(&c).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(!plugin_runs(&c).await);
}

/// A plugin that reads from another host than the built-in module: no start takes the secrets there, or back,
/// unasked.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_of_secrets_needs_somebody() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let before = kept(&c).await;
    let summary = c.upload("versions_as_http", "3.0.0").await;
    let moved = |from: &str, to: &str| json!([{"id": "list", "name": "The list", "from": from, "to": to, "secrets": ["list-key"]}]);
    assert_eq!(summary["moved"], moved("lists.example", "other.example"));
    let c = changed_offline(c, options(&srv), |dir| {
        sql(
            dir,
            "UPDATE plugins SET core_release = '0.0.1', version = '0.0.3'",
        );
    })
    .await;
    assert!(plugin_runs(&c).await);
    let said = notice(&c).await;
    let reason = said["reason"].as_str().unwrap();
    assert!(
        reason.contains("secrets to lists.example instead of other.example"),
        "{said}"
    );

    // Nor does an edit while neither of the two runs make it the built-in module's.
    let c = changed_offline(c, options(&srv), |dir| {
        std::fs::remove_file(program_file(dir)).unwrap();
    })
    .await;
    assert!(
        c.plugin().await["waiting"]
            .as_str()
            .unwrap()
            .contains("its secrets")
    );
    let mut edited = c.get("/feed-providers/list").await;
    edited["config"]["archive"] = "none".into();
    edited["config"].as_object_mut().unwrap().remove("part");
    let edited = json!({"id": "list", "name": "The list", "module": "http", "enabled": true,
        "config": edited["config"], "trigger": edited["trigger"], "files": edited["files"]});
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", edited).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let c = killed_and_started(c, options(&srv)).await;
    assert!(
        c.plugin().await["waiting"]
            .as_str()
            .unwrap()
            .contains("its secrets")
    );

    let look = c.get("/plugins/http/built-in").await;
    assert_eq!(look["moved"], moved("other.example", "lists.example"));
    let last = c.last_check().await;
    let (status, body) = go_back(&c).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("configuration_changed")),
        "nobody was told"
    );
    // Knowing of another host isn't knowing of this one.
    let other = json!({"secrets_to": {"list": "third.example"}});
    let (status, _) = c.send(Method::DELETE, "/plugins/http", other).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let told = json!({"secrets_to": {"list": "lists.example"}});
    let (status, body) = c.send(Method::DELETE, "/plugins/http", told).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        c.checked_after(&last).await,
        "what the plugin remembered is of another form"
    );
    assert_eq!(kept(&c).await, before);
    assert_eq!(notice(&c).await, Value::Null, "somebody decided");
}

/// A release with another address in a preset: the plugin is asked about it after the start, and then its
/// provider follows, as one of the built-in module does at the start.
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_preset_reaches_the_plugins_providers() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let body = json!({
        "id": "list", "name": "The list", "module": "http", "enabled": false,
        "preset": {"id": "firehol-level1"}, "files": [{"match": "response", "feed": {"format": "plain"}}]
    });
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    c.upload("http", "99.0.0").await;
    let url = async |c: &Core| c.get("/feed-providers/list").await["config"]["url"].clone();
    let now = url(&c).await;
    let c = changed_offline(c, options(&srv), |dir| {
        // What the release before had there.
        let old = "= replace(config_json, 'firehol_level1', 'earlier')";
        let answer = "= replace(plugin_answer_json, 'firehol_level1', 'earlier')";
        sql(
            dir,
            &format!(
                "UPDATE feed_providers SET config_json {old}, plugin_answer_json {answer} WHERE id = 'list'"
            ),
        );
    })
    .await;
    assert!(plugin_runs(&c).await);
    until("the provider to follow", async || url(&c).await == now).await;
    let journal = c.get("/config-changes?limit=5").await;
    assert_eq!(journal["items"][0]["entity_id"], "list", "{journal}");
}

/// A release with other values in a preset or a default, as the start after its update finds it. Of a plugin's
/// providers one follows it. One that the plugin refuses it for keeps what it runs with as its own, so that an edit of
/// its settings isn't refused. One that the plugin crashes at keeps it too, but nothing is stored: a later start
/// can bring it the value.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_of_core_stores_only_what_the_plugin_refuses() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions_as_http", "3.0.0").await;
    let body = |id: &str, config: Value| {
        let mut body = provider("");
        body["id"] = id.into();
        body["module"] = "http".into();
        body["enabled"] = false.into();
        body["config"] = config;
        body.as_object_mut().unwrap().remove("files");
        body
    };
    for (id, config) in [
        ("follows", json!({"part": "old"})),
        ("refused", json!({"strict": true, "part": "old"})),
        ("crashes", json!({"crash": true, "part": "old"})),
    ] {
        let (status, body) = c.send(Method::POST, "/feed-providers", body(id, config)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let c = changed_offline(c, options(&srv), |dir| {
        // They inherited the value from the release before, and this one has another.
        sql(
            dir,
            "UPDATE feed_providers SET intent_json = json_remove(intent_json, '$.config.part') WHERE module = 'http'",
        );
    })
    .await;
    assert!(plugin_runs(&c).await);
    let part =
        async |c: &Core, id: &str| c.get(&format!("/feed-providers/{id}")).await["config"]["part"].clone();
    let own = async |c: &Core, id: &str| {
        c.get(&format!("/feed-providers/{id}/resolved")).await["stored"]["config"].clone()
    };
    // All are changed in one transaction.
    until("the provider that follows", async || {
        part(&c, "follows").await == "new"
    })
    .await;
    let kept = json!({"strict": true, "part": "old"});
    assert_eq!(own(&c, "refused").await, kept);
    assert_eq!(own(&c, "crashes").await, json!({"crash": true}));
    assert_eq!(part(&c, "crashes").await, "old");

    let mut edited = kept;
    edited["note"] = "x".into();
    let (status, body) = c
        .send(Method::PUT, "/feed-providers/refused", body("refused", edited))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let c = changed_offline(c, options(&srv), |dir| {
        // The plugin doesn't crash any more.
        let same =
            |column: &str| format!("{column} = replace({column}, '\"crash\":true', '\"crash\":false')");
        let set = ["config_json", "intent_json", "plugin_answer_json"]
            .map(same)
            .join(", ");
        sql(
            dir,
            &format!("UPDATE feed_providers SET {set} WHERE id = 'crashes'"),
        );
    })
    .await;
    until("the other one to follow too", async || {
        part(&c, "crashes").await == "new"
    })
    .await;
}

/// A plugin has to be asked about what is created, and a transaction can't ask.
#[tokio::test(flavor = "multi_thread")]
async fn a_preset_can_be_installed_with_the_plugin() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions_as_http", "99.0.0").await;
    let (status, done) = c
        .send(Method::POST, "/feed-presets/firehol-level1", json!({}))
        .await;
    assert!(status.is_success(), "{status} {done}");
    let presets = c.get("/feed-presets").await;
    let mut presets = presets.as_array().unwrap().iter();
    let installed = presets.find(|p| p["id"] == "firehol-level1").unwrap();
    assert_eq!(installed["installed"], true, "{installed}");
    let feed = &done["feeds"][0];
    assert!(feed.is_string(), "{done}");
    let bundle = c.get("/bundles/block-common").await;
    let mut members = bundle["feeds"].as_array().unwrap().iter();
    assert!(members.any(|m| m["feed"] == *feed), "{bundle}");
}

/// More providers than answers that a plugin keeps for a moment.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_takes_over_many_providers() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    for n in 0..70 {
        let body = json!({
            "id": format!("list-{n}"), "name": format!("List {n}"), "module": "http", "enabled": false,
            "config": {"url": format!("https://lists.example/{n}.txt")},
            "files": [{"match": "response", "feed": {"format": "plain"}}]
        });
        let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let summary = c.upload("versions_as_http", "99.0.0").await;
    assert_eq!(summary["changed"].as_array().unwrap().len(), 70);
    let c = killed_and_started(c, options(&srv)).await;
    assert!(plugin_runs(&c).await);
}
