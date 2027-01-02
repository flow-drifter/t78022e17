//! Switching a plugin off and on without removing it: each kind of plugin, with a built-in module of its
//! name and without one.

use std::sync::{Arc, Mutex};

use picket_provider_sdk::testkit::{Reply, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::fake::{self, GitLab};
use super::instance::{Core, changed_offline, killed_and_started, options, provider, sql, start, until};
use super::{TAG, kept, notice, plugin_runs, program_file, server, updated, with_provider};

/// Switching on takes the build that Core named with what it does.
async fn switch(c: &Core, module: &str, to: &str, mut body: Value) -> (StatusCode, String) {
    if to == "on" && body["build"].is_null() {
        let path = format!("/plugins/{module}/on/look");
        let look = c.send(Method::POST, &path, json!({})).await.1;
        body["build"] = look["build"].as_str().unwrap_or_default().into();
    }
    let (status, body) = c
        .send(Method::POST, &format!("/plugins/{module}/{to}"), body)
        .await;
    (
        status,
        body["error"]["code"].as_str().unwrap_or_default().to_owned(),
    )
}

const DONE: (StatusCode, String) = (StatusCode::NO_CONTENT, String::new());

fn conflict(code: &str) -> (StatusCode, String) {
    (StatusCode::CONFLICT, code.to_owned())
}

/// Whether an alert says that something waits for the plugin `module`.
async fn told(c: &Core, module: &str) -> bool {
    picket_core::feeds::waiting::update(&c.state).await;
    let alert = c
        .state
        .alerts
        .get_by_key(&format!("plugin_missing:{module}"))
        .await;
    alert.unwrap().is_some_and(|a| a.resolved_at.is_none())
}

/// What was done with the plugin `module` as the journal has it, the oldest first.
async fn journal(c: &Core, module: &str) -> Vec<String> {
    let page = c
        .get(&format!("/config-changes?entity=plugin&entity_id={module}"))
        .await;
    let items = page["items"].as_array().unwrap().iter().rev();
    items
        .map(|e| e["diff"]["op"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_providers_of_a_plugin_that_is_off_wait_until_it_is_on() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    let body = provider("https://lists.example/list.txt");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    assert_eq!(
        switch(&c, "example_list", "off", json!({})).await,
        conflict("in_use")
    );
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "example_list", "off", named.clone()).await, DONE);
    assert_eq!(
        switch(&c, "example_list", "off", named).await,
        conflict("conflict")
    );
    let off = "the plugin \"example_list\" is switched off";
    let is_off = async |c: &Core| {
        let plugin = c.plugin().await;
        assert_eq!(
            (&plugin["off"], &plugin["waiting"], &plugin["removed"]),
            (&json!(true), &json!(off), &json!(false))
        );
        assert_eq!(c.files(), (1, 0), "its file stays");
        assert!(!told(c, "example_list").await, "somebody chose it");
        let modules = c.get("/download-modules").await;
        let module = modules
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "example_list");
        assert_eq!(module.unwrap()["off"], true);
        let (status, _) = c
            .send(Method::POST, "/feed-providers/list/check", json!({}))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
    };
    is_off(&c).await;
    let c = killed_and_started(c, options(&srv)).await;
    is_off(&c).await;
    let c = changed_offline(c, options(&srv), updated).await;
    is_off(&c).await;

    // Another version is installed, and stays off too.
    let summary = c.upload("example_list", "2.0.0").await;
    assert_eq!(
        (&summary["stays_off"], &summary["replaces"]),
        (&json!(true), &json!("1.0.0"))
    );
    until("the old file to go", async || c.files() == (1, 0)).await;
    is_off(&c).await;
    let c = killed_and_started(c, options(&srv)).await;
    is_off(&c).await;
    assert_eq!(c.plugin().await["version"], "2.0.0");

    let look = c
        .send(Method::POST, "/plugins/example_list/on/look", json!({}))
        .await
        .1;
    assert_eq!(
        (&look["version"], &look["providers"][0]["id"], &look["refused"]),
        (&json!("2.0.0"), &json!("list"), &json!([]))
    );
    assert_eq!(switch(&c, "example_list", "on", json!({})).await, DONE);
    assert_eq!(
        switch(&c, "example_list", "on", json!({})).await,
        conflict("conflict")
    );
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert!(c.check().await);
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(
        (&c.plugin().await["off"], &c.plugin().await["waiting"]),
        (&json!(false), &Value::Null)
    );
    assert!(c.check().await);
    assert_eq!(
        journal(&c, "example_list").await,
        ["create", "off", "update", "on"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_built_in_module_runs_while_the_plugin_in_its_place_is_off() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let before = kept(&c).await;
    c.upload("http", "99.0.0").await;
    assert!(c.check().await);

    let last = c.last_check().await;
    assert_eq!(switch(&c, "http", "off", json!({})).await, DONE);
    let is_off = async |c: &Core| {
        assert!(!plugin_runs(c).await);
        let plugin = c.plugin().await;
        assert_eq!(
            (&plugin["off"], &plugin["set_aside"], &plugin["waiting"]),
            (&json!(true), &json!(false), &Value::Null)
        );
        assert_eq!(notice(c).await, Value::Null, "somebody chose it");
        assert_eq!((kept(c).await, c.files()), (before.clone(), (1, 0)));
    };
    is_off(&c).await;
    assert!(c.checked_after(&last).await);
    // The choice goes before the versions: this plugin's is higher than Core's.
    let c = killed_and_started(c, options(&srv)).await;
    is_off(&c).await;
    let c = changed_offline(c, options(&srv), updated).await;
    is_off(&c).await;
    assert!(c.check().await);

    let summary = c.upload("http", "0.0.1").await;
    assert_eq!(
        (&summary["stays_off"], &summary["replaces"], &summary["older"]),
        (&json!(true), &json!("99.0.0"), &json!(true))
    );
    until("the old file to go", async || c.files() == (1, 0)).await;
    is_off(&c).await;

    // On again it is as if somebody had uploaded it: it stays while Core has this release.
    let last = c.last_check().await;
    assert_eq!(switch(&c, "http", "on", json!({})).await, DONE);
    assert!(plugin_runs(&c).await);
    assert!(c.checked_after(&last).await);
    let c = killed_and_started(c, options(&srv)).await;
    assert!(plugin_runs(&c).await);
    assert_eq!(kept(&c).await, before);
    let c = changed_offline(c, options(&srv), updated).await;
    assert!(!plugin_runs(&c).await && c.plugin().await.is_null());
}

/// The built-in module refuses what only the plugin takes. Switching off isn't refused for that.
#[tokio::test(flavor = "multi_thread")]
async fn the_providers_wait_where_the_built_in_module_refuses_them() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions_as_http", "0.0.2").await;
    let mut body = provider("");
    body["module"] = "http".into();
    body["config"] = json!({"strict": true});
    body["files"][0]["match"] = "response".into();
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    assert_eq!(switch(&c, "http", "off", json!({})).await, conflict("in_use"));
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "http", "off", named).await, DONE);
    let is_off = async |c: &Core| {
        let plugin = c.plugin().await;
        let waiting = plugin["waiting"].as_str().unwrap();
        assert!(waiting.contains("is switched off"), "{waiting}");
        assert!(
            waiting.contains("Picket's own version can't take its place"),
            "{waiting}"
        );
        assert_eq!(plugin["off"], true);
        assert!(!told(c, "http").await);
        assert_eq!(notice(c).await, Value::Null);
    };
    is_off(&c).await;
    let c = changed_offline(c, options(&srv), updated).await;
    is_off(&c).await;
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "http", "off", named).await, conflict("conflict"));
    assert_eq!(switch(&c, "http", "on", json!({})).await, DONE);
    assert!(plugin_runs(&c).await);
    assert!(c.check().await);
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "http", "off", named).await, DONE);
    c.upload("versions_as_http", "0.0.3-rc.1").await;
    is_off(&c).await;
    let older = c.upload("versions_as_http", "0.0.3-alpha").await;
    assert_eq!(older["older"], true, "{older}");
    assert_eq!(switch(&c, "http", "on", json!({})).await, DONE);

    // Once the settings are what the built-in module takes, "off" again has it run. The plugin stays off.
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "http", "off", named).await, DONE);
    let stored = c.get("/feed-providers/list").await;
    let edited = json!({"id": "list", "name": "The list", "module": "http", "enabled": true,
        "config": {"url": "https://lists.example/list.txt"}, "trigger": stored["trigger"], "files": stored["files"]});
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", edited).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(c.plugin().await["waiting"].is_string());
    assert_eq!(switch(&c, "http", "off", json!({})).await, DONE);
    assert!(!plugin_runs(&c).await);
    let plugin = c.plugin().await;
    assert_eq!((&plugin["off"], &plugin["waiting"]), (&json!(true), &Value::Null));
    assert!(c.check().await);
    assert_eq!(switch(&c, "http", "off", json!({})).await, conflict("conflict"));
}

/// What another build changes for the providers isn't lost when it comes while the plugin is off.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_while_off_brings_its_defaults() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions", "1.0.0").await;
    let mut body = provider("");
    body["module"] = "versions".into();
    body["config"] = json!({});
    body.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    let part = async |c: &Core| c.get("/feed-providers/list").await["config"]["part"].clone();
    assert_eq!(part(&c).await, "old");
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "versions", "off", named).await, DONE);

    let two = c.upload("versions", "2.0.0").await;
    let setting = json!({"key": "part", "old": "old", "new": "new"});
    assert_eq!(two["changed"][0]["settings"], json!([setting]), "{two}");
    assert_eq!(part(&c).await, "new");
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(
        (c.plugin().await["off"].clone(), part(&c).await),
        (json!(true), json!("new"))
    );
    let last = c.last_check().await;
    assert_eq!(switch(&c, "versions", "on", json!({})).await, DONE);
    // Its source is another one.
    assert!(c.checked_after(&last).await);
    assert_eq!(part(&c).await, "new");
}

/// Nothing checks the providers of a plugin that is off, so an alert about their checks would stay for good, or
/// open again if somebody resolved it.
#[tokio::test(flavor = "multi_thread")]
async fn switching_off_ends_the_alerts_about_failing_checks_and_quiet_feeds() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    let body = provider("https://lists.example/list.txt");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    let feed = c.state.feeds.provider_feeds("list").pop().unwrap().id;
    let keys = [
        "feed_provider_down:list".to_owned(),
        format!("feed_stale:{feed}"),
        format!("feed_down:{feed}"),
    ];
    let c = changed_offline(c, options(&srv), |dir| {
        for (key, state, by_hand) in [
            (&keys[0], "'open', NULL", 0),
            (&keys[1], "'open', NULL", 0),
            (&keys[2], "'resolved', '2026-01-01T00:00:00Z'", 1),
        ] {
            let kind = key.split_once(':').unwrap().0;
            sql(
                dir,
                &format!(
                    "INSERT INTO alerts(type, severity, kind, dedupe_key, title, details_json, first_seen, last_seen,
                        count, state, resolved_at, resolved_by_hand)
                     VALUES ('operational', 'warning', '{kind}', '{key}', 'raised', '{{}}',
                        '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, {state}, {by_hand})"
                ),
            );
        }
    })
    .await;
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "example_list", "off", named).await, DONE);
    for key in &keys {
        until("the alert to end", async || {
            let alert = c.state.alerts.get_by_key(key).await.unwrap().unwrap();
            let (_, history, _) = c.state.alerts.get(alert.id).await.unwrap();
            let why = json!("the plugin is switched off");
            history
                .iter()
                .any(|h| h.detail.as_ref().is_some_and(|d| d["by"] == why))
        })
        .await;
    }
}

/// A daily list's reference for `feed_stale`, whose last change is 60 days ago.
fn quiet_for_60_days() -> String {
    use picket_core::feeds::schedule::learner::{Learner, Obs};
    use picket_core::feeds::stale::Reference;
    const DAY: f64 = 86_400.0;
    let last = picket_core::clock::Clock::default().now().as_second() as f64 - 60.0 * DAY;
    let mut learner = Learner::new();
    for day in 0..30_i32 {
        let t = last - f64::from(29 - day) * DAY;
        let change = Obs {
            t: t + 60.0,
            exact: vec![t],
            interval: false,
            history: false,
        };
        learner.observe(&change, false);
    }
    learner.refit(last + 60.0);
    Reference::new(learner.frozen(), last, 30, 30.0, "daily".into()).to_json()
}

/// A check that is under way while its plugin is switched off ends with that plugin. It says neither that the
/// feed is quiet nor that the provider fails: nothing checks them any more, so nothing would end those alerts.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_outlasts_its_plugin_raises_no_alert() {
    for (fails, off) in [(false, false), (false, true), (true, false), (true, true)] {
        let hold: Arc<Mutex<Option<CancellationToken>>> = Arc::default();
        let held = hold.clone();
        let srv = TestServer::start(&["lists.example"], move |_| {
            let unchanged = Reply::ok("one.example\n").header("etag", TAG);
            match held.lock().unwrap().clone() {
                Some(release) if fails => Reply::status(500).held(&release),
                Some(release) => unchanged.held(&release),
                None => unchanged,
            }
        })
        .await;
        let c = start(options(&srv)).await;
        c.upload("example_list", "1.0.0").await;
        let body = provider("https://lists.example/list.txt");
        let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(c.checked_after(&Value::Null).await);
        super::listed(&c).await;
        let c = changed_offline(c, options(&srv), |dir| {
            let reference = quiet_for_60_days();
            sql(
                dir,
                &format!("UPDATE feed_state SET stale_ref_json = '{reference}'"),
            );
        })
        .await;
        let at_once = json!({"alerts": {"delays": {"feed_provider_down": "0s"}}});
        let (status, body) = c.send(Method::PUT, "/settings", at_once).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let feed = c.state.feeds.provider_feeds("list").pop().unwrap().id;
        let release = CancellationToken::new();
        *hold.lock().unwrap() = Some(release.clone());
        let (asked, before) = (srv.seen().len(), c.last_check().await);
        c.state.feeds.clear_last_check("list");
        let (status, body) = c
            .send(Method::POST, "/feed-providers/list/check", json!({}))
            .await;
        assert_eq!(
            (status, &body["result"]),
            (StatusCode::ACCEPTED, &json!("started"))
        );
        until("the check to ask", async || srv.seen().len() > asked).await;
        if off {
            let named = json!({"providers": ["list"]});
            assert_eq!(switch(&c, "example_list", "off", named).await, DONE);
            // What the switch ends is ended.
            let edited = *c.state.config.subscribe().borrow();
            until("the feeds to see the switch", async || {
                c.state.feeds.config_seen().get() >= edited
            })
            .await;
        }
        release.cancel();
        assert_eq!(c.checked_after(&before).await, !fails);
        let key = match fails {
            true => "feed_provider_down:list".to_owned(),
            false => format!("feed_stale:{feed}"),
        };
        let alert = c.state.alerts.get_by_key(&key).await;
        assert_eq!(alert.unwrap().is_some(), !off, "{key}, off: {off}");
    }
}

/// Nobody gets another build than the one that they were told of.
#[tokio::test(flavor = "multi_thread")]
async fn switching_on_takes_the_build_that_was_looked_at() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    assert_eq!(switch(&c, "example_list", "off", json!({})).await, DONE);
    let look = c
        .send(Method::POST, "/plugins/example_list/on/look", json!({}))
        .await
        .1;
    c.upload("example_list", "2.0.0").await;
    let seen = json!({"build": look["build"]});
    assert_eq!(
        switch(&c, "example_list", "on", seen).await,
        conflict("plugin_changed")
    );
    assert_eq!(c.plugin().await["off"], true);
    assert_eq!(switch(&c, "example_list", "on", json!({})).await, DONE);
}

/// A plugin that refuses a provider by now stays off, and says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_refuses_a_provider_stays_off() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions", "4.0.0").await;
    let mut body = provider("");
    body["module"] = "versions".into();
    body["config"] = json!({});
    body.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "versions", "off", named).await, DONE);
    let c = changed_offline(c, options(&srv), |dir| {
        let strict = r#"UPDATE feed_providers SET config_json = '{"part":"new","strict":true}'"#;
        sql(dir, strict);
    })
    .await;
    let (_, look) = c.send(Method::POST, "/plugins/versions/on/look", json!({})).await;
    assert_eq!(look["refused"][0]["id"], "list", "{look}");
    let reason = look["refused"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("version 4 doesn't take this"), "{reason}");
    let refused = conflict("plugin_refuses");
    assert_eq!(switch(&c, "versions", "on", json!({})).await, refused);
    let plugin = c.plugin().await;
    assert_eq!(plugin["off"], true);
    assert!(plugin["waiting"].as_str().unwrap().contains("is switched off"));
}

/// Secrets go to another host only if somebody was told, in both directions.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_of_secrets_by_a_switch_needs_somebody() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    c.upload("versions_as_http", "3.0.0").await;
    let to = |host: &str| json!({"secrets_to": {"list": host}});
    let refused = conflict("configuration_changed");
    assert_eq!(switch(&c, "http", "off", json!({})).await, refused);
    assert_eq!(switch(&c, "http", "off", to("third.example")).await, refused);
    assert!(plugin_runs(&c).await);
    assert_eq!(switch(&c, "http", "off", to("lists.example")).await, DONE);
    assert!(!plugin_runs(&c).await);

    let (_, look) = c.send(Method::POST, "/plugins/http/on/look", json!({})).await;
    assert_eq!(
        look["moved"],
        json!([{"id": "list", "name": "The list", "from": "lists.example", "to": "other.example", "secrets": ["list-key"]}])
    );
    assert_eq!(switch(&c, "http", "on", json!({})).await, refused);
    assert!(!plugin_runs(&c).await);
    assert_eq!(switch(&c, "http", "on", to("other.example")).await, DONE);
    assert!(plugin_runs(&c).await);
}

/// Without its file, as after a restore of a backup, it stays off, and can be switched on once the file is there.
#[tokio::test(flavor = "multi_thread")]
async fn the_choice_outlives_the_file() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    assert_eq!(switch(&c, "example_list", "off", json!({})).await, DONE);
    let c = changed_offline(c, options(&srv), |dir| {
        std::fs::remove_dir_all(dir.join("plugins")).unwrap();
    })
    .await;
    assert_eq!(c.plugin().await["off"], true);
    assert_eq!(
        switch(&c, "example_list", "on", json!({})).await,
        conflict("plugin_unusable")
    );
    assert_eq!(c.upload("example_list", "1.0.0").await["stays_off"], true);
    assert_eq!(c.plugin().await["off"], true);
    assert_eq!(switch(&c, "example_list", "on", json!({})).await, DONE);
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    // Removed and uploaded again, nothing is left of a choice.
    assert_eq!(switch(&c, "example_list", "off", json!({})).await, DONE);
    let (status, _) = c.send(Method::DELETE, "/plugins/example_list", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(c.upload("example_list", "1.0.0").await["stays_off"], false);
    assert_eq!(c.plugin().await["off"], false);
}

/// The built-in module runs already, as the plugin's file couldn't be read at the start. Off is off then too: the
/// plugin doesn't take its place back with its file.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_that_was_set_aside_is_switched_off() {
    let srv = server().await;
    let c = with_provider(&srv).await;
    let before = kept(&c).await;
    c.upload("http", "99.0.0").await;
    let mut program = vec![];
    let c = changed_offline(c, options(&srv), |dir| {
        let file = program_file(dir);
        program = std::fs::read(&file).unwrap();
        // Its read fails, and not because there is none.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
    })
    .await;
    assert_eq!(notice(&c).await["runs"], "meanwhile");
    assert_eq!(c.plugin().await["set_aside"], true);

    assert_eq!(switch(&c, "http", "off", json!({})).await, DONE);
    assert_eq!(notice(&c).await, Value::Null, "somebody has decided");
    let c = changed_offline(c, options(&srv), |dir| {
        let file = program_file(dir);
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, &program).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o500);
        std::fs::set_permissions(&file, mode).unwrap();
    })
    .await;
    // Asked here, what a start leaves for later would find nothing to take back.
    picket_core::plugins::switch::after_start(c.state.clone()).await;
    let plugin = c.plugin().await;
    assert_eq!(
        (&plugin["off"], &plugin["set_aside"], &plugin["waiting"]),
        (&json!(true), &json!(false), &Value::Null)
    );
    assert!(!plugin_runs(&c).await);
    assert_eq!((notice(&c).await, kept(&c).await), (Value::Null, before));
    assert!(c.check().await);

    assert_eq!(switch(&c, "http", "on", json!({})).await, DONE);
    assert!(plugin_runs(&c).await);
}

/// A removal ends the choice, also while providers still name the module: an upload brings the plugin in on.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_plugin_comes_back_switched_on() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    let body = provider("https://lists.example/list.txt");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    let named = json!({"providers": ["list"]});
    assert_eq!(switch(&c, "example_list", "off", named.clone()).await, DONE);
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", named).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let plugin = c.plugin().await;
    assert_eq!(
        (&plugin["off"], &plugin["removed"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(plugin["waiting"], "the plugin \"example_list\" was removed");
    assert!(told(&c, "example_list").await, "nobody chose to have it off now");
    let (status, _) = switch(&c, "example_list", "on", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(c.upload("example_list", "1.0.0").await["stays_off"], false);
    let plugin = c.plugin().await;
    assert_eq!(
        (&plugin["off"], &plugin["waiting"]),
        (&json!(false), &Value::Null)
    );
    assert!(c.check().await);
}

/// What a preset says of its project's account counts for the built-in module alone. It counts again as soon as
/// somebody switches the plugin in its place off, or removes it.
#[tokio::test(flavor = "multi_thread")]
async fn the_account_of_a_presets_project_is_checked_again_without_the_plugin() {
    const LIST: &str = "dns-blocklists/adblock/tif.txt";
    let first = GitLab::new("hagezi/mirror", &[(LIST, "||one.example^\n")]);
    let gitlab = Arc::new(Mutex::new(first));
    let srv = TestServer::start(&["gitlab.com"], fake::handler(&gitlab)).await;
    let c = start(options(&srv)).await;
    let mut body = provider("");
    body["module"] = "gitlab".into();
    body["preset"] = json!({"id": "hagezi"});
    body["files"] = json!([{"match": "adblock/tif.txt", "feed": {"format": "adblock"}}]);
    body.as_object_mut().unwrap().remove("config");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    let whose = || {
        srv.seen()
            .iter()
            .any(|s| s.path.ends_with("/projects/hagezi%2Fmirror"))
    };
    assert!(whose());
    for (n, way) in [(2, "off"), (4, "removed")] {
        gitlab.lock().unwrap().account = fake::ACCOUNT;
        c.upload("gitlab", "99.0.0").await;
        if way == "removed" {
            assert_eq!(switch(&c, "gitlab", "on", json!({})).await, DONE);
        }
        gitlab.lock().unwrap().commit(n, &[(LIST, "||two.example^\n")]);
        srv.clear();
        assert!(c.check().await);
        assert!(!whose(), "the plugin has its own ways");

        if way == "off" {
            assert_eq!(switch(&c, "gitlab", "off", json!({})).await, DONE);
        } else {
            let (status, body) = c.send(Method::DELETE, "/plugins/gitlab", json!({})).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        }
        {
            let mut g = gitlab.lock().unwrap();
            g.account = 1;
            g.commit(n + 1, &[(LIST, "||stranger.example^\n")]);
        }
        srv.clear();
        assert!(!c.check().await, "{way}");
        assert!(whose(), "{way}");
    }
}
