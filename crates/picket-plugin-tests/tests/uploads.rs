//! Plugins uploaded to a running core over its API: the whole way, and what can go wrong on it.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

#[path = "common/instance.rs"]
mod instance;
#[path = "uploads/lookups.rs"]
mod lookups;

use std::sync::Arc;
use std::time::Duration;

use instance::{
    Core, answer, changed_offline, killed_and_started, options, program, provider, server, session, sql,
    start, until,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread")]
async fn upload_use_replace_remove_and_upload_again() {
    let srv = server().await;
    let c = start(options(&srv, true)).await;
    let empty = c.get("/plugins").await;
    assert_eq!(
        (&empty["uploads_allowed"], &empty["items"]),
        (&json!(true), &json!([]))
    );
    let summary = c.upload("example_list", "1.0.0").await;
    assert_eq!(
        (&summary["module"], &summary["version"]),
        (&json!("example_list"), &json!("1.0.0"))
    );
    assert_eq!(
        (&summary["replaces"], &summary["already_installed"]),
        (&Value::Null, &json!(false))
    );
    let modules = c.get("/download-modules").await;
    let module = modules
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == "example_list")
        .unwrap();
    assert_eq!(
        (&module["plugin"], &module["waiting"]),
        (&json!(true), &Value::Null)
    );
    assert_eq!(module["config_schema"]["properties"]["key"]["format"], "password");

    let (status, body) = c
        .send(Method::POST, "/feed-providers", provider("ftp://lists.example"))
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the plugin's own refusal: {body}"
    );
    let (status, body) = c
        .send(
            Method::POST,
            "/feed-providers",
            provider("https://lists.example/open"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);

    // A setting that the module marks as a secret takes a reference only, and the plugin gets its value.
    let mut keyed = provider("https://lists.example/closed");
    keyed["config"]["key"] = "the key".into();
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", keyed.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.to_string().contains("config.key is a secret") && !body.to_string().contains("the key"));
    let (status, _) = c
        .send(Method::PUT, "/secrets/list-key", json!({"value": "the key"}))
        .await;
    assert!(status.is_success());
    keyed["config"]["key"] = "${secret:list-key}".into();
    let before = c.last_check().await;
    let (status, body) = c.send(Method::PUT, "/feed-providers/list", keyed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(c.checked_after(&before).await);

    // The same file again: nothing to do. Another version takes its place.
    let permit = c.permit().await;
    let (status, same) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(
        (status, &same["already_installed"]),
        (StatusCode::OK, &json!(true))
    );
    let last = c.last_check().await;
    let older = c.upload("example_list", "0.9.0").await;
    assert_eq!(
        (&older["replaces"], &older["older"]),
        (&json!("1.0.0"), &json!(true))
    );
    assert_eq!(older["providers"], json!([{"id": "list", "name": "The list"}]));
    // A full one, by itself: a newer version can have left what this one can't read.
    assert!(c.checked_after(&last).await);
    until("the old file to go", async || c.files() == (1, 0)).await;

    // Removed: the provider waits, through a restart too, until it is uploaded again.
    let body = json!({"password": c.password});
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", body).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("in_use")),
        "{body}"
    );
    let body = json!({"password": c.password, "providers": ["list"]});
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("the file to go", async || c.files().0 == 0).await;
    let c = killed_and_started(c, options(&srv, true)).await;
    assert_eq!(
        c.plugin().await["waiting"],
        "the plugin \"example_list\" was removed"
    );
    let (status, _) = c
        .send(Method::POST, "/feed-providers/list/check", json!({}))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    c.upload("example_list", "1.0.0").await;
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert!(c.check().await);
    let journal = c.get("/config-changes?limit=50").await;
    let ops: Vec<&Value> = journal["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["entity"] == "plugin")
        .collect();
    assert_eq!(ops.len(), 4, "{ops:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn installed_plugins_run_on_without_the_option() {
    let srv = server().await;
    let c = start(options(&srv, true)).await;
    c.upload("example_list", "1.0.0").await;
    let (status, body) = c
        .send(
            Method::POST,
            "/feed-providers",
            provider("https://lists.example/open"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    until("the first check", async || {
        !c.state.feeds.is_checking("list") && c.state.feeds.last_check("list").is_some()
    })
    .await;
    let c = killed_and_started(c, options(&srv, false)).await;
    assert_eq!(c.get("/plugins").await["uploads_allowed"], false);
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert!(c.check().await);
    let (status, body) = c
        .send(
            Method::POST,
            "/plugin-uploads",
            json!({"password": c.password, "size": 1}),
        )
        .await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::FORBIDDEN, &json!("uploads_off"))
    );
    c.get("/plugins/example_list/log").await;
    let body = json!({"password": c.password, "providers": ["list"]});
    let (status, _) = c.send(Method::DELETE, "/plugins/example_list", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(c.plugin().await["removed"], true);
    let feeds = c.state.feeds.provider_feeds("list");
    let feeds = feeds.iter().map(|f| format!("/feeds/{}", f.id));
    for path in feeds.chain(["/feed-providers/list".to_owned()]) {
        let (status, body) = c.send(Method::DELETE, &path, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    until("the plugin to go with its last provider", async || {
        c.plugin().await.is_null()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_wrong_with_an_upload_changes_nothing() {
    let srv = server().await;
    let c = Arc::new(start(options(&srv, true)).await);
    let (status, body) = c
        .send(
            Method::POST,
            "/plugin-uploads",
            json!({"password": "wrong", "size": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let mut other = program("example_list", "1.0.0");
    // The machine in the program's header.
    other[18] = if cfg!(target_arch = "aarch64") { 62 } else { 183 };
    for (file, status, why) in [
        (
            b"no program, only a text".to_vec(),
            StatusCode::CONFLICT,
            "no Linux program",
        ),
        (other, StatusCode::CONFLICT, "upload the file for"),
        (
            program("versions_as_dns", "9.9.9"),
            StatusCode::CONFLICT,
            "built-in lookup module",
        ),
        // No plugin, one for another Picket, one for a newer system, and three that misbehave.
        (program("text", "1"), StatusCode::CONFLICT, "plugin"),
        (program("older", "1"), StatusCode::CONFLICT, "protocol"),
        (program("ends", "1"), StatusCode::CONFLICT, "GLIBC_2.99"),
        (program("rubbish", "1"), StatusCode::CONFLICT, "plugin"),
        (program("cut", "1"), StatusCode::CONFLICT, "plugin"),
        (program("endless", "1"), StatusCode::CONFLICT, "plugin"),
    ] {
        let permit = c.permit().await;
        let (got, body) = c.put(&permit, file).await;
        assert_eq!(got, status, "{body}");
        assert!(
            body["error"]["message"].as_str().unwrap().contains(why),
            "{why}: {body}"
        );
        // Its permit is used up.
        let (got, _) = c
            .send(
                Method::POST,
                &format!("/plugin-uploads/{permit}/install"),
                json!({}),
            )
            .await;
        assert_eq!(got, StatusCode::NOT_FOUND);
        assert_eq!(c.files(), (0, 0), "{why}");
    }
    let huge = json!({"password": c.password, "size": (200 << 20) + 1});
    let (status, body) = c.send(Method::POST, "/plugin-uploads", huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    // Another session doesn't hold the permit.
    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    // A small one: Core answers before it reads it, and the sending of a large one can break off.
    let (status, _) = c.put(&permit, b"another file".to_vec()).await;
    assert_eq!(status, StatusCode::CONFLICT, "a permit is for one file");
    let theirs = session(&c.state);
    let path = format!("/plugin-uploads/{permit}/install");
    let request = c.request_as(&theirs, Method::POST, &path);
    assert_eq!(answer(request).await.0, StatusCode::NOT_FOUND);
    assert_eq!(c.files(), (0, 1));
    let (status, _) = c
        .send(Method::DELETE, &format!("/plugin-uploads/{permit}"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(c.files(), (0, 0));
    assert_eq!(c.get("/plugins").await["items"], json!([]));
}

/// The configuration, the state and the source generation of each provider, by id.
async fn stored(c: &Core) -> Vec<(String, String, Option<String>, i64)> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare(
                "SELECT p.id, p.config_json, s.state_json, s.source_gen FROM feed_providers p
                 JOIN feed_provider_state s ON s.provider_id = p.id WHERE p.module = 'versions' ORDER BY p.id",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<Result<_, _>>()?)
        })
        .await
        .unwrap()
}

/// What another build says decides: a default that it changes is an edit of the source, one that it
/// refuses itself leaves the provider as it was, and a provider that it refuses ends the upload.
#[tokio::test(flavor = "multi_thread")]
async fn another_build_brings_its_defaults_and_refusals() {
    let srv = server().await;
    let c = start(options(&srv, true)).await;
    c.upload("versions", "1.0.0").await;
    let secret = json!({"value": "the key"});
    let (status, _) = c.send(Method::PUT, "/secrets/list-key", secret).await;
    assert!(status.is_success());
    for (id, config) in [
        ("a", json!({})),
        ("b", json!({"strict": true})),
        ("c", json!({"part": "own", "note": "${secret:list-key}"})),
    ] {
        let mut body = provider("");
        body["id"] = id.into();
        body["module"] = "versions".into();
        body["config"] = config;
        body.as_object_mut().unwrap().remove("files");
        let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let checked = async |c: &Core| stored(c).await.iter().all(|p| p.2.is_some());
    until("the first checks", async || checked(&c).await).await;
    let one = stored(&c).await;
    assert_eq!(one[0].1, r#"{"part":"old"}"#);

    let three = c.upload("versions", "3.0.0").await;
    assert_eq!(three["providers"].as_array().unwrap().len(), 3);
    let part = json!({"key": "part", "old": "old", "new": "new"});
    assert_eq!(
        three["changed"],
        json!([{"id": "a", "name": "The list", "settings": [part]}])
    );
    let moved = |id: &str, secrets: Value| {
        json!({"id": id, "name": "The list", "from": "lists.example", "to": "other.example",
               "secrets": secrets})
    };
    assert_eq!(
        three["moved"],
        json!([
            moved("a", json!([])),
            moved("b", json!([])),
            moved("c", json!(["list-key"]))
        ]),
        "where they read from, though their settings say nothing of it"
    );
    assert_eq!(three["kept"][0]["id"], "b");
    assert!(
        three["kept"][0]["reason"].as_str().unwrap().contains("version 3"),
        "{three}"
    );
    until("the check of the new source", async || checked(&c).await).await;
    let now = stored(&c).await;
    assert_eq!(now[0].1, r#"{"part":"new"}"#);
    assert_ne!(now[0].3, one[0].3, "a new source");
    assert_eq!(now[1..], one[1..], "the others keep all");

    // A restart asks nothing and changes nothing.
    let c = killed_and_started(c, options(&srv, true)).await;
    assert_eq!(stored(&c).await, now);
    assert_eq!(c.plugin().await["waiting"], Value::Null);

    let journal = c.get("/config-changes?limit=50").await;
    let edits = journal["items"].as_array().unwrap().iter();
    let edits = edits.filter(|e| e["entity"] == "feed_provider" && e["entity_id"] == "a");
    assert_eq!(edits.count(), 2, "its creation, and its new default");

    for (version, says) in [("4.0.0", "version 4"), ("5.0.0", "config.part is a secret")] {
        let permit = c.permit().await;
        let (status, body) = c.put(&permit, program("versions", version)).await;
        assert_eq!(
            (status, &body["error"]["code"]),
            (StatusCode::CONFLICT, &json!("plugin_refuses"))
        );
        let why = body["error"]["message"].as_str().unwrap();
        assert!(why.contains("The list") && why.contains(says), "{why}");
    }
    assert_eq!(c.plugin().await["version"], "3.0.0");
    assert_eq!(stored(&c).await, now);
    assert_eq!(c.files(), (1, 0));

    // A default that Picket can't store is one that the providers don't get. It would stop the next start.
    let six = c.upload("versions", "6.0.0").await;
    assert_eq!(six["changed"], json!([]), "{six}");
    assert!(six["kept"][0]["reason"].as_str().unwrap().contains("64 KiB"));
    let c = killed_and_started(c, options(&srv, true)).await;
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert_eq!(stored(&c).await[0].1, r#"{"part":"new"}"#);
}

/// A permit ends with the session, the password and the time: what was uploaded can't be installed then.
#[tokio::test(flavor = "multi_thread")]
async fn a_permit_ends_with_the_password_and_the_time() {
    let srv = server().await;
    let time = picket_core::clock::ManualTime::new();
    let mut opts = options(&srv, true);
    opts.time = Some(time.clone());
    let mut c = start(opts).await;
    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    let change = json!({"current": c.password, "new": "another password for the test"});
    let (status, body) = c.send(Method::POST, "/account/password", change).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    c.password = "another password for the test".into();
    c.session = session(&c.state);
    let install = format!("/plugin-uploads/{permit}/install");
    assert_eq!(
        c.send(Method::POST, &install, json!({})).await.0,
        StatusCode::NOT_FOUND
    );

    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    time.advance(Duration::from_secs(15 * 60));
    let install = format!("/plugin-uploads/{permit}/install");
    assert_eq!(
        c.send(Method::POST, &install, json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(c.get("/plugins").await["items"], json!([]));
}

/// Whatever is on the disk after a kill, a start has the old plugin or the new one whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_after_a_kill_or_a_damaged_disk() {
    let srv = server().await;
    let c = start(options(&srv, true)).await;
    c.upload("example_list", "1.0.0").await;
    let (status, body) = c
        .send(
            Method::POST,
            "/feed-providers",
            provider("https://lists.example/open"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    until("the first check", async || {
        !c.state.feeds.is_checking("list") && c.state.feeds.last_check("list").is_some()
    })
    .await;
    // Killed while it received a file, and before it had stored what it put in its place.
    std::fs::write(c.dir.path().join("staging/plugin-left"), "half").unwrap();
    std::fs::write(
        c.dir.path().join("plugins/0123"),
        program("example_list", "2.0.0"),
    )
    .unwrap();
    let c = killed_and_started(c, options(&srv, true)).await;
    assert_eq!(c.files(), (1, 0));
    assert_eq!(c.plugin().await["version"], "1.0.0");
    assert!(c.check().await);

    // The file is damaged while Core runs: this check fails and says so. The same file repairs it.
    let file = std::fs::read_dir(c.dir.path().join("plugins"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "damaged").unwrap();
    assert!(!c.check().await);
    let plugin = c.plugin().await;
    assert_eq!(
        plugin["last_error"]["message"], "the plugin's file is damaged",
        "{plugin}"
    );
    let again = c.upload("example_list", "1.0.0").await;
    assert_eq!(again["already_installed"], false);
    assert!(c.check().await);
    // After a start the provider waits.
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "damaged").unwrap();
    let c = killed_and_started(c, options(&srv, true)).await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(
        waiting.contains("damaged") && waiting.contains("version 1.0.0, example"),
        "{waiting}"
    );
    let c = changed_offline(c, options(&srv, true), |dir| {
        let file = dir.join("plugins").join(file.file_name().unwrap());
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, program("example_list", "1.0.0")).unwrap();
        sql(dir, "UPDATE feed_providers SET plugin_answer_json = '{'");
    })
    .await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(waiting.contains("what core stored of the plugin"), "{waiting}");
    // The same file uploaded again is no "already installed" now.
    let again = c.upload("example_list", "1.0.0").await;
    assert_eq!(again["already_installed"], false);
    assert!(c.check().await);
    std::fs::remove_dir_all(c.dir.path().join("plugins")).unwrap();
    let c = killed_and_started(c, options(&srv, true)).await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(waiting.contains("isn't there"), "{waiting}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_drive_takes_no_plugin() {
    let srv = server().await;
    let mut opts = options(&srv, true);
    opts.disk_space = |_| Ok((100 << 20, 1 << 40));
    let c = start(opts).await;
    let begin = json!({"password": c.password, "size": 50 << 20});
    let (status, body) = c.send(Method::POST, "/plugin-uploads", begin).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::INSUFFICIENT_STORAGE, &json!("no_room")),
        "{body}"
    );
    assert_eq!(c.files(), (0, 0));
}
