//! Plugins uploaded to a running core over its API: the whole way, and what can go wrong on it.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

#[path = "common/instance.rs"]
mod instance;
#[path = "uploads/lookups.rs"]
mod lookups;

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use instance::{
    Core, answer, changed_offline, killed_and_started, options, program, provider, server, session, sql,
    start, until,
};
use reqwest::header::HeaderName;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PICKET_UI: HeaderName = HeaderName::from_static("x-picket-ui");

#[tokio::test(flavor = "multi_thread")]
async fn upload_use_replace_remove_and_upload_again() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    assert_eq!(c.get("/plugins").await["items"], json!([]));
    let summary = c.upload("example_list", "1.0.0").await;
    assert_eq!(
        (&summary["module"], &summary["version"]),
        (&json!("example_list"), &json!("1.0.0"))
    );
    assert_eq!(
        (&summary["replaces"], &summary["already_installed"]),
        (&Value::Null, &json!(false))
    );
    assert_eq!(summary["name"], "Example list");
    assert_eq!(c.plugin().await["name"], "Example list");
    let modules = c.get("/download-modules").await;
    let name = |id: &str| {
        let mut all = modules.as_array().unwrap().iter();
        all.find(|m| m["id"] == id).unwrap()["name"].clone()
    };
    assert_eq!(
        (name("example_list"), name("http")),
        (json!("Example list"), json!("Web address"))
    );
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
    let body = json!({});
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", body).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("in_use")),
        "{body}"
    );
    let body = json!({"providers": ["list"]});
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("the file to go", async || c.files().0 == 0).await;
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(
        c.plugin().await["waiting"],
        "the plugin \"example_list\" was removed"
    );
    until("the alert that names the plugin", async || {
        let key = "plugin_missing:example_list";
        let alert = c.state.alerts.get_by_key(key).await.unwrap();
        alert.is_some_and(|a| a.title == "Plugin Example list can't run: 1 feed provider waits for it")
    })
    .await;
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
async fn a_removed_plugin_goes_with_its_last_provider() {
    let srv = server().await;
    let c = start(options(&srv)).await;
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
    let body = json!({"providers": ["list"]});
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
    let c = Arc::new(start(options(&srv)).await);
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
    let huge = json!({"size": (200 << 20) + 1});
    let (status, body) = c.send(Method::POST, "/plugin-uploads", huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    // The newest permit counts, and another session doesn't hold it.
    let older = c.permit().await;
    let permit = c.permit().await;
    let (status, _) = c.put(&older, b"a file".to_vec()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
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

/// An uploaded file runs before anybody installs it, so its start is in the journal first, whatever comes of it.
#[tokio::test(flavor = "multi_thread")]
async fn each_start_of_an_uploaded_file_is_in_the_journal() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let journal = async || {
        let page = c.get("/config-changes?entity=plugin_upload").await;
        page["items"].as_array().unwrap().clone()
    };
    // A name that a line or a path could break on is refused before anything is sent.
    let permit = c.permit().await;
    for name in ["a%0Ab", "a%1B%5B2J", "a%2Fb", "", &"a".repeat(256)] {
        let path = format!("/plugin-uploads/{permit}?file_name={name}");
        let request = c.request(Method::PUT, &path);
        let request = request.header("content-type", "application/octet-stream");
        let (status, body) = answer(request.body("a file")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
    }
    assert_eq!(journal().await, Vec::<Value>::new());

    // One that is dropped afterwards, and one that says nothing that Core can read.
    let name = "a\"quoted\" \u{202e}name";
    let file = program("example_list", "1.0.0");
    let path = format!("/plugin-uploads/{permit}");
    let named = format!("{path}?file_name=a%22quoted%22%20%E2%80%AEname");
    let request = c.request(Method::PUT, &named);
    let request = request.header("content-type", "application/octet-stream");
    let (status, body) = answer(request.body(file.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = c.send(Method::DELETE, &path, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let entries = journal().await;
    assert_eq!(entries.len(), 1, "{entries:?}");
    let diff = &entries[0]["diff"];
    assert_eq!(entries[0]["entity_id"], diff["blake3"]);
    assert_eq!(diff["blake3"].as_str().unwrap().len(), 64);
    assert_eq!(
        (&diff["op"], &diff["file"], &diff["size"]),
        (&json!("start"), &json!(name), &json!(file.len()))
    );
    assert!(entries[0]["source_ip"].is_string(), "{entries:?}");
    let permit = c.permit().await;
    let (status, body) = c.put(&permit, program("rubbish", "1")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(journal().await.len(), 2);

    // Without its entry it isn't started, or this one would be refused for what it says, and the upload ends.
    c.state
        .db
        .write(|db| {
            db.execute_batch(
                "CREATE TRIGGER no_journal BEFORE INSERT ON config_changes
                 BEGIN SELECT RAISE(ABORT, 'no journal'); END",
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let permit = c.permit().await;
    let (status, body) = c.put(&permit, program("rubbish", "1")).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let install = format!("/plugin-uploads/{permit}/install");
    let (status, _) = c.send(Method::POST, &install, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((c.files(), journal().await.len()), ((0, 0), 2));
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
    let c = start(options(&srv)).await;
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
    // What it keeps is its own now, so that a save isn't refused for the default that isn't for it.
    let own = c.get("/feed-providers/b/resolved").await["stored"]["config"].clone();
    assert_eq!(own, json!({"strict": true, "part": "old"}));
    let mut renamed = c.get("/feed-providers/b").await;
    renamed["name"] = "The list, renamed".into();
    renamed["config"] = own;
    let (status, body) = c.send(Method::PUT, "/feed-providers/b", renamed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(stored(&c).await, now, "the same source");

    // A restart asks nothing and changes nothing.
    let c = killed_and_started(c, options(&srv)).await;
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
    let c = killed_and_started(c, options(&srv)).await;
    assert_eq!(c.plugin().await["waiting"], Value::Null);
    assert_eq!(stored(&c).await[0].1, r#"{"part":"new"}"#);
}

/// A plugin that crashes at a provider's new default hasn't refused it: the upload ends with that and stores nothing,
/// and the next one brings the default.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_at_a_new_default_isnt_a_refusal() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions", "1.0.0").await;
    let mut body = provider("");
    body["module"] = "versions".into();
    body["config"] = json!({"crash": true});
    body.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let own = async || c.get("/feed-providers/list/resolved").await["stored"]["config"].clone();
    let before = own().await;
    let permit = c.permit().await;
    let (status, body) = c.put(&permit, program("versions", "3.0.0")).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::CONFLICT, &json!("plugin_refuses"))
    );
    let why = body["error"]["message"].as_str().unwrap();
    assert!(
        why.contains("The list") && why.contains("nothing has changed"),
        "{why}"
    );
    assert_eq!(own().await, before);
    c.upload("versions", "2.0.0").await;
    assert_eq!(c.get("/feed-providers/list").await["config"]["part"], "new");
}

/// The session is all that an upload and a removal ask for, so each of their steps does.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_signed_in_console_uploads_and_removes() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("example_list", "1.0.0").await;
    let permit = c.permit().await;
    let (file, install) = (
        format!("/plugin-uploads/{permit}?file_name=example"),
        format!("/plugin-uploads/{permit}/install"),
    );
    let upload = format!("/plugin-uploads/{permit}");
    let steps = [
        (Method::POST, "/plugin-uploads", Some(json!({"size": 1}))),
        (Method::PUT, &*file, None),
        (Method::POST, &*install, Some(json!({}))),
        (Method::DELETE, &*upload, Some(json!({}))),
        (Method::DELETE, "/plugins/example_list", Some(json!({}))),
        (Method::POST, "/plugins/example_list/off", Some(json!({}))),
        (Method::POST, "/plugins/example_list/on/look", Some(json!({}))),
        (Method::POST, "/plugins/example_list/on", Some(json!({}))),
    ];
    let ended = session(&c.state);
    let (status, body) = answer(c.request_as(&ended, Method::DELETE, "/session")).await;
    assert!(status.is_success(), "{status} {body}");
    let refused = async |request: &dyn Fn(Method, &str) -> reqwest::RequestBuilder,
                         wanted: StatusCode,
                         files: (usize, usize)| {
        for (method, path, body) in &steps {
            let request = request(method.clone(), path);
            let request = match body {
                Some(body) => request.json(body),
                None => request
                    .header("content-type", "application/octet-stream")
                    .body("a file"),
            };
            let (status, body) = answer(request).await;
            assert_eq!(status, wanted, "{method} {path}: {body}");
            assert_eq!(c.files(), files, "{method} {path}: nothing staged or removed");
        }
        assert_eq!(c.plugin().await["version"], "1.0.0");
    };
    let nobody = |m, p: &str| c.request_as("", m, p);
    let gone = |m, p: &str| c.request_as(&ended, m, p);
    // Another site that a signed-in browser has open.
    let foreign = |m, p: &str| c.request(m, p).header("origin", "https://other.example");
    let no_console = |m, p: &str| {
        c.request(m, p)
            .headers([(PICKET_UI, "".parse().unwrap())].into_iter().collect())
    };
    refused(&nobody, StatusCode::UNAUTHORIZED, (1, 0)).await;
    refused(&gone, StatusCode::UNAUTHORIZED, (1, 0)).await;
    refused(&foreign, StatusCode::FORBIDDEN, (1, 0)).await;
    refused(&no_console, StatusCode::FORBIDDEN, (1, 0)).await;
    // The permit still counts for the one who got it. What they sent waits for them alone.
    let (status, body) = c.put(&permit, program("example_list", "2.0.0")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    refused(&nobody, StatusCode::UNAUTHORIZED, (1, 1)).await;
    refused(&gone, StatusCode::UNAUTHORIZED, (1, 1)).await;
    refused(&foreign, StatusCode::FORBIDDEN, (1, 1)).await;
    refused(&no_console, StatusCode::FORBIDDEN, (1, 1)).await;
    let (status, body) = c.send(Method::POST, &install, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// The sending takes its time. A file whose session ended meanwhile isn't started.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_whose_session_ends_while_it_is_sent_never_runs() {
    let srv = server().await;
    let mut c = start(options(&srv)).await;
    let (permit, file) = (c.permit().await, program("example_list", "1.0.0"));
    let head = format!(
        "PUT /api/ui/v1/plugin-uploads/{permit}?file_name=example HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Cookie: picket-session={}\r\nX-Picket-UI: 1\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        c.session,
        file.len()
    );
    let mut sending = std::net::TcpStream::connect(("127.0.0.1", c.info.web.admin.port())).unwrap();
    sending.write_all(head.as_bytes()).unwrap();
    sending.write_all(&file[..1000]).unwrap();
    until("the file to arrive", async || c.files() == (0, 1)).await;
    let (status, body) = answer(c.request(Method::DELETE, "/session")).await;
    assert!(status.is_success(), "{status} {body}");
    let answered = tokio::task::spawn_blocking(move || {
        sending.write_all(&file[1000..]).unwrap();
        let mut answered = String::new();
        sending.read_to_string(&mut answered).unwrap();
        answered
    });
    let answered = answered.await.unwrap();
    assert!(answered.starts_with("HTTP/1.1 404"), "{answered}");
    assert_eq!(c.files(), (0, 0));
    c.session = session(&c.state);
    let journal = c.get("/config-changes?entity=plugin_upload").await;
    assert_eq!(journal["items"], json!([]));
}

/// A permit ends with the session, the password and the time: what was uploaded can't be installed then.
#[tokio::test(flavor = "multi_thread")]
async fn a_permit_ends_with_the_password_and_the_time() {
    let srv = server().await;
    let time = picket_core::clock::ManualTime::new();
    let mut opts = options(&srv);
    opts.time = Some(time.clone());
    let mut c = start(opts).await;
    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    let change = json!({"current": c.password, "new": "another password for the test"});
    let (status, body) = c.send(Method::POST, "/account/password", change).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let install = format!("/plugin-uploads/{permit}/install");
    assert_eq!(
        c.send(Method::POST, &install, json!({})).await.0,
        StatusCode::UNAUTHORIZED
    );
    c.password = "another password for the test".into();
    c.session = session(&c.state);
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
    let c = start(options(&srv)).await;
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
    let c = changed_offline(c, options(&srv), |dir| {
        std::fs::write(dir.join("staging/plugin-left"), "half").unwrap();
        std::fs::write(dir.join("plugins/0123"), program("example_list", "2.0.0")).unwrap();
    })
    .await;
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
    let log = c.log_of("example_list").await;
    assert!(
        log.contains("a call failed: the plugin's file is damaged"),
        "{log}"
    );
    let again = c.upload("example_list", "1.0.0").await;
    assert_eq!(again["already_installed"], false);
    assert!(c.check().await);
    // After a start the provider waits.
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "damaged").unwrap();
    let c = killed_and_started(c, options(&srv)).await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(
        waiting.contains("damaged") && waiting.contains("version 1.0.0, example"),
        "{waiting}"
    );
    let c = changed_offline(c, options(&srv), |dir| {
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
    let c = killed_and_started(c, options(&srv)).await;
    let waiting = c.plugin().await["waiting"].as_str().unwrap().to_owned();
    assert!(waiting.contains("isn't there"), "{waiting}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_drive_takes_no_plugin() {
    let srv = server().await;
    let mut opts = options(&srv);
    opts.disk_space = |_| Ok((100 << 20, 1 << 40));
    let c = start(opts).await;
    let begin = json!({"size": 50 << 20});
    let (status, body) = c.send(Method::POST, "/plugin-uploads", begin).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (StatusCode::INSUFFICIENT_STORAGE, &json!("no_room")),
        "{body}"
    );
    assert_eq!(c.files(), (0, 0));
}

/// What a plugin uses is in Core's samples: of its short runs too, in one series however often it is replaced, and
/// not before it is installed.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_plugin_uses_is_sampled() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    let base = picket_core::metrics::resources::CpuBase::default();
    // Core's own sampler takes some of it, so all samples count.
    let sampled = async || {
        picket_core::metrics::resources::write(&c.state, &base).await;
        let read = c.state.metrics_db.write(|db| {
            let sql = "SELECT count(DISTINCT s.id), coalesce(max(p.value), 0), count(*)
                       FROM points p JOIN series s ON s.id = p.series_id
                       WHERE s.name = 'plugin_mem' AND s.labels_json = '{\"module\":\"example_list\"}'";
            Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?, r.get::<_, i64>(2)?))
            })?)
        });
        read.await.unwrap()
    };
    let permit = c.permit().await;
    let (status, _) = c.put(&permit, program("example_list", "1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sampled().await, (0, 0.0, 0), "only uploaded");

    c.upload("example_list", "1.0.0").await;
    let (series, memory, _) = sampled().await;
    assert_eq!((series, memory), (1, 0.0), "it hasn't run yet");
    let list = provider("https://lists.example/open");
    let (status, body) = c.send(Method::POST, "/feed-providers", list).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(c.checked_after(&Value::Null).await);
    let (_, memory, _) = sampled().await;
    assert!(memory > 100_000.0, "{memory}");
    c.upload("example_list", "2.0.0").await;
    let (series, ..) = sampled().await;
    assert_eq!(series, 1);

    // Its provider waits for it from now on.
    let removed = json!({"providers": ["list"]});
    let (status, body) = c.send(Method::DELETE, "/plugins/example_list", removed).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    until("its values to leave the export", async || {
        let all = c.state.metrics.counters.gauges();
        !all.iter().any(|((name, _), _)| name == "plugin_mem")
    })
    .await;
    let (.., points) = sampled().await;
    let (.., later) = sampled().await;
    assert_eq!(points, later, "no further samples");
}

/// A build that is refused at its installation was asked about the providers once more. That isn't the use of the
/// plugin that stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_build_counts_nowhere() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    c.upload("versions", "1.0.0").await;
    let permit = c.permit().await;
    let (status, body) = c.put(&permit, program("versions", "4.0.0")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Somebody adds a provider that the new build doesn't take.
    let mut strict = provider("");
    strict["module"] = "versions".into();
    strict["config"] = json!({"strict": true});
    strict["enabled"] = false.into();
    strict.as_object_mut().unwrap().remove("files");
    let (status, body) = c.send(Method::POST, "/feed-providers", strict).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let programs = &c.state.plugins.programs;
    programs.take_used(&[]);
    let install = format!("/plugin-uploads/{permit}/install");
    let (status, body) = c.send(Method::POST, &install, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(programs.take_used(&[]), []);
}

/// Whoever installs an upload was told whether it runs then. Somebody can have changed that meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_runs_or_stays_off_as_somebody_was_told() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    for name in ["example_list", "faulty_lookup"] {
        let plugin = format!("/plugins/{name}");
        let off = format!("{plugin}/off");
        let looked_at = async |stays_off: bool| {
            let permit = c.permit().await;
            let (status, summary) = c.put(&permit, program(name, "2.0.0")).await;
            assert_eq!(status, StatusCode::OK, "{summary}");
            assert_eq!(summary["stays_off"], stays_off);
            format!("/plugin-uploads/{permit}/install")
        };
        let refused = async |install: &str| {
            let (status, body) = c.send(Method::POST, install, json!({})).await;
            assert_eq!(
                (status, &body["error"]["code"]),
                (StatusCode::CONFLICT, &json!("plugin_changed")),
                "{body}"
            );
        };
        c.upload(name, "1.0.0").await;
        let install = looked_at(false).await;
        let (status, body) = c.send(Method::POST, &off, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        refused(&install).await;
        let now = c.plugin().await;
        assert_eq!((&now["version"], &now["off"]), (&json!("1.0.0"), &json!(true)));

        let install = looked_at(true).await;
        let (status, body) = c.send(Method::DELETE, &plugin, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        refused(&install).await;
        assert_eq!(c.plugin().await, Value::Null);
        until("the files to go", async || c.files() == (0, 0)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_release_is_older_than_its_release() {
    let srv = server().await;
    let c = start(options(&srv)).await;
    for name in ["example_list", "faulty_lookup"] {
        assert_eq!(c.upload(name, "1.2.3-rc.1").await["older"], false, "{name}");
        assert_eq!(c.upload(name, "1.2.3").await["older"], false, "{name}");
        assert_eq!(c.upload(name, "1.2.3-rc.1").await["older"], true, "{name}");
    }
}
