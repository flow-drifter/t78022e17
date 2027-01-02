//! Feeds of a MISP server stay with their events (`providers/download/misp/README.md`, "Renamed
//! events") when the provider is edited, and while its check looks at new files.

use std::sync::{Arc, Mutex};

use crate::common;

use common::feeds::{check_provider, ui, wait_until};
use common::{Core, client, start_core_with};
use picket_provider_sdk::testkit::{Reply, Seen, TestServer, tar};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const A: &str = "aaaaaaaa-9f80-4e2f-9f2a-1c0d2b3a4f01";
const B: &str = "bbbbbbbb-9f80-4e2f-9f2a-1c0d2b3a4f01";
const C: &str = "cccccccc-9f80-4e2f-9f2a-1c0d2b3a4f01";

#[derive(Default)]
struct Server {
    /// `(uuid, title)`, the lowest id first.
    events: Vec<(&'static str, &'static str)>,
    /// Holds the answers to the index back.
    hold: Option<CancellationToken>,
}

type Events = Arc<Mutex<Server>>;

/// A MISP server, and a core with a provider of all its events.
async fn setup(events: &[(&'static str, &'static str)], feed: Value) -> (TestServer, Events, Core) {
    let server = Arc::new(Mutex::new(Server {
        events: events.to_vec(),
        hold: None,
    }));
    let served = server.clone();
    let srv = TestServer::start(&["misp.example"], move |s: &Seen| {
        let server = served.lock().unwrap();
        if let Some(uuid) = s.path.strip_prefix("/events/view/") {
            let value = format!("{}.example", &uuid[..1]);
            let doc = json!({"Event": {"uuid": uuid, "timestamp": 1_700_000_000, "Attribute": [
                {"type": "hostname", "to_ids": true, "value": value, "timestamp": 1_700_000_000}
            ]}});
            return Reply::ok(doc.to_string());
        }
        if s.path != "/events/index" {
            return Reply::status(404);
        }
        let index = server.events.iter().enumerate();
        let index: Vec<Value> = index
            .map(|(id, (uuid, info))| {
                json!({"id": id, "uuid": uuid, "info": info, "timestamp": 1_700_000_000, "published": true})
            })
            .collect();
        let reply = Reply::ok(Value::Array(index).to_string());
        match &server.hold {
            Some(release) => reply.held(release),
            None => reply,
        }
    })
    .await;
    let c = core(&srv).await;
    add(
        &c,
        json!({"id": "misp", "name": "MISP", "module": "misp",
            "config": {"url": "https://misp.example"}, "files": [feed]}),
    )
    .await;
    (srv, server, c)
}

async fn core(srv: &TestServer) -> Core {
    start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(srv),
            ..Default::default()
        },
    )
    .await
}

async fn add(c: &Core, provider: Value) {
    let r = ui(c, Method::POST, "/feed-providers").json(&provider);
    let r = r.send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
}

async fn edit(c: &Core, id: &str, f: impl FnOnce(&mut Value)) {
    let path = format!("/feed-providers/{id}");
    let r = client()
        .get(common::feeds::url(c, &path))
        .header("cookie", c.cookie());
    let mut p: Value = r.send().await.unwrap().json().await.unwrap();
    f(&mut p);
    let r = ui(c, Method::PUT, &path).json(&p).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
}

/// The provider's stored state.
async fn state(c: &Core, id: &str) -> Value {
    let id = id.to_owned();
    let read = move |db: &rusqlite::Connection| {
        let sql = "SELECT state_json FROM feed_provider_state WHERE provider_id = ?1";
        Ok::<_, anyhow::Error>(db.query_row(sql, [id], |r| r.get::<_, Option<String>>(0))?)
    };
    let state = c.state.db.read(read).await.unwrap();
    state.map_or(Value::Null, |s| serde_json::from_str(&s).unwrap())
}

/// The first letter of the event that each file's feed has read, `-` if it has read none since the
/// provider's source changed last.
async fn feeds(c: &Core) -> Vec<(String, String)> {
    let read = |db: &rusqlite::Connection| {
        let mut st = db.prepare(
            "SELECT f.file, coalesce(substr(json_extract(s.last_json, '$.state.uuid'), 1, 1), '-')
             FROM feeds f LEFT JOIN feed_state s ON s.feed_id = f.id WHERE f.provider_id = 'misp' ORDER BY f.file",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    };
    c.state.db.read(read).await.unwrap()
}

async fn wait_for(c: &Core, wanted: &[(&str, &str)]) {
    let wanted: Vec<_> = wanted
        .iter()
        .map(|(f, e)| ((*f).to_owned(), (*e).to_owned()))
        .collect();
    wait_until(&format!("the feeds {wanted:?}"), || async {
        feeds(c).await == wanted && idle(c)
    })
    .await;
}

/// No check runs, and no feed's run is staged or stored.
fn idle(c: &Core) -> bool {
    let feeds = c.state.feeds.provider_feeds("misp");
    !c.state.feeds.is_checking("misp") && !feeds.iter().any(|f| c.state.feeds.is_busy(&f.id))
}

/// The events a check has read, by their first letters.
fn read(srv: &TestServer) -> String {
    let seen = srv.seen();
    let uuids = seen.iter().filter_map(|s| s.path.strip_prefix("/events/view/"));
    let mut read: Vec<&str> = uuids.map(|u| &u[..1]).collect();
    read.sort_unstable();
    read.concat()
}

fn plain() -> Value {
    json!({"match": "*", "feed": {"format": "plain"}})
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_the_provider_keeps_feeds_with_renamed_events() {
    let (srv, server, c) = setup(&[(A, "one"), (B, "two")], plain()).await;
    wait_for(&c, &[("one", "a"), ("two", "b")]).await;

    // No check sees the new titles before the edit.
    server.lock().unwrap().events = vec![(A, "two"), (B, "new"), (C, "one")];
    srv.clear();
    edit(&c, "misp", |p| p["config"]["to_ids_only"] = json!(false)).await;
    let c_name = format!("one [{C}]");
    let all = [("one", "a"), (c_name.as_str(), "c"), ("two", "b")];
    wait_for(&c, &all).await;
    assert_eq!(read(&srv), "abc", "the edit has every event read again");

    // Its proxy: the route, not the settings.
    let proxy = json!({"id": "off", "name": "Off", "address": "127.0.0.1:1"});
    let r = ui(&c, Method::POST, "/proxies")
        .json(&proxy)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let followed = state(&c, "misp").await;
    assert_eq!(followed, json!({"followed": {"one": A, &c_name: C, "two": B}}));
    edit(&c, "misp", |p| {
        p["proxy"] = json!("off");
        p["enabled"] = json!(false);
    })
    .await;
    assert_eq!(state(&c, "misp").await["followed"], followed["followed"]);
    let none = [("one", "-"), (c_name.as_str(), "-"), ("two", "-")];
    wait_for(&c, &none).await;
    // The settings of the proxy itself.
    let proxy = json!({"id": "off", "name": "Off", "address": "127.0.0.1:2"});
    let r = ui(&c, Method::PUT, "/proxies/off")
        .json(&proxy)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(state(&c, "misp").await["followed"], followed["followed"]);

    // Another server's events are others.
    edit(&c, "misp", |p| {
        p["config"]["url"] = json!("https://misp.example/other")
    })
    .await;
    assert_eq!(state(&c, "misp").await, Value::Null);
}

/// The state of a module that has validators in it goes with any edit, as the next check is a full one.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_clears_the_state_of_other_modules() {
    let body = tar(&[(b"new.txt", 0, b"||a.example^\n")]);
    let srv = TestServer::start(&["lists.example"], move |_| {
        Reply::ok(body.clone()).header("etag", "\"v1\"")
    })
    .await;
    let c = core(&srv).await;
    add(
        &c,
        json!({"id": "parts", "name": "Parts", "module": "http",
            "config": {"url": "https://lists.example/data", "archive": "tar"}}),
    )
    .await;
    check_provider(&c, "parts").await;
    wait_until("the archive's state", || async {
        state(&c, "parts").await["archive"]["etag"] == "\"v1\"" && !c.state.feeds.is_checking("parts")
    })
    .await;
    edit(&c, "parts", |p| {
        p["config"]["headers"] = json!({"User-Agent": "lists/1"});
        p["enabled"] = json!(false);
    })
    .await;
    assert_eq!(state(&c, "parts").await, Value::Null);
}

/// What a check found that an edit overtook isn't stored: not over the state that the edit kept either.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_an_edit_overtakes_leaves_the_kept_state() {
    let (srv, server, c) = setup(&[(A, "one")], plain()).await;
    wait_for(&c, &[("one", "a")]).await;
    let release = CancellationToken::new();
    {
        let mut server = server.lock().unwrap();
        server.events = vec![(A, "new"), (B, "two")];
        server.hold = Some(release.clone());
    }
    srv.clear();
    check_provider(&c, "misp").await;
    wait_until("the check to ask for the index", || async {
        !srv.seen().is_empty()
    })
    .await;
    edit(&c, "misp", |p| {
        p["config"]["to_ids_only"] = json!(false);
        p["enabled"] = json!(false);
    })
    .await;
    let kept = state(&c, "misp").await;
    assert_eq!(kept["followed"], json!({"one": A}));
    release.cancel();
    wait_until("the check to end", || async { idle(&c) }).await;
    assert_eq!(state(&c, "misp").await, kept);
    assert_eq!(feeds(&c).await, [("one".to_owned(), "-".to_owned())]);
}

/// A new file is read for its format under the name that the same check listed, also when the state from
/// before the check doesn't know the feeds, as after an update from a release that kept none.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_file_is_probed_by_the_name_its_check_listed() {
    let (_srv, server, c) = setup(&[(A, "one")], json!({"match": "*"})).await;
    wait_for(&c, &[("one", "a")]).await;
    // Off, so that nothing else writes the state.
    edit(&c, "misp", |p| p["enabled"] = json!(false)).await;
    common::feeds::config_seen(&c).await;
    let forget = "UPDATE feed_provider_state SET state_json = '{}' WHERE provider_id = 'misp'";
    c.state
        .db
        .write(|db| Ok::<_, anyhow::Error>(db.execute_batch(forget)?))
        .await
        .unwrap();
    server.lock().unwrap().events = vec![(A, "new"), (C, "one")];
    edit(&c, "misp", |p| p["enabled"] = json!(true)).await;
    check_provider(&c, "misp").await;
    wait_for(&c, &[("one", "a"), (&format!("one [{C}]"), "c")]).await;
}

/// An update from a release that kept the events only with the feeds, and edits of the provider, which was off. The
/// one check before them didn't see every feed. Another event has the first one's title by then: each feed stays
/// with its event.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_right_after_an_update_keeps_each_feeds_event() {
    let (srv, server, c) = setup(&[(A, "one"), (B, "two")], plain()).await;
    wait_for(&c, &[("one", "a"), ("two", "b")]).await;
    edit(&c, "misp", |p| p["enabled"] = json!(false)).await;
    common::feeds::config_seen(&c).await;
    let seen = json!({"followed": {"two": B}}).to_string();
    c.state
        .db
        .write(move |db| {
            let forget = "UPDATE feed_provider_state SET state_json = ?1 WHERE provider_id = 'misp'";
            Ok::<_, anyhow::Error>(db.execute(forget, [seen])?)
        })
        .await
        .unwrap();
    server.lock().unwrap().events = vec![(A, "two"), (B, "new"), (C, "one")];
    // Twice: the second edit finds the feeds' states gone.
    edit(&c, "misp", |p| p["config"]["to_ids_only"] = json!(false)).await;
    edit(&c, "misp", |p| p["config"]["published_only"] = json!(true)).await;
    wait_for(&c, &[("one", "-"), ("two", "-")]).await;
    srv.clear();
    edit(&c, "misp", |p| p["enabled"] = json!(true)).await;
    let c_name = format!("one [{C}]");
    wait_for(&c, &[("one", "a"), (c_name.as_str(), "c"), ("two", "b")]).await;
    assert_eq!(read(&srv), "abc", "each is read again");
    let followed = json!({"followed": {"one": A, &c_name: C, "two": B}});
    assert_eq!(state(&c, "misp").await, followed);
}
