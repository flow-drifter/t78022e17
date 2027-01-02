//! Feed export and import (build-and-test.md §5 "Feed export and import", feeds.md §4, api.md
//! §7): both export forms of each format imported as a new manual feed with the same settings,
//! open entries and first-seen dates; merging and replacing a manual feed; merging into an
//! `aggregate` provider feed (an import run); the refusals.

use crate::common;
use crate::common::FileSave;

use common::feeds::{create_feed, ui, update_feed, wait_until};
use common::{Core, client, hold_writer};
use jiff::Timestamp;
use picket_core::config::model::FeedFormat;
use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const HOST: &str = "lists.example";

async fn core_with(srv: Option<&TestServer>) -> Core {
    common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv
                .map(picket_download::testkit::http_options)
                .unwrap_or_default(),
            ..Default::default()
        },
    )
    .await
}

/// An export whose client stops reading gives up its slot after the download bound, and then fails
/// rather than ending as if it were whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_export_gives_up_its_slot_and_fails() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "src", "name": "Long list", "format": "plain"})).await;
    // Well past the 64 KiB chunks and the queue a response could hide in.
    let pad = "x".repeat(60);
    let text: String = (0..20_000).map(|n| format!("{pad}.n{n}.example\n")).collect();
    save(&c, "src", &text).await;
    runs_done(&c, "src", 1).await;
    c.state
        .recovery
        .set_stream_idle(std::time::Duration::from_secs(1));
    let slow = common::stalling_client();
    // Take every slot.
    let mut stalled = Vec::new();
    for _ in 0..picket_core::feeds::manual::MAX_UPLOADS {
        let r = slow
            .get(common::feeds::url(&c, "/feeds/src/export?as=file"))
            .header("cookie", c.cookie())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        stalled.push(r);
    }
    wait_until("a free export slot", || async {
        get(&c, "/feeds/src/export").await.status() == StatusCode::OK
    })
    .await;
    // One of them gave its slot up, and says so.
    let ended = futures_util::future::join_all(stalled.into_iter().map(reqwest::Response::bytes)).await;
    assert!(ended.iter().any(Result::is_err));
}

/// More stalled file views than core has blocking threads (512): those past the limit are told to
/// come back, and the rest of the API still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_file_views_leave_core_answering() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "src", "name": "Long list", "format": "plain"})).await;
    // Well past the 64 KiB chunks and the queue a response could hide in.
    let pad = "x".repeat(60);
    let text: String = (0..20_000).map(|n| format!("{pad}.n{n}.example\n")).collect();
    save(&c, "src", &text).await;
    let url = common::feeds::url(&c, "/feeds/src/file");
    let held = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let mut held = Vec::new();
        // As many on each connection as it may have at once.
        for _ in 0..20 {
            let slow = common::stalling_client();
            let all = (0..32).map(|_| slow.get(&url).header("cookie", c.cookie()).send());
            held.extend(futures_util::future::try_join_all(all).await.unwrap());
        }
        held
    })
    .await
    .expect("every request is answered");
    let (viewed, refused): (Vec<_>, Vec<_>) = held.iter().partition(|r| r.status() == StatusCode::OK);
    assert!(viewed.len() >= picket_core::feeds::FILE_VIEWS);
    assert!(!refused.is_empty());
    for r in refused {
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r.headers().contains_key("retry-after"));
    }
    assert_eq!(get(&c, "/feeds").await.status(), StatusCode::OK);
}

async fn get(c: &Core, path: &str) -> reqwest::Response {
    client()
        .get(common::feeds::url(c, path))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap()
}

async fn get_json(c: &Core, path: &str) -> Value {
    let r = get(c, path).await;
    assert_eq!(r.status(), StatusCode::OK, "{path}");
    r.json().await.unwrap()
}

async fn runs(c: &Core, feed: &str) -> i64 {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                [f],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// (rule_type, raw, first_seen_at) of each open entry, sorted.
fn entries(c: &Core, feed: &str) -> Vec<(String, String, String)> {
    let mut v: Vec<(String, String, String)> = common::feeds::stored(c, feed)
        .into_iter()
        .filter(|r| r.is_open())
        .map(|r| (r.rule_type, r.raw, r.first_seen_at))
        .collect();
    v.sort();
    v
}

/// Waits until `feed` has `n` runs and is free.
async fn runs_done(c: &Core, feed: &str, n: i64) {
    wait_until("the runs", || async {
        runs(c, feed).await >= n && !c.state.feeds.is_busy(feed)
    })
    .await;
}

async fn save(c: &Core, feed: &str, content: &str) {
    let info = get(c, &format!("/feeds/{feed}/file")).await;
    let base = if info.status() == StatusCode::OK {
        Some(
            info.json::<Value>().await.unwrap()["version"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    } else {
        None
    };
    let r = ui(c, Method::PUT, &format!("/feeds/{feed}/file"))
        .base_version(&base)
        .header("content-type", "text/plain")
        .body(content.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

/// Imports `body` as the UI sends it: a feed export as JSON, anything else as a file.
async fn import(c: &Core, path: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let json = picket_core::feeds::body::looks_like_export(&body);
    import_as(
        c,
        path,
        if json { "application/json" } else { "text/plain" },
        body,
    )
    .await
}

/// The answer to a merge of `body` into provider feed `feed` that is admitted as things are,
/// `change` (one write to core.db) committed before the import's own. `change` is queued first, on
/// a held writer, which is let go once the import is compressing its file: it does that only after
/// its admission, and before it queues its write. The writer's queue wouldn't tell: core's own
/// writes are in it too.
async fn import_across(
    c: &Core,
    feed: &str,
    body: Vec<u8>,
    change: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<usize> + Send + 'static,
) -> (StatusCode, Value) {
    let (go, held) = hold_writer(c).await;
    let change = c.state.db.write(move |db| Ok::<_, anyhow::Error>(change(db)?));
    let path = format!("/feeds/{feed}/import?mode=merge");
    let staged = format!("feed-{feed}-");
    let admitted = async {
        wait_until("the import compressing its file", || async {
            std::fs::read_dir(c.state.data_dir.join("staging")).is_ok_and(|d| {
                d.filter_map(Result::ok).any(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with(&staged) && name.ends_with(".gz")
                })
            })
        })
        .await;
        go.send(()).unwrap();
    };
    let (changed, answer, (), ()) = tokio::join!(biased; change, import(c, &path, body), admitted, held);
    assert_eq!(changed.unwrap(), 1);
    answer
}

async fn import_as(c: &Core, path: &str, content_type: &str, body: Vec<u8>) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, path)
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

/// `SELECT count(*)` of `sql` with one parameter.
async fn count(c: &Core, sql: &'static str, arg: &str) -> i64 {
    let a = arg.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(sql, [a], |r| r.get(0))?))
        .await
        .unwrap()
}

/// #136: an import into a new manual feed stores its file only into the feed it created. The
/// feed's source generation is read in the transaction that creates it, so a deletion (`404`),
/// or a deletion and re-creation with its id (`409`), after the feed was created and before its
/// file is stored refuses the import: the feed created again gets no file, and the import's file
/// is never registered.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_feeds_import_stores_only_into_the_feed_it_created() {
    let c = core_with(None).await;
    let text = b"a.example\n".to_vec();
    let b3 = blake3::hash(&text).to_hex().to_string();
    for again in [false, true] {
        let id = if again { "made-again" } else { "made-gone" };
        // The import creates its feed, then waits to store the file, as behind another save.
        let saves = c.state.feeds.save_lock(id).lock_owned().await;
        let path = format!("/feeds/import?id={id}&format=plain");
        let write = import(&c, &path, text.clone());
        let race = async {
            wait_until("the feed created", || async { c.state.feeds.def(id).is_some() }).await;
            let r = ui(&c, Method::DELETE, &format!("/feeds/{id}"))
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "{id}: {}", r.text().await.unwrap());
            if again {
                create_feed(
                    &c,
                    json!({"id": id, "name": "Again", "provider": "manual", "format": "plain"}),
                )
                .await;
            }
            drop(saves);
        };
        let ((st, v), ()) = tokio::join!(write, race);
        let want = if again {
            StatusCode::CONFLICT
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(st, want, "{id}: {v}");
        assert_eq!(
            count(&c, "SELECT count(*) FROM manual_files WHERE feed_id = ?1", id).await,
            0,
            "{id}"
        );
        assert_eq!(
            count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &b3).await,
            0,
            "{id}: the import's file is never registered"
        );
        if again {
            assert_eq!(
                get(&c, &format!("/feeds/{id}/file")).await.status(),
                StatusCode::NOT_FOUND,
                "the feed created again has no file"
            );
        }
    }
}

/// An import into a new manual feed whose client goes away once its feed is created still stores
/// its file: no empty feed is left behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_feeds_import_is_finished_without_its_client() {
    use picket_core::feeds::transfer::{self, ImportBody, QuerySettings, Target};
    let c = core_with(None).await;
    let id = "left";
    // The import creates its feed, then waits to store the file, as behind another save.
    let saves = c.state.feeds.save_lock(id).lock_owned().await;
    let state = c.state.clone();
    let request = tokio::spawn(async move {
        let target = Target::NewManual {
            id: Some(id.into()),
            name: None,
            settings: QuerySettings {
                format: Some(FeedFormat::Plain),
                ..Default::default()
            },
        };
        let body = axum::body::Body::from("a.example\n");
        let actor = picket_core::config::Actor::ui(None);
        transfer::import(&state, target, ImportBody::File, body, None, actor).await
    });
    wait_until("the feed created", || async { c.state.feeds.def(id).is_some() }).await;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    drop(saves);
    runs_done(&c, id, 1).await;
    let file = get_json(&c, &format!("/feeds/{id}/file")).await;
    assert_eq!(file["content"], "a.example\n");
}

/// #136: an import into a new manual feed stores its file only while the feed it created reads
/// files as created: an edit of its format after it was created and before its file is stored
/// refuses the import (`409`), storing nothing; a rename meanwhile is fine.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_feeds_import_stores_only_while_its_feed_reads_it() {
    let c = core_with(None).await;
    let text = b"a.example\n".to_vec();
    let b3 = blake3::hash(&text).to_hex().to_string();
    for edit in ["hosts", "plain"] {
        let ok = edit == "plain";
        let id = format!("made-{edit}");
        // The import creates its feed, then waits to store the file, as behind another save.
        let saves = c.state.feeds.save_lock(&id).lock_owned().await;
        let path = format!("/feeds/import?id={id}&format=plain");
        let write = import(&c, &path, text.clone());
        let race = async {
            wait_until("the feed created", || async { c.state.feeds.def(&id).is_some() }).await;
            update_feed(
                &c,
                &id,
                json!({"name": "Edited", "provider": "manual", "format": edit}),
            )
            .await;
            drop(saves);
        };
        let ((st, v), ()) = tokio::join!(write, race);
        if ok {
            assert_eq!(st, StatusCode::CREATED, "{id}: {v}");
            assert_eq!(
                get_json(&c, &format!("/feeds/{id}/file")).await["content"],
                "a.example\n"
            );
        } else {
            assert_eq!(
                (st, &v["error"]["code"]),
                (StatusCode::CONFLICT, &json!("conflict")),
                "{id}: {v}"
            );
            assert_eq!(
                count(&c, "SELECT count(*) FROM manual_files WHERE feed_id = ?1", &id).await,
                0,
                "{id}"
            );
            assert_eq!(
                count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &b3).await,
                0,
                "{id}: the import's file is never registered"
            );
        }
    }
}

/// #136: a write into an existing manual feed is checked against the feed it is stored into:
/// the definition it is checked against and the source generation it is stored under come from
/// one read, while the runtime still holds the feed as it was (here deleted and created again in
/// core.db without a reload). In another format it refuses an import of the old format and an
/// append to its MISP list (`422`), and gets no file; a save to it (in the same format) is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_checked_against_the_feed_it_is_stored_into() {
    let c = core_with(None).await;
    let export = br#"{"picket_feed_export": 1, "feed": {"id": "e", "format": "plain"}, "entries": [{"raw": "a.example"}]}"#;
    for (id, format) in [("imp", "hosts"), ("app", "misp-warninglist"), ("save", "plain")] {
        create_feed(
            &c,
            json!({"id": id, "name": "Old", "provider": "manual", "format": "plain"}),
        )
        .await;
        // The config watcher reloads the runtime after the creation's commit: let it finish, or it
        // could load the edit below.
        let generation = *c.state.config.subscribe().borrow();
        wait_until("the creation's reload", || async {
            c.state.feeds.config_seen().get() >= generation
        })
        .await;
        c.state
            .db
            .write(move |db| {
                db.execute(
                    "UPDATE feeds SET name = 'New', format = ?2 WHERE id = ?1",
                    [id, format],
                )?;
                Ok::<_, anyhow::Error>(picket_core::feeds::store::new_source_gen(db, id)?)
            })
            .await
            .unwrap();
        assert_eq!(
            c.state.feeds.def(id).map(|d| d.format),
            Some(FeedFormat::Plain),
            "{id}: the runtime still holds the deleted feed"
        );
        let saved = format == "plain";
        let (st, v) = if format == "hosts" {
            import(&c, &format!("/feeds/{id}/import?mode=merge"), export.to_vec()).await
        } else {
            let r = if saved {
                ui(&c, Method::PUT, &format!("/feeds/{id}/file"))
                    .header("content-type", "text/plain")
                    .body("x.example\n")
            } else {
                ui(&c, Method::POST, &format!("/feeds/{id}/file/lines"))
                    .json(&json!({"lines": ["x.example"]}))
            }
            .send()
            .await
            .unwrap();
            (r.status(), r.json().await.unwrap_or(Value::Null))
        };
        let want = if saved {
            StatusCode::OK
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        assert_eq!(st, want, "{id}: {v}");
        assert_eq!(
            count(&c, "SELECT count(*) FROM manual_files WHERE feed_id = ?1", id).await,
            i64::from(saved),
            "{id}: only the save gives the feed created again a file"
        );
        // Any edit reloads the runtime.
        create_feed(
            &c,
            json!({"id": format!("after-{id}"), "name": "After", "provider": "manual", "format": "plain"}),
        )
        .await;
        wait_until("the runtime to load the feed created again", || async {
            c.state.feeds.def(id).is_some_and(|d| d.name == "New")
        })
        .await;
        if saved {
            assert_eq!(
                get_json(&c, &format!("/feeds/{id}/file")).await["content"],
                "x.example\n"
            );
        }
    }
}

fn day(s: &str) -> String {
    format!("{s}T00:00:00.000000Z")
}

/// An `adblock` manual feed (browser rules kept, dates set by directives): its JSON export and
/// its file export each imported as a new manual feed give the same open entries and dates, its
/// settings, every rule type `replace`; a file export's header restores category.
#[tokio::test(flavor = "multi_thread")]
async fn adblock_round_trips_through_both_exports() {
    let c = core_with(None).await;
    create_feed(
        &c,
        json!({"id": "src", "name": "Source list", "format": "adblock", "category": "security",
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "browser": {"mode": "replace"}}}),
    )
    .await;
    save(
        &c,
        "src",
        "! a list\n! picket-first-seen: 2021-06-01\n||old.example^\n||old2.example^\n! picket-first-seen: 2023-02-14T09:30:00Z\n||phish.example^\n! picket-first-seen: none\n||new.example^\nexample.org##.ad\n",
    )
    .await;
    runs_done(&c, "src", 1).await;
    let src = entries(&c, "src");
    assert_eq!(src.len(), 5, "{src:?}");
    assert!(
        src.iter()
            .any(|e| e.1 == "||old.example^" && e.2 == day("2021-06-01"))
    );
    assert!(src.iter().any(|e| e.0 == "browser"));
    // The JSON export: settings, then entries as stored.
    let r = get(&c, "/feeds/src/export").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"Source list.json\"; filename*=UTF-8''Source%20list.json"
    );
    let export = r.bytes().await.unwrap().to_vec();
    let doc: Value = serde_json::from_slice(&export).unwrap();
    assert_eq!(doc["picket_feed_export"], 1);
    assert_eq!(doc["feed"]["id"], "src");
    assert_eq!(doc["feed"]["category"], "security");
    assert_eq!(doc["entries"].as_array().unwrap().len(), 5);
    let first_key = std::str::from_utf8(&export)
        .unwrap()
        .find("\"picket_feed_export\"")
        .unwrap();
    assert!(first_key < std::str::from_utf8(&export).unwrap().find("\"entries\"").unwrap());
    let (st, v) = import(&c, "/feeds/import?id=copy", export.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "copy", 1).await;
    let copy = entries(&c, "copy");
    assert_eq!(copy, src, "the same open entries and first-seen dates");
    let f = get_json(&c, "/feeds/copy").await;
    assert_eq!(
        (f["name"].as_str(), f["category"].as_str()),
        (Some("Source list"), Some("security"))
    );
    assert_eq!(f["provider"], Value::Null);
    for t in ["dns", "ip", "browser"] {
        assert_eq!(f["modes"][t]["mode"], "replace", "{t}");
    }
    // A taken id: 409, nothing changed.
    let (st, _) = import(&c, "/feeds/import?id=copy", export.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // The file export: a header, a directive per run of equal dates, `none` at the end.
    let r = get(&c, "/feeds/src/export?as=file").await;
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"Source list.txt\"; filename*=UTF-8''Source%20list.txt"
    );
    let text = r.text().await.unwrap();
    assert!(text.starts_with("! picket-feed-export: 1\n"), "{text}");
    assert!(text.contains("! feed: src\n"), "{text}");
    assert!(text.contains("! category: security\n"), "{text}");
    assert!(text.trim_end().ends_with("! picket-first-seen: none"), "{text}");
    let (st, v) = import(&c, "/feeds/import?id=copy2", text.as_bytes().to_vec()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "copy2", 1).await;
    assert_eq!(entries(&c, "copy2"), src);
    let f = get_json(&c, "/feeds/copy2").await;
    assert_eq!(f["category"].as_str(), Some("security"));
    // A JSON export with entries before feed: refused.
    let (st, _) = import(
        &c,
        "/feeds/import?id=bad",
        br#"{"picket_feed_export": 1, "entries": [], "feed": {"format": "adblock"}}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    // A plain list file, sent as {"file"}, the format picked by the admin.
    let (st, v) = import(
        &c,
        "/feeds/import?id=plain&format=plain",
        b"a.example\nb.example\n".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "plain", 1).await;
    assert_eq!(entries(&c, "plain").len(), 2);
    let r = get_json(&c, "/feeds/plain/file").await;
    assert_eq!(
        r["content"], "a.example\nb.example\n",
        "a plain list file is imported unchanged"
    );
}

/// How many browser rules the feed's last run left out as conditional (between `!#if` and `!#endif`).
async fn conditional(c: &Core, feed: &str) -> i64 {
    let sql = "SELECT coalesce(json_extract(parse_json, '$.warnings.Conditional'), 0)
               FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1";
    count(c, sql, feed).await
}

/// `@@||host/` is a DNS exception and a browser exception, and only the first between `!#if` and
/// `!#endif`. Both exports keep that: importing one as a new feed, or merging it into a feed, gives
/// the rules the exported feed has, and a line appended after it isn't taken for a duplicate of a
/// conditional one.
#[tokio::test(flavor = "multi_thread")]
async fn conditional_browser_rules_stay_out_of_both_exports_imports() {
    let c = core_with(None).await;
    // A feed keeps browser rules only where its modes say so.
    let feed = |id: &str| {
        json!({"id": id, "name": id, "format": "adblock",
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "browser": {"mode": "replace"}}})
    };
    create_feed(&c, feed("src")).await;
    save(
        &c,
        "src",
        "@@||both.example/\n!#if adguard\n@@||example.com/\n||block.example^\n@@||twice.example/\n\
         _300x250.\n||gone.example^$all\n@@||apart.example/\n!#endif\n_728x60.\n||page.example^$all\n\
         @@||apart.example/\n\
         ! picket-first-seen: 2021-06-01\n@@||twice.example/\n@@||old.example/\n",
    )
    .await;
    runs_done(&c, "src", 1).await;
    let src = entries(&c, "src");
    let types = |v: &[(String, String, String)], raw: &str| -> Vec<String> {
        v.iter().filter(|e| e.1 == raw).map(|e| e.0.clone()).collect()
    };
    assert_eq!(types(&src, "@@||example.com/"), ["dns"]);
    assert_eq!(types(&src, "@@||both.example/"), ["browser", "dns"], "{src:?}");
    assert_eq!(types(&src, "@@||twice.example/"), ["browser", "dns"]);
    assert_eq!(types(&src, "@@||apart.example/"), ["browser", "dns"]);
    // So with text that names and URLs can both hold. A `$all` line gives nothing under a condition.
    assert_eq!(types(&src, "_300x250."), ["dns"]);
    assert_eq!(types(&src, "_728x60."), ["browser", "dns"]);
    assert_eq!(types(&src, "||page.example^$all"), ["browser"]);
    assert_eq!(types(&src, "||gone.example^$all"), [""; 0]);
    assert_eq!(src.len(), 14, "{src:?}");

    for (form, query) in [("file", "?as=file"), ("json", "")] {
        let r = get(&c, &format!("/feeds/src/export{query}")).await;
        let export = r.bytes().await.unwrap().to_vec();
        if form == "file" {
            // A line that gives two rules stands once.
            let text = String::from_utf8(export.clone()).unwrap();
            for line in src.iter().map(|e| e.1.as_str()) {
                assert_eq!(text.lines().filter(|l| *l == line).count(), 1, "{line}:\n{text}");
            }
        }
        let copy = format!("copy-{form}");
        let (st, v) = import(&c, &format!("/feeds/import?id={copy}"), export.clone()).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(&c, &copy, 1).await;
        assert_eq!(entries(&c, &copy), src, "{form}");
        assert_eq!(conditional(&c, &copy).await, 1, "{form}: only example.com's");

        // Merged between a feed's own lines, neither side's rules change.
        let into = format!("into-{form}");
        create_feed(&c, feed(&into)).await;
        save(&c, &into, "!#if adguard\n@@||own.example/\n!#endif\n").await;
        runs_done(&c, &into, 1).await;
        let base = get_json(&c, &format!("/feeds/{into}/file")).await["version"].clone();
        let path = format!(
            "/feeds/{into}/import?mode=merge&base_version={}",
            base.as_str().unwrap()
        );
        let (st, v) = import(&c, &path, export).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        runs_done(&c, &into, 2).await;
        let merged = entries(&c, &into);
        assert_eq!(types(&merged, "@@||own.example/"), ["dns"], "{form}");
        let imported: Vec<_> = merged.into_iter().filter(|e| e.1 != "@@||own.example/").collect();
        assert_eq!(imported, src, "{form}");

        // The same lines appended outside any condition add their browser rules.
        let r = ui(&c, Method::POST, &format!("/feeds/{into}/file/lines"))
            .json(
                &json!({"lines": ["@@||example.com/", "!#if adguard", "@@||late.example/", "!#endif",
                                    "@@||late.example/"]}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        runs_done(&c, &into, 3).await;
        let appended = entries(&c, &into);
        for raw in ["@@||example.com/", "@@||late.example/"] {
            assert_eq!(types(&appended, raw), ["browser", "dns"], "{form}: {raw}");
        }
    }

    // Nor does a line stand twice where another one has the number it had in an earlier save.
    create_feed(&c, feed("resaved")).await;
    let date = "! picket-first-seen: 2021-01-01\n";
    save(
        &c,
        "resaved",
        &format!("{date}!#if adguard\n@@||a.example/\n!#endif\n"),
    )
    .await;
    runs_done(&c, "resaved", 1).await;
    save(&c, "resaved", &format!("{date}@@||a.example/\n||b.example^\n")).await;
    runs_done(&c, "resaved", 2).await;
    let r = get(&c, "/feeds/resaved/export?as=file").await;
    let text = r.text().await.unwrap();
    assert_eq!(
        types(&entries(&c, "resaved"), "@@||a.example/"),
        ["browser", "dns"]
    );
    assert_eq!(text.matches("@@||a.example/").count(), 1, "{text}");
    assert!(!text.contains("!#if"), "{text}");

    // As the parser, the check for repeated lines sees an `!#if` behind a byte-order mark.
    create_feed(&c, feed("marked")).await;
    let r = ui(&c, Method::POST, "/feeds/marked/file/lines")
        .json(&json!({"lines": ["\u{feff}!#if adguard", "@@||marked.example/", "!#endif", "@@||marked.example/"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    runs_done(&c, "marked", 1).await;
    let marked = entries(&c, "marked");
    assert_eq!(types(&marked, "@@||marked.example/"), ["browser", "dns"]);
    // So does the check against the lines an earlier append wrote.
    for (n, lines) in [
        (
            2,
            json!(["\u{feff}!#if adguard", "@@||later.example/", "!#endif"]),
        ),
        (3, json!(["@@||later.example/"])),
    ] {
        let r = ui(&c, Method::POST, "/feeds/marked/file/lines")
            .json(&json!({"lines": lines}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        runs_done(&c, "marked", n).await;
    }
    // Two lists joined in one file keep the second one's mark.
    let joined = "||a.example^\n\u{feff}!#if adguard\n@@||joined.example/\n!#endif\n";
    let base = get_json(&c, "/feeds/marked/file").await;
    save(
        &c,
        "marked",
        &format!("{}{joined}", base["content"].as_str().unwrap()),
    )
    .await;
    runs_done(&c, "marked", 4).await;
    let r = ui(&c, Method::POST, "/feeds/marked/file/lines")
        .json(&json!({"lines": ["@@||joined.example/"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["changed"], true);
    runs_done(&c, "marked", 5).await;
    let marked = entries(&c, "marked");
    for raw in ["@@||later.example/", "@@||joined.example/"] {
        assert_eq!(types(&marked, raw), ["browser", "dns"], "{raw}");
    }

    // A feed that takes no browser rules has none to export either. A `$all` line would give nothing
    // between `!#if` and `!#endif`, so it stays outside and its DNS rule isn't lost.
    let options = json!({"all_as_dns": true});
    create_feed(
        &c,
        json!({"id": "names", "name": "names", "format": "adblock", "format_options": options,
               "modes": {"browser": {"mode": "drop"}}}),
    )
    .await;
    save(&c, "names", "@@||both.example/\n||all.example^$all\n").await;
    runs_done(&c, "names", 1).await;
    let r = get(&c, "/feeds/names/export").await;
    let (st, v) = import(
        &c,
        "/feeds/import?id=names-copy",
        r.bytes().await.unwrap().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "names-copy", 1).await;
    for feed in ["names", "names-copy"] {
        let e = entries(&c, feed);
        assert_eq!(types(&e, "@@||both.example/"), ["dns"], "{feed}");
        assert_eq!(types(&e, "||all.example^$all"), ["dns"], "{feed}");
    }

    // Merged into a feed that takes browser rules, the `$all` line adds one: leaving it out would lose
    // its DNS rule.
    let mut takes = feed("takes");
    takes["format_options"] = json!({"all_as_dns": true});
    create_feed(&c, takes).await;
    let r = get(&c, "/feeds/names/export").await;
    let (st, v) = import(
        &c,
        "/feeds/takes/import?mode=merge",
        r.bytes().await.unwrap().to_vec(),
    )
    .await;
    assert_eq!((st, &v["left_out"]), (StatusCode::OK, &json!(0)), "{v}");
    runs_done(&c, "takes", 1).await;
    let e = entries(&c, "takes");
    assert_eq!(types(&e, "@@||both.example/"), ["dns"]);
    assert_eq!(types(&e, "||all.example^$all"), ["browser", "dns"]);
}

/// A new feed made from either export drops the rule types the exported feed drops, so a line that
/// gives a rule of such a type besides the one kept doesn't bring it back: a DNS exception would
/// let its name through for every device. An existing feed keeps its own modes.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_drops_the_rule_types_the_exported_feed_drops() {
    let c = core_with(None).await;
    let feed = |id: &str, dns: &str| {
        json!({"id": id, "name": id, "format": "adblock", "format_options": {"all_as_dns": true},
               "modes": {"dns": {"mode": dns}, "ip": {"mode": "aggregate"}, "browser": {"mode": "replace"}}})
    };
    create_feed(&c, feed("src", "drop")).await;
    save(
        &c,
        "src",
        "@@||both.example/\n_728x60.\n||all.example^$all\n||name.example^\n",
    )
    .await;
    runs_done(&c, "src", 1).await;
    let src = entries(&c, "src");
    let browser = |raw: &str| ("browser".to_string(), raw.to_string());
    assert_eq!(
        rules(&src),
        [
            browser("@@||both.example/"),
            browser("_728x60."),
            browser("||all.example^$all")
        ]
    );
    let modes = async |id: &str| {
        let f = get_json(&c, &format!("/feeds/{id}")).await;
        ["dns", "ip", "browser"].map(|t| f["modes"][t]["mode"].as_str().unwrap().to_string())
    };

    for (form, query) in [("json", ""), ("file", "?as=file")] {
        let r = get(&c, &format!("/feeds/src/export{query}")).await;
        let export = r.bytes().await.unwrap().to_vec();
        let copy = format!("copy-{form}");
        let (st, v) = import(&c, &format!("/feeds/import?id={copy}"), export.clone()).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(&c, &copy, 1).await;
        assert_eq!(entries(&c, &copy), src, "{form}");
        // A manual feed's file is the whole list: `aggregate` isn't taken over.
        assert_eq!(modes(&copy).await, ["drop", "replace", "replace"], "{form}");

        let into = format!("into-{form}");
        create_feed(&c, feed(&into, "replace")).await;
        let (st, v) = import(&c, &format!("/feeds/{into}/import?mode=merge"), export).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        runs_done(&c, &into, 1).await;
        assert_eq!(modes(&into).await, ["replace", "aggregate", "replace"], "{form}");
        // This feed takes DNS rules, so a line that would add one the exported feed doesn't have
        // stays out whole.
        assert_eq!(v["left_out"], 3, "{form}: {v}");
        assert_eq!(rules(&entries(&c, &into)), [], "{form}");
    }
}

/// An export says that a rule type is dropped only when the feed has no entry of it. Here nothing
/// reads the feed again after the edit that drops DNS rules, since it never had a download, so the
/// name imported before it stays; the later import's run says that DNS rules are dropped.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_keeps_a_rule_type_it_still_has_entries_of() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::status(404)).await;
    let c = core_with(Some(&srv)).await;
    let def = |dns: &str| {
        json!({"id": "got", "name": "got", "provider": "http", "format": "adblock",
               "provider_config": {"url": format!("https://{HOST}/got.txt")},
               "modes": {"dns": {"mode": dns}, "browser": {"mode": "aggregate"}}})
    };
    let accepted = async |n: i64| {
        let sql = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'";
        wait_until("the import", || async {
            count(&c, sql, "got").await >= n && !c.state.feeds.is_busy("got")
        })
        .await;
    };
    let merge = "/feeds/got/import?mode=merge";
    create_feed(&c, def("aggregate")).await;
    let (st, v) = import(&c, merge, b"name.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted(1).await;
    update_feed(&c, "got", def("drop")).await;
    let (st, v) = import(&c, merge, b"example.org##.ad\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted(2).await;
    let got = entries(&c, "got");
    assert_eq!(got.len(), 2, "{got:?}");

    for (form, query) in [("json", ""), ("file", "?as=file")] {
        let r = get(&c, &format!("/feeds/got/export{query}")).await;
        let copy = format!("copy-{form}");
        let path = format!("/feeds/import?id={copy}");
        let (st, v) = import(&c, &path, r.bytes().await.unwrap().to_vec()).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(&c, &copy, 1).await;
        assert_eq!(entries(&c, &copy), got, "{form}");
    }
}

/// An export states the rule policy its entries were read with, and `keep` for an option that covers
/// a rule the feed still has: under the policy as edited since, a feed made from it would drop them.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_keeps_the_rules_a_later_rule_policy_drops() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::status(404)).await;
    let c = core_with(Some(&srv)).await;
    let def = |policy: &str| {
        json!({"id": "got", "name": "got", "provider": "http", "format": "adblock",
               "provider_config": {"url": format!("https://{HOST}/got.txt")},
               "modes": {"dns": {"mode": "aggregate"}, "browser": {"mode": "aggregate"}},
               "rule_policy": {"redirects": policy, "client_rules": policy, "browser_changes": policy}})
    };
    let merged = async |lines: &str, n: i64| {
        let path = "/feeds/got/import?mode=merge";
        let (st, v) = import(&c, path, lines.as_bytes().to_vec()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let sql = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'";
        wait_until("the import", || async {
            count(&c, sql, "got").await >= n && !c.state.feeds.is_busy("got")
        })
        .await;
    };
    // Both export forms as new feeds, and the policy the export states.
    let copies = async |step: &str| {
        let got = entries(&c, "got");
        for (form, query) in [("json", ""), ("file", "?as=file")] {
            let r = get(&c, &format!("/feeds/got/export{query}")).await;
            let copy = format!("{step}-{form}");
            let path = format!("/feeds/import?id={copy}");
            let (st, v) = import(&c, &path, r.bytes().await.unwrap().to_vec()).await;
            assert_eq!(st, StatusCode::CREATED, "{v}");
            runs_done(&c, &copy, 1).await;
            assert_eq!(entries(&c, &copy), got, "{copy}");
        }
        get_json(&c, "/feeds/got/export").await["feed"]["rule_policy"].clone()
    };

    create_feed(&c, def("keep")).await;
    merged(
        "||ads.example^$client=kid\n||moved.example^$dnsrewrite=203.0.113.7\n",
        1,
    )
    .await;
    // Nothing reads the feed again after the edit, since it never had a download.
    update_feed(&c, "got", def("drop")).await;
    let read_with = json!({"redirects": "keep", "client_rules": "keep", "browser_changes": "keep"});
    assert_eq!(copies("edited").await, read_with);

    // The next import's run has the new policy, and the rules from before it are still there.
    merged("||name.example^\n", 2).await;
    let raws: Vec<String> = entries(&c, "got").into_iter().map(|e| e.1).collect();
    for raw in [
        "||ads.example^$client=kid",
        "||moved.example^$dnsrewrite=203.0.113.7",
        "||name.example^",
    ] {
        assert!(raws.iter().any(|r| r == raw), "{raws:?}");
    }
    let covering = json!({"redirects": "keep", "client_rules": "keep", "browser_changes": "drop"});
    assert_eq!(copies("later").await, covering);
}

/// Imports both export forms of `feed` as new feeds; their entries, the same for both, and how many
/// lines the export says it left out.
async fn copied(c: &Core, feed: &str) -> (Vec<(String, String)>, Value) {
    let json = get_json(c, &format!("/feeds/{feed}/export")).await;
    let mut both = Vec::new();
    for (form, query) in [("json", ""), ("file", "?as=file")] {
        let r = get(c, &format!("/feeds/{feed}/export{query}")).await;
        let copy = format!("{feed}-{form}");
        let path = format!("/feeds/import?id={copy}");
        let (st, v) = import(c, &path, r.bytes().await.unwrap().to_vec()).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(c, &copy, 1).await;
        both.push(rules(&entries(c, &copy)));
    }
    let file = both.pop().unwrap();
    assert_eq!(both.first(), Some(&file), "both forms give the same feed");
    (file, json["feed"]["left_out"].clone())
}

/// (rule type, line) of each entry.
fn rules(v: &[(String, String, String)]) -> Vec<(String, String)> {
    v.iter().map(|e| (e.0.clone(), e.1.clone())).collect()
}

/// A line whose DNS rule the feed doesn't have any more, while it still has its browser rule: an
/// export leaves it out, since an import would bring back the DNS exception, which lets the name
/// through for every device. The browser rule is lost, and the export says so.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_never_brings_back_a_dns_rule_the_feed_lost() {
    let body = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| match b.lock().unwrap().clone() {
        t if t.is_empty() => Reply::status(404),
        t => Reply::ok(t),
    })
    .await;
    let c = core_with(Some(&srv)).await;
    let def = |id: &str, dns: &str| {
        json!({"id": id, "name": id, "provider": "http", "format": "adblock",
               "provider_config": {"url": format!("https://{HOST}/{id}.txt")},
               "modes": {"dns": {"mode": dns}, "browser": {"mode": "aggregate"}},
               "update_gates": {"max_change_ratio": 1.0, "min_change_allowance": 1000, "reject_drop_ratio": null}})
    };
    let accepted = async |feed: &str, n: i64| {
        let sql = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'";
        wait_until("the run", || async {
            count(&c, sql, feed).await >= n && !c.state.feeds.is_busy(feed)
        })
        .await;
    };
    let rule = |t: &str, raw: &str| (t.to_string(), raw.to_string());

    // The browser half outlives the DNS half: DNS rules are replaced, browser rules added to.
    // A byte-order mark after a space stays in a line, which then gives a browser rule only. An
    // exported line doesn't start with it: the parser would drop it, and the DNS rule come.
    let marked = "\u{feff}@@||marked.example/";
    *body.lock().unwrap() =
        format!("@@||gone.example/\n {marked}\n@@||both.example/\n_160x600.\n_728x60.\n||name.example^\n");
    create_feed(&c, def("half", "replace")).await;
    accepted("half", 1).await;
    *body.lock().unwrap() = "@@||both.example/\n_728x60.\n||name.example^\n".into();
    common::feeds::check_now(&c, "half").await;
    accepted("half", 2).await;
    let kept = [
        rule("browser", "@@||both.example/"),
        rule("browser", "_728x60."),
        rule("browser", marked),
        rule("dns", "@@||both.example/"),
        rule("dns", "_728x60."),
        rule("dns", "||name.example^"),
    ];
    let half = rules(&entries(&c, "half"));
    assert_eq!(half.len(), 8, "{half:?}");
    for lost in ["@@||gone.example/", "_160x600."] {
        assert!(half.contains(&rule("browser", lost)), "{half:?}");
    }
    assert_eq!(copied(&c, "half").await, (kept.to_vec(), json!(2)));

    // The feed takes DNS rules again, and nothing has read it again since: it has no download.
    body.lock().unwrap().clear();
    create_feed(&c, def("again", "drop")).await;
    let merge = "/feeds/again/import?mode=merge";
    let (st, v) = import(&c, merge, b"@@||gone.example/\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted("again", 1).await;
    update_feed(&c, "again", def("again", "aggregate")).await;
    let (st, v) = import(&c, merge, b"||name.example^\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted("again", 2).await;
    let again = [
        rule("browser", "@@||gone.example/"),
        rule("dns", "||name.example^"),
    ];
    assert_eq!(rules(&entries(&c, "again")), again);
    assert_eq!(copied(&c, "again").await, (again[1..].to_vec(), json!(1)));

    // It drops DNS rules, but still has one from before: the export can't say it drops them.
    create_feed(&c, def("still", "aggregate")).await;
    let merge = "/feeds/still/import?mode=merge";
    let (st, v) = import(&c, merge, b"||name.example^\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted("still", 1).await;
    update_feed(&c, "still", def("still", "drop")).await;
    let (st, v) = import(&c, merge, b"@@||gone.example/\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted("still", 2).await;
    assert_eq!(rules(&entries(&c, "still")), again);
    assert_eq!(copied(&c, "still").await, (again[1..].to_vec(), json!(1)));

    // Its rule policy would drop the rule now, but the feed it goes to may keep such rules.
    let policy = |client: &str| {
        let mut f = def("client", "replace");
        f["rule_policy"] = json!({"client_rules": client});
        f
    };
    create_feed(&c, policy("keep")).await;
    let merge = "/feeds/client/import?mode=merge";
    let lines = b"@@||gone.example/$client=kid\nexample.org##.ad\n".to_vec();
    let (st, v) = import(&c, merge, lines).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    accepted("client", 1).await;
    update_feed(&c, "client", policy("drop")).await;
    let kid = [
        rule("browser", "@@||gone.example/$client=kid"),
        rule("browser", "example.org##.ad"),
    ];
    assert_eq!(rules(&entries(&c, "client")), kid);
    assert_eq!(copied(&c, "client").await, (kid[1..].to_vec(), json!(1)));
}

/// An empty `id` of a new feed's import is one left out: an export's own id is used, and a plain list,
/// which has none, is refused as such.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_id_of_an_import_is_one_left_out() {
    let c = core_with(None).await;
    let list = b"ads.example\n".to_vec();
    for query in ["?id=&name=x&format=plain", "?name=x&format=plain"] {
        let (st, v) = import(&c, &format!("/feeds/import{query}"), list.clone()).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{query}: {v}");
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.contains("a new manual feed needs an id"), "{query}: {v}");
    }
    // One that is only a space isn't left out, and no valid id.
    let (st, v) = import(&c, "/feeds/import?id=%20&name=x&format=plain", list).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

    let export = br#"{"picket_feed_export": 1, "feed": {"id": "own", "format": "plain"}, "entries": [{"raw": "ads.example"}]}"#;
    let (st, v) = import(&c, "/feeds/import?id=", export.to_vec()).await;
    assert_eq!((st, &v["feed"]), (StatusCode::CREATED, &json!("own")), "{v}");
}

/// A hosts line with several names is one line per name in both exports: each holds its own rule
/// and no other, so importing one doesn't bring back a name the feed's line has since lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_hosts_line_with_several_names_round_trips_through_both_exports() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "src", "name": "Hosts", "format": "hosts"})).await;
    save(&c, "src", "0.0.0.0 a.example gone.example b.example\n").await;
    runs_done(&c, "src", 1).await;
    assert_eq!(entries(&c, "src").len(), 3);
    save(&c, "src", "0.0.0.0 a.example b.example\n").await;
    runs_done(&c, "src", 2).await;
    let src = entries(&c, "src");
    let raws: Vec<&str> = src.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(raws, ["0.0.0.0 a.example", "0.0.0.0 b.example"]);
    for (id, export) in [
        ("json", "/feeds/src/export"),
        ("file", "/feeds/src/export?as=file"),
    ] {
        let body = get(&c, export).await.bytes().await.unwrap().to_vec();
        let (st, v) = import(&c, &format!("/feeds/import?id={id}"), body).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(&c, id, 1).await;
        assert_eq!(entries(&c, id), src, "{export}");
    }
}

/// (gid:sid, text, first_seen_at) of each original signature of a feed; the text of a disabled one
/// starts with `# `.
async fn signatures(c: &Core, feed: &str) -> Vec<(String, String, String)> {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            let mut st = db.prepare(
                "SELECT gid || ':' || sid, iif(disabled, '# ', '') || raw, first_seen_at
                 FROM feed_suricata_signatures WHERE feed_id = ?1 ORDER BY gid, sid",
            )?;
            let rows = st.query_map([f], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok::<_, anyhow::Error>(rows.collect::<Result<_, _>>()?)
        })
        .await
        .unwrap()
}

/// A Suricata rule with several addresses is one short rule per address in both exports, and the
/// rule as written once after them: an import gives the same entries, with their dates, and the same
/// signature, also where two rules share an id and a revision.
#[tokio::test(flavor = "multi_thread")]
async fn a_suricata_rule_with_several_addresses_round_trips_through_both_exports() {
    let c = core_with(None).await;
    let suricata = |id: &str| json!({"id": id, "name": "ET", "format": "suricata", "category": "security"});
    create_feed(&c, suricata("src")).await;
    let msg = "x".repeat(2048);
    let shared = format!(
        "alert tcp [203.0.113.8,203.0.113.9] any -> any 443 (msg:\"later {msg}\"; sid:2024001; rev:2;)"
    );
    let payload = "alert http any any -> any any (msg:\"p\"; http.uri; content:\"/p\"; sid:8; rev:1;)";
    save(
        &c,
        "src",
        &format!(
            "# picket-first-seen: 2021-01-01\n\
             alert ip [192.0.2.1,192.0.2.2] any -> [192.0.2.2,198.51.100.0/24] any (msg:\"{msg}\"; sid:2024001; rev:2;)\n\
             {payload}\n\
             # picket-first-seen: 2022-01-01\n\
             {shared}\n\
             alert ip $HOME_NET any -> 203.0.113.5 any (msg:\"one\"; sid:7; rev:1;)\n"
        ),
    )
    .await;
    runs_done(&c, "src", 1).await;
    let src = entries(&c, "src");
    let raws: Vec<&str> = src.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(
        raws,
        [
            "alert ip $HOME_NET any -> 203.0.113.5 any (msg:\"one\"; sid:7; rev:1;)",
            "alert ip 192.0.2.1 any -> any any (sid:2024001; rev:2;)",
            "alert ip 192.0.2.2 any -> any any (sid:2024001; rev:2;)",
            "alert ip 203.0.113.8 any -> any any (sid:2024001; rev:2;)",
            "alert ip 203.0.113.9 any -> any any (sid:2024001; rev:2;)",
            "alert ip any any -> 198.51.100.0/24 any (sid:2024001; rev:2;)",
        ]
    );
    let sigs = signatures(&c, "src").await;
    assert_eq!(sigs.len(), 3, "{sigs:?}");
    assert_eq!(sigs[2].1, shared);
    for (id, export) in [
        ("json", "/feeds/src/export"),
        ("file", "/feeds/src/export?as=file"),
    ] {
        let body = get(&c, export).await.bytes().await.unwrap().to_vec();
        assert!(body.len() < 2 * 2048, "{export}: {} bytes", body.len());
        let (st, v) = import(&c, &format!("/feeds/import?id={id}"), body.clone()).await;
        assert_eq!(st, StatusCode::CREATED, "{v}");
        runs_done(&c, id, 1).await;
        assert_eq!(entries(&c, id), src, "{export}");
        assert_eq!(signatures(&c, id).await, sigs, "{export}");

        // Merged into a feed that has the signature, it keeps the text.
        let into = format!("into-{id}");
        create_feed(&c, suricata(&into)).await;
        save(&c, &into, &format!("{shared}\n")).await;
        runs_done(&c, &into, 1).await;
        let base = get_json(&c, &format!("/feeds/{into}/file")).await["version"].clone();
        let path = format!(
            "/feeds/{into}/import?mode=merge&base_version={}",
            base.as_str().unwrap()
        );
        let (st, v) = import(&c, &path, body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        runs_done(&c, &into, 2).await;
        assert_eq!(entries(&c, &into), src, "{export}");
        assert_eq!(signatures(&c, &into).await, sigs, "{export}");
    }
}

/// A feed that read `first` and then `second`, with its modes for IP rules and signatures, and the
/// new feeds made from both its exports, which have what it has: the same rules, dates and signatures.
async fn suricata_twice(suricata: &str, first: &str, second: &str) -> Core {
    let body = std::sync::Arc::new(std::sync::Mutex::new(first.to_string()));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(b.lock().unwrap().clone())).await;
    let c = core_with(Some(&srv)).await;
    create_feed(
        &c,
        json!({"id": "src", "name": "src", "provider": "http", "format": "suricata",
               "provider_config": {"url": format!("https://{HOST}/src.rules")},
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "suricata": {"mode": suricata}},
               "update_gates": {"max_change_ratio": 1.0, "min_change_allowance": 1000, "reject_drop_ratio": null}}),
    )
    .await;
    runs_done(&c, "src", 1).await;
    *body.lock().unwrap() = second.to_string();
    common::feeds::check_now(&c, "src").await;
    runs_done(&c, "src", 2).await;
    copied(&c, "src").await;
    for copy in ["src-json", "src-file"] {
        assert_eq!(entries(&c, copy), entries(&c, "src"), "{copy}");
        assert_eq!(signatures(&c, copy).await, signatures(&c, "src").await, "{copy}");
    }
    c
}

fn ip_rule(addresses: &str, sid: u32, rev: u32) -> String {
    format!("alert ip {addresses} any -> any any (msg:\"m\"; sid:{sid}; rev:{rev};)\n")
}

/// A signature outlives its rules where the feed adds to its signatures and replaces its IP rules.
/// An import keeps it and doesn't block its addresses again, whether all or some of them are gone.
#[tokio::test(flavor = "multi_thread")]
async fn an_original_signature_never_brings_back_an_address_the_feed_lost() {
    let both = ip_rule("[192.0.2.1,192.0.2.2]", 1, 2);
    for (second, open) in [
        (ip_rule("[192.0.2.3,192.0.2.4]", 2, 1), 2),
        (ip_rule("192.0.2.1", 1, 1), 1),
    ] {
        let c = suricata_twice("aggregate", &both, &second).await;
        assert_eq!(entries(&c, "src-file").len(), open);
        let kept = signatures(&c, "src-file").await;
        assert_eq!(kept.first().map(|s| s.1.as_str()), Some(both.trim_end()));
    }
}

/// A signature its publisher disables stays disabled in a feed made from an export, also where the
/// feed still has the addresses that the rule gave while it was enabled.
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_signature_round_trips_through_both_exports() {
    let (gave, never) = (ip_rule("192.0.2.1", 1, 1), ip_rule("192.0.2.2", 2, 1));
    let disabled = format!("#{gave}# {never}");
    for mode in ["replace", "aggregate"] {
        let c = suricata_twice(mode, &gave, &disabled).await;
        let kept: Vec<_> = signatures(&c, "src-file")
            .await
            .into_iter()
            .map(|s| s.1)
            .collect();
        let want = [&gave, &never].map(|r| format!("# {}", r.trim_end()));
        assert_eq!(kept, want, "{mode}");
        assert!(entries(&c, "src-file").is_empty(), "{mode}");
    }
}

/// An entry keeps the line it was first read from. An import takes no signature from it, whether the
/// list lowered the rule's revision or gave its addresses to another rule.
#[tokio::test(flavor = "multi_thread")]
async fn an_entrys_old_line_is_no_signature() {
    let addresses = "[192.0.2.1,192.0.2.2]";
    for second in [ip_rule(addresses, 1, 2), ip_rule(addresses, 2, 1)] {
        let c = suricata_twice("replace", &ip_rule(addresses, 1, 3), &second).await;
        let kept = signatures(&c, "src-file").await;
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert_eq!(kept[0].1, second.trim_end());
        assert!(entries(&c, "src-file")[0].1.contains("sid:1; rev:3;"));
    }
}

/// A feed that drops its signatures has none to give: its export merged into another one leaves that
/// one's texts, and what each side's lines give stays its own. A line appended later gives both, also
/// where the file has it for one of the two.
#[tokio::test(flavor = "multi_thread")]
async fn merged_and_appended_suricata_lines_give_what_they_gave() {
    let c = core_with(None).await;
    let feed = |id: &str, suricata: &str| {
        json!({"id": id, "name": id, "format": "suricata",
               "modes": {"dns": {"mode": "replace"}, "ip": {"mode": "replace"}, "suricata": {"mode": suricata}}})
    };
    let rule = ip_rule("[192.0.2.1,192.0.2.2]", 1, 1);
    // A carriage return inside a line is part of it.
    let single = "alert ip 192.0.2.9 any -> any any (msg:\"a\rb\"; sid:9; rev:1;)\n";
    create_feed(&c, feed("none", "drop")).await;
    save(&c, "none", &format!("{rule}{single}")).await;
    runs_done(&c, "none", 1).await;
    for (form, query) in [("json", ""), ("file", "?as=file")] {
        let into = format!("into-{form}");
        create_feed(&c, feed(&into, "replace")).await;
        // The admin's own lines say what they give, and leave it open.
        let own = ip_rule("192.0.2.7", 7, 1);
        save(&c, &into, &format!("{rule}# picket-gives: signature\n{own}")).await;
        runs_done(&c, &into, 1).await;
        let before = signatures(&c, &into).await;
        assert_eq!(before.len(), 2, "{before:?}");
        assert_eq!(entries(&c, &into).len(), 2);
        let export = get(&c, &format!("/feeds/none/export{query}")).await;
        let export = export.bytes().await.unwrap().to_vec();
        let base = get_json(&c, &format!("/feeds/{into}/file")).await["version"].clone();
        let path = format!(
            "/feeds/{into}/import?mode=merge&base_version={}",
            base.as_str().unwrap()
        );
        let (st, v) = import(&c, &path, export).await;
        assert_eq!(st, StatusCode::OK, "{form}: {v}");
        runs_done(&c, &into, 2).await;
        assert_eq!(signatures(&c, &into).await, before, "{form}");
        assert_eq!(entries(&c, &into).len(), 3, "{form}");

        let r = ui(&c, Method::POST, &format!("/feeds/{into}/file/lines"))
            .json(&json!({"lines": [own.trim_end()]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        runs_done(&c, &into, 3).await;
        let after = entries(&c, &into);
        assert!(after.iter().any(|e| e.1 == own.trim_end()), "{form}: {after:?}");
    }
}

/// An import that adds only a signature to entries read in another format is of the feed's format, with
/// mixed settings, so an export has the signature. One that adds nothing leaves the format it found.
#[tokio::test(flavor = "multi_thread")]
async fn a_signature_imported_after_a_format_change_is_exported() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::status(404)).await;
    let c = core_with(Some(&srv)).await;
    let def = |id: &str, format: &str| {
        json!({"id": id, "name": id, "provider": "http", "format": format,
               "provider_config": {"url": format!("https://{HOST}/{id}.txt")},
               "modes": {"dns": {"mode": "aggregate"}, "suricata": {"mode": "aggregate"}}})
    };
    let accepted = "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND status = 'accepted'";
    let merge = async |id: &str, n: i64, text: &str| {
        let path = format!("/feeds/{id}/import?mode=merge");
        let (st, v) = import(&c, &path, text.as_bytes().to_vec()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        wait_until("the import", || async {
            count(&c, accepted, id).await == n && !c.state.feeds.is_busy(id)
        })
        .await;
        get_json(&c, &format!("/feeds/{id}/export")).await
    };
    create_feed(&c, def("src", "plain")).await;
    merge("src", 1, "a.example\n").await;
    update_feed(&c, "src", def("src", "suricata")).await;

    let export = merge("src", 2, "# nothing\n").await;
    assert_eq!(export["feed"]["format"], "plain");
    assert!(export["feed"].get("mixed_format_settings").is_none(), "{export}");

    let rule = |rev: u32| {
        format!("alert http any any -> any any (msg:\"p\"; http.uri; content:\"/p\"; sid:1; rev:{rev};)")
    };
    for (n, rev) in [(3, 1), (4, 2)] {
        let export = merge("src", n, &rule(rev)).await;
        assert_eq!(export["feed"]["format"], "suricata");
        assert_eq!(export["feed"]["mixed_format_settings"], true);
        let last = export["entries"].as_array().unwrap().last().unwrap();
        assert_eq!(
            (&last["rule_type"], &last["raw"]),
            (&json!("suricata"), &json!(rule(rev)))
        );
    }
    // Nor does one that adds nothing take the signature out again.
    let export = merge("src", 5, "# nothing\n").await;
    assert_eq!(export["feed"]["format"], "suricata");
    let last = export["entries"].as_array().unwrap().last().unwrap();
    assert_eq!(last["raw"], json!(rule(2)));

    // So does one into a feed that has signatures and no entries.
    create_feed(&c, def("only", "suricata")).await;
    let before = merge("only", 1, &rule(1)).await;
    update_feed(&c, "only", def("only", "plain")).await;
    let export = merge("only", 2, "# nothing\n").await;
    assert_eq!(export["feed"]["format"], "suricata");
    assert_eq!(export["entries"], before["entries"]);
    assert_eq!(export["entries"].as_array().unwrap().len(), 1);
}

/// A MISP warninglist: both exports imported with their `misp_type` and `picket_first_seen`
/// dates; an empty feed's export too; a bad date is a parse error of its value, a key not in
/// `list` ignored.
#[tokio::test(flavor = "multi_thread")]
async fn misp_round_trips_with_its_type_and_dates() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "w", "name": "W", "format": "misp-warninglist", "update_gates": {"max_parse_error_ratio": 0.5}})).await;
    save(
        &c,
        "w",
        r#"{"name": "w", "type": "string", "list": ["a.example", "b.example", "c.example"],
            "picket_first_seen": {"a.example": "2020-01-02", "c.example": "nope", "zzz.example": "2019-01-01"}}"#,
    )
    .await;
    runs_done(&c, "w", 1).await;
    let src = entries(&c, "w");
    assert!(
        src.iter().any(|e| e.1 == "a.example" && e.2 == day("2020-01-02")),
        "{src:?}"
    );
    let run = get_json(&c, "/feeds/w/runs?limit=1").await;
    assert_eq!(
        run["items"][0]["parse"]["errors"], 1,
        "a bad date is a parse error: {run}"
    );
    assert_eq!(run["items"][0]["parse"]["misp_type"], "string");
    // Both forms are JSON files.
    let as_json = |r: &reqwest::Response| {
        let name = r.headers()["content-disposition"].to_str().unwrap().to_owned();
        assert!(name.contains("\"W.json\""), "{name}");
        assert_eq!(r.headers()["content-type"], "application/json");
    };
    let r = get(&c, "/feeds/w/export").await;
    as_json(&r);
    let export = r.bytes().await.unwrap().to_vec();
    let doc: Value = serde_json::from_slice(&export).unwrap();
    assert_eq!(doc["feed"]["misp_type"], "string");
    let (st, v) = import(&c, "/feeds/import?id=w2", export).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "w2", 1).await;
    assert_eq!(entries(&c, "w2"), src);
    let r = get(&c, "/feeds/w/export?as=file").await;
    as_json(&r);
    let file = r.text().await.unwrap();
    let f: Value = serde_json::from_str(&file).unwrap();
    assert_eq!(
        (f["type"].as_str(), f["picket_first_seen"]["a.example"].as_str()),
        (Some("string"), Some(day("2020-01-02").as_str()))
    );
    let (st, v) = import(&c, "/feeds/import?id=w3", file.as_bytes().to_vec()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "w3", 1).await;
    assert_eq!(entries(&c, "w3"), src);
    // Merging joins the lists and maps; another list type is refused.
    let (st, v) = import(
        &c,
        &format!("/feeds/w3/import?mode=merge&base_version={}", get_json(&c, "/feeds/w3/file").await["version"].as_str().unwrap()),
        r#"{"type": "string", "list": ["d.example", "a.example"], "picket_first_seen": {"a.example": "2019-05-05"}}"#.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "w3", 2).await;
    let e = entries(&c, "w3");
    assert!(e.iter().any(|x| x.1 == "d.example"));
    assert!(
        e.iter().any(|x| x.1 == "a.example" && x.2 == day("2019-05-05")),
        "the earlier date wins: {e:?}"
    );
    let (st, _) = import(
        &c,
        &format!(
            "/feeds/w3/import?mode=merge&base_version={}",
            get_json(&c, "/feeds/w3/file").await["version"].as_str().unwrap()
        ),
        r#"{"type": "hostname", "list": ["e.example"]}"#.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "another MISP type");
    // A JSON export omitting `misp_type` materializes as `hostname` and is refused on a `string` feed.
    let (st, _) = import(
        &c,
        &format!(
            "/feeds/w3/import?mode=merge&base_version={}",
            get_json(&c, "/feeds/w3/file").await["version"].as_str().unwrap()
        ),
        br#"{"picket_feed_export": 1, "feed": {"format": "misp-warninglist"}, "entries": [{"raw": "e.example"}]}"#.to_vec(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "omitted misp_type defaults to hostname and must not bypass string-feed validation"
    );
    // An empty MISP feed's JSON export imports with its type.
    create_feed(&c, json!({"id": "e", "name": "E", "format": "misp-warninglist"})).await;
    save(&c, "e", r#"{"type": "cidr", "list": []}"#).await;
    runs_done(&c, "e", 1).await;
    let export = get(&c, "/feeds/e/export").await.bytes().await.unwrap().to_vec();
    let (st, v) = import(&c, "/feeds/import?id=e2", export).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let f = get_json(&c, "/feeds/e2/file").await;
    assert!(f["content"].as_str().unwrap().contains("\"cidr\""), "{f}");
}

/// Merging into a manual feed adds the imported lines between `picket-first-seen: none` lines:
/// duplicates collapse with the earlier date, an undated imported line keeps the default date
/// even after a file that ends under a directive; replacing swaps the file; a stale
/// `base_version` is 409; another `format_options` 422.
#[tokio::test(flavor = "multi_thread")]
async fn merging_and_replacing_a_manual_feed() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "m", "name": "M", "format": "plain"})).await;
    save(
        &c,
        "m",
        "! picket-first-seen: 2020-01-01\na.example\nkeep.example\n",
    )
    .await;
    runs_done(&c, "m", 1).await;
    let v1 = get_json(&c, "/feeds/m/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, v) = import(
        &c,
        &format!("/feeds/m/import?mode=merge&base_version={v1}"),
        "! picket-first-seen: 2019-01-01\na.example\n! picket-first-seen: none\nb.example\n"
            .as_bytes()
            .to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "m", 2).await;
    let e = entries(&c, "m");
    let date = |raw: &str| e.iter().find(|x| x.1 == raw).unwrap().2.clone();
    assert_eq!(date("a.example"), day("2019-01-01"), "the earlier date wins");
    assert_eq!(
        date("keep.example"),
        day("2020-01-01"),
        "the feed's own dates stay"
    );
    assert!(
        date("b.example") > day("2026-01-01"),
        "an undated imported line keeps the default date"
    );
    assert_eq!(e.len(), 3);
    // An undated plain list merged into a file that ends under a directive keeps its own dates.
    let v2 = get_json(&c, "/feeds/m/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _) = import(
        &c,
        &format!("/feeds/m/import?mode=merge&base_version={v2}"),
        b"c.example".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    runs_done(&c, "m", 3).await;
    let e = entries(&c, "m");
    assert!(e.iter().find(|x| x.1 == "c.example").unwrap().2 > day("2026-01-01"));
    // A stale base_version: 409, nothing changed.
    let (st, _) = import(
        &c,
        &format!("/feeds/m/import?mode=replace&base_version={v1}"),
        b"z.example\n".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    // Another format_options: 422.
    let other = "! picket-feed-export: 1\n! format: plain\n! format_options: {\"domains_as\":\"subdomains\"}\nq.example\n";
    let v3 = get_json(&c, "/feeds/m/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _) = import(
        &c,
        &format!("/feeds/m/import?mode=merge&base_version={v3}"),
        other.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    // Replacing swaps the file.
    let (st, v) = import(
        &c,
        &format!("/feeds/m/import?mode=replace&base_version={v3}"),
        b"z.example\n".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "m", 4).await;
    assert_eq!(
        entries(&c, "m").iter().map(|e| e.1.as_str()).collect::<Vec<_>>(),
        vec!["z.example"]
    );
    // Appends to a misp-warninglist feed are refused.
    create_feed(&c, json!({"id": "w", "name": "W", "format": "misp-warninglist"})).await;
    let r = ui(&c, Method::POST, "/feeds/w/file/lines")
        .json(&json!({"lines": ["a.example"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// Merging into an `aggregate` provider feed is an import run: its `aggregate` entries are
/// inserted with their dates and kept past the next download, other types skipped and counted;
/// it is never the provider's `last`; replacing is refused; a downloaded feed's export imports
/// as a manual feed without its provider.
#[tokio::test(flavor = "multi_thread")]
async fn merging_into_an_aggregate_provider_feed() {
    let body = std::sync::Arc::new(std::sync::Mutex::new("live.example\n".to_string()));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(b.lock().unwrap().clone())).await;
    let c = core_with(Some(&srv)).await;
    create_feed(
        &c,
        json!({"id": "agg", "name": "Agg", "provider": "http", "provider_config": {"url": format!("https://{HOST}/agg.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate"}, "ip": {"mode": "replace"}}}),
    )
    .await;
    runs_done(&c, "agg", 1).await;
    let last_before: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_json FROM feed_state WHERE feed_id = 'agg'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    // Replacing a provider feed is refused.
    let (st, _) = import(&c, "/feeds/agg/import?mode=replace", b"x.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    // Keys in order: picket_feed_export first, feed before entries.
    let export =
        br#"{"picket_feed_export": 1, "feed": {"id": "elsewhere", "format": "plain", "format_options": {}},
        "entries": [
            {"raw": "seen-elsewhere.example", "first_seen_at": "2018-03-04T00:00:00Z"},
            {"raw": "live.example", "first_seen_at": "2017-01-01T00:00:00Z"},
            {"raw": "10.9.9.9"}
        ]}"#;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", export.to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["run_queued"], true);
    runs_done(&c, "agg", 2).await;
    let run = get_json(&c, "/feeds/agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(
        (run["kind"].as_str(), run["status"].as_str()),
        (Some("import"), Some("accepted")),
        "{run}"
    );
    assert_eq!(
        run["parse"]["import_skipped"]["ip"], 1,
        "the replace type is skipped and counted: {run}"
    );
    let e = entries(&c, "agg");
    let date = |raw: &str| e.iter().find(|x| x.1 == raw).map(|x| x.2.clone());
    assert_eq!(
        date("seen-elsewhere.example"),
        Some("2018-03-04T00:00:00.000000Z".into())
    );
    assert_eq!(
        date("live.example"),
        Some("2017-01-01T00:00:00.000000Z".into()),
        "earliest wins"
    );
    assert_eq!(date("10.9.9.9"), None);
    let last_after: Option<String> = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT last_json FROM feed_state WHERE feed_id = 'agg'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(last_before, last_after, "an import is never the provider's last");
    // The next download keeps the aggregate entries the import added.
    *body.lock().unwrap() = "live.example\nnext.example\n".into();
    common::feeds::check_now(&c, "agg").await;
    let e = entries(&c, "agg");
    assert!(
        e.iter().any(|x| x.1 == "seen-elsewhere.example"),
        "kept past the next download: {e:?}"
    );
    assert!(e.iter().any(|x| x.1 == "next.example"));
    // A downloaded feed's export imports as a manual feed, without its provider.
    let export = get(&c, "/feeds/agg/export").await.bytes().await.unwrap().to_vec();
    let doc: Value = serde_json::from_slice(&export).unwrap();
    assert_eq!(doc["feed"]["provider"], "agg");
    let (st, v) = import(&c, "/feeds/import?id=kept", export).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "kept", 1).await;
    let f = get_json(&c, "/feeds/kept").await;
    assert_eq!(f["provider"], Value::Null);
    assert_eq!(entries(&c, "kept").len(), entries(&c, "agg").len());
    let size = get_json(&c, "/feeds/agg/export-size").await;
    assert!(
        size["entries"].as_u64().unwrap() >= 3 && size["file_cap"].as_u64().unwrap() > 0,
        "{size}"
    );
}

/// #324: `picket-provider-run export`'s file (the runner's test writes the same) merged into an
/// `aggregate` provider feed gives its entries the runner's first-seen dates. An imported entry
/// the next download doesn't list stays open (dropped, for the feed's `expire_after`): the
/// runner's `--seen-since` leaves out lines its provider stopped listing long ago.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_run_export_dates_an_aggregate_feed() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("both.example\nlive.example\n")).await;
    let c = core_with(Some(&srv)).await;
    create_feed(
        &c,
        json!({"id": "agg", "name": "Agg", "provider": "http", "provider_config": {"url": format!("https://{HOST}/agg.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    runs_done(&c, "agg", 1).await;
    let file = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/provider-run/export.txt"
    ))
    .unwrap();
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", file).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "agg", 2).await;
    let dates = |c: &Core| -> Vec<(String, String)> {
        entries(c, "agg")
            .into_iter()
            .map(|(_, raw, first)| (raw, first))
            .collect()
    };
    let imported = dates(&c);
    assert_eq!(
        imported,
        [
            ("both.example".into(), "2021-06-01T00:00:00.000000Z".into()),
            ("live.example".into(), imported[1].1.clone()),
            ("new.example".into(), "2023-01-01T00:00:00.000000Z".into()),
            ("old.example".into(), "2022-03-01T00:00:00.000000Z".into()),
        ],
        "the earliest date wins over the feed's own download"
    );
    common::feeds::check_now(&c, "agg").await;
    assert_eq!(dates(&c), imported, "not listed by the next download, still open");
}

/// Blocks the heavy lane with a job waiting on the returned gate, and fills its queue (`fill`).
async fn block_heavy_lane_with(c: &Core, fill: bool) -> std::sync::Arc<tokio::sync::Notify> {
    use picket_core::scheduler::{HeavyLane, Priority};
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "block", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    wait_until("the blocking job", || async {
        c.state.scheduler.heavy.stats().running.as_deref() == Some("test:block")
    })
    .await;
    for i in 0..if fill { HeavyLane::CAP } else { 0 } {
        c.state
            .scheduler
            .heavy
            .submit_fn("test", &format!("{i}"), Priority::P3, || async { Ok(()) });
    }
    gate
}

async fn block_heavy_lane(c: &Core) -> std::sync::Arc<tokio::sync::Notify> {
    block_heavy_lane_with(c, true).await
}

async fn pending_imports(c: &Core) -> i64 {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row("SELECT count(*) FROM feed_imports", [], |r| r.get(0))?)
        })
        .await
        .unwrap()
}

async fn agg_feed(c: &Core) {
    create_feed(
        c,
        json!({"id": "agg", "name": "Agg", "provider": "http", "provider_config": {"url": format!("https://{HOST}/agg.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    runs_done(c, "agg", 1).await;
}

async fn put_feed(c: &Core, id: &str, f: impl FnOnce(&mut Value)) {
    let mut v = get_json(c, &format!("/feeds/{id}")).await;
    f(&mut v);
    let r = ui(c, Method::PUT, &format!("/feeds/{id}"))
        .json(&v)
        .send()
        .await
        .unwrap();
    let st = r.status();
    assert_eq!(st, StatusCode::OK, "{}", r.text().await.unwrap());
}

/// FP2 (feeds.md §4; README §2 Restarts): a provider-feed merge that the heavy lane can't queue
/// is still accepted durably (`feed_imports`), and is applied once the lane has room, or at the
/// next start.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_provider_import_survives_a_full_heavy_lane_and_a_restart() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    let gate = block_heavy_lane(&c).await;
    let dropped = c.state.scheduler.heavy.stats().dropped;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"imported.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["run_queued"], true);
    assert!(
        c.state.scheduler.heavy.stats().dropped > dropped,
        "the lane refused the import's job"
    );
    assert_eq!(pending_imports(&c).await, 1, "the accepted import is on disk");
    // The refused run is retried in a minute, from memory.
    wait_until("the in-memory retry", || async {
        c.state.feeds.import_retry_at("agg").is_some() && !c.state.feeds.is_busy("agg")
    })
    .await;
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.stats().queued == 0
    })
    .await;
    // What a start does with it, from the record alone.
    picket_core::feeds::resume_imports_now(&c.state).await;
    wait_until("the start to resume the import from its record", || async {
        entries(&c, "agg").iter().any(|e| e.1 == "imported.example") && !c.state.feeds.is_busy("agg")
    })
    .await;
    assert_eq!(pending_imports(&c).await, 0, "the run took its record with it");
    let run = get_json(&c, "/feeds/agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(
        (run["kind"].as_str(), run["status"].as_str()),
        (Some("import"), Some("accepted")),
        "{run}"
    );
}

/// FP5 (feeds.md §4): an import is bound to the feed it was checked against. One accepted
/// before the feed's format changed gets a rejected run (`import_stale`) and changes nothing; one
/// accepted before the feed was deleted and created again never reaches the new feed; one whose
/// check raced a format edit while it waited for the feed is refused (`409`).
#[tokio::test(flavor = "multi_thread")]
async fn an_import_is_bound_to_the_feed_and_settings_it_was_checked_against() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    // Accepted, then the format changes before its run, which waits in the lane. The lane has room
    // for the edit's run after it.
    let gate = block_heavy_lane_with(&c, false).await;
    let (st, v) = import(
        &c,
        "/feeds/agg/import?mode=merge",
        b"stale-format.example\n".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    put_feed(&c, "agg", |v| {
        v["format_options"] = json!({"domains_as": "subdomains"})
    })
    .await;
    wait_until("the edit", || async {
        c.state
            .feeds
            .def("agg")
            .is_some_and(|d| d.format_options.domains_as.is_some())
    })
    .await;
    gate.notify_one();
    // The import's run, and the one that reads the file with the new options: until that one has
    // ended, the next import would be refused.
    runs_done(&c, "agg", 3).await;
    assert_eq!(pending_imports(&c).await, 0);
    let items = get_json(&c, "/feeds/agg/runs?limit=10").await["items"].clone();
    let imp = items
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "import")
        .cloned()
        .unwrap_or_else(|| panic!("an import run: {items}"));
    assert_eq!(
        (imp["status"].as_str(), imp["gate"].as_str()),
        (Some("rejected"), Some("import_stale")),
        "{imp}"
    );
    assert!(
        !entries(&c, "agg").iter().any(|e| e.1.contains("stale-format")),
        "nothing checked under the old settings was ingested"
    );
    // Accepted, then the feed is deleted and created again under its id.
    let gate = block_heavy_lane(&c).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"old-feed.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.stats().queued == 0
    })
    .await;
    for path in ["/feeds/agg", "/feed-providers/agg"] {
        let r = ui(&c, Method::DELETE, path)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
    agg_feed(&c).await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    wait_until("the old import to go", || async {
        pending_imports(&c).await == 0
    })
    .await;
    // A run that took the old import would hold the feed and the heavy lane until it ended.
    wait_until("the feed's runs to end", || async {
        !c.state.feeds.is_busy("agg") && c.state.scheduler.heavy.idle()
    })
    .await;
    assert!(
        !entries(&c, "agg").iter().any(|e| e.1.contains("old-feed")),
        "the feed created again took the deleted one's import"
    );
    // A format edit while the import waits for the feed: refused when it would be accepted.
    let gate = block_heavy_lane_with(&c, false).await;
    put_feed(&c, "agg", |v| v["modes"]["ip"] = json!({"mode": "aggregate"})).await;
    wait_until("the feed busy with its re-ingest", || async {
        c.state.feeds.is_busy("agg")
    })
    .await;
    // The import's body is sent in two parts: the import is checked against the feed before its
    // body is read, and admitted when its body starts spooling into `staging/`.
    let (body_tx, body_rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
    let parts = futures_util::stream::unfold(body_rx, |mut rx| async move {
        let part = rx.recv().await?;
        Some((
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(part.as_bytes())),
            rx,
        ))
    });
    body_tx.send("raced").unwrap();
    let c2 = std::sync::Arc::new(c);
    let c3 = c2.clone();
    let req = tokio::spawn(async move {
        let r = ui(&c3, Method::POST, "/feeds/agg/import?mode=merge")
            .header("content-type", "text/plain")
            .body(reqwest::Body::wrap_stream(parts))
            .send()
            .await
            .unwrap();
        let st = r.status();
        (st, r.json::<Value>().await.unwrap_or(Value::Null))
    });
    wait_until("the import checked and its body arriving", || async {
        std::fs::read_dir(c2.state.data_dir.join("staging")).is_ok_and(|d| {
            d.filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().starts_with("feed-agg-"))
        })
    })
    .await;
    put_feed(&c2, "agg", |v| {
        v["format_options"] = json!({"domains_as": "subdomains"})
    })
    .await;
    wait_until("the edit", || async {
        c2.state
            .feeds
            .def("agg")
            .is_some_and(|d| d.format_options.domains_as.is_some())
    })
    .await;
    body_tx.send(".example\n").unwrap();
    drop(body_tx);
    gate.notify_one();
    let (st, v) = req.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(pending_imports(&c2).await, 0);
}

/// An edit of how a feed is read whose run the full heavy lane refuses is read a minute later, on
/// its own: until then the feed takes no import.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_met_a_full_heavy_lane_is_read_later() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let time = picket_core::clock::ManualTime::new();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            time: Some(time.clone()),
            ..Default::default()
        },
    )
    .await;
    agg_feed(&c).await;
    let gate = block_heavy_lane(&c).await;
    put_feed(&c, "agg", |v| {
        v["format_options"] = json!({"domains_as": "subdomains"})
    })
    .await;
    let edited = *c.state.config.subscribe().borrow();
    wait_until("the edit's run to be refused", || async {
        c.state.feeds.config_seen().get() >= edited && !c.state.feeds.is_busy("agg")
    })
    .await;
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.idle()
    })
    .await;
    assert_eq!(runs(&c, "agg").await, 1);
    let merge = || import(&c, "/feeds/agg/import?mode=merge", b"imported.example\n".to_vec());
    let (st, v) = merge().await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (StatusCode::CONFLICT, &json!("edit_waits")),
        "{v}"
    );
    time.advance(std::time::Duration::from_secs(60));
    runs_done(&c, "agg", 2).await;
    let (st, v) = merge().await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

async fn import_attempts(c: &Core) -> i64 {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT coalesce(sum(attempts), 0) FROM feed_imports",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// Once an import's publication was handed to the writer, its run follows even if the caller has
/// gone; a caller gone before that leaves nothing. Cancelled as its write waits for a held writer,
/// which another write can be taken for: tried again until one was published.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_caller_still_hands_a_published_import_to_its_run() {
    use picket_core::feeds::transfer::{self, ImportBody, Target};
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    let settled = || async {
        wait_until("the feed to settle", || async {
            !c.state.feeds.is_busy("agg") && pending_imports(&c).await == 0
        })
        .await;
    };
    for attempt in 0..10 {
        settled().await;
        let (go, held) = hold_writer(&c).await;
        let state = c.state.clone();
        let name = format!("after-cancel-{attempt}.example");
        let body = axum::body::Body::from(format!("{name}\n"));
        let caller = tokio::spawn(async move {
            transfer::import(
                &state,
                Target::Existing {
                    feed: "agg".into(),
                    replace: false,
                    base_version: None,
                    settings: Default::default(),
                },
                ImportBody::File,
                body,
                None,
                picket_core::config::Actor::ui(None),
            )
            .await
        });
        let queued = || async { c.state.feeds.is_busy("agg") && c.state.db.pending_writes() > 0 };
        wait_until("a write queued", queued).await;
        common::wait::poll_within(std::time::Duration::from_secs(1), || async {
            c.state.db.pending_writes() > 1
        })
        .await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        go.send(()).unwrap();
        held.await;
        settled().await;
        if entries(&c, "agg").iter().any(|e| e.1 == name) {
            return;
        }
        assert_eq!(runs(&c, "agg").await, 1, "a run without its import");
    }
    panic!("no import was published before its caller was cancelled");
}

#[tokio::test(flavor = "multi_thread")]
async fn queued_misp_merge_uses_list_type_even_with_an_unreadable_download_version() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| {
        Reply::ok(r#"{"type":"string","list":["live.example"]}"#)
    })
    .await;
    let c = core_with(Some(&srv)).await;
    create_feed(&c, json!({"id":"agg","name":"Agg","provider":"http","provider_config":{"url":format!("https://{HOST}/agg.json")},
        "format":"misp-warninglist","modes":{"dns":{"mode":"aggregate"}}})).await;
    runs_done(&c, "agg", 1).await;
    c.state.db.write(|db| {
        let changed = db.execute("UPDATE feed_runs SET version = CAST(x'80' AS TEXT) WHERE feed_id = 'agg' AND status = 'accepted'", [])?;
        assert_eq!(changed, 1);
        Ok::<_, anyhow::Error>(())
    }).await.unwrap();
    let (status, body) = import(
        &c,
        "/feeds/agg/import?mode=merge",
        br#"{"type":"string","list":["new.example"]}"#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    runs_done(&c, "agg", 2).await;
    assert_eq!(pending_imports(&c).await, 0);
    assert!(entries(&c, "agg").iter().any(|e| e.1 == "new.example"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_plain_import_is_refused_before_decoding_an_unrelated_misp_summary() {
    let edit = "UPDATE feed_runs SET parse_json = '[]', version = CAST(x'81' AS TEXT)
                WHERE feed_id = 'agg' AND status = 'accepted';
                UPDATE feeds SET format = 'misp-warninglist' WHERE id = 'agg'";
    queued_import_with_unreadable_evidence(false, edit).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_misp_import_rejects_unreadable_type_evidence_and_releases_the_slot() {
    queued_import_with_unreadable_evidence(
        true,
        "UPDATE feed_runs SET parse_json = CAST(x'80' AS TEXT) WHERE feed_id = 'agg' AND status = 'accepted'",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_import_ignores_a_discarded_downloads_resolution() {
    let edit = r#"UPDATE feed_runs SET status = 'rejected', gate = 'discarded',
                      resolution_json = CAST(x'80' AS TEXT) WHERE feed_id = 'agg';
                  UPDATE feeds SET intent_json = json_set(intent_json, '$.format_options.domains_as', 'subdomains') WHERE id = 'agg'"#;
    queued_import_with_unreadable_evidence(false, edit).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_import_ignores_the_hold_clock_for_a_rejected_download() {
    queued_import_with_unreadable_evidence(
        false,
        r#"UPDATE feed_runs SET status = 'rejected', gate = 'entries' WHERE feed_id = 'agg';
        UPDATE feed_state SET held_since = CAST(x'80' AS TEXT) WHERE feed_id = 'agg';
        UPDATE feeds SET intent_json = json_set(intent_json, '$.format_options.domains_as', 'subdomains') WHERE id = 'agg'"#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_import_rejection_keeps_readable_held_details_and_omits_unreadable_ones() {
    for (clock, expected_details) in [
        ("'2020-01-01T00:00:00.000000Z'", Some("held")),
        ("CAST(x'80' AS TEXT)", None),
    ] {
        let edit = format!(
            "UPDATE feed_runs SET status = 'held', gate = 'change_ratio' WHERE feed_id = 'agg';
             UPDATE feed_state SET held_since = {clock} WHERE feed_id = 'agg';
             UPDATE feeds SET intent_json = json_set(intent_json, '$.format_options.domains_as', 'subdomains') WHERE id = 'agg'"
        );
        let c = queued_import_with_unreadable_evidence(false, &edit).await;
        let details: String = c
            .state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT details_json FROM alerts WHERE dedupe_key = 'feed_held:agg'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        let details: Value = serde_json::from_str(&details).unwrap();
        let pending = details.get("pending_update");
        assert_eq!(pending.is_some(), expected_details.is_some());
        assert_eq!(pending.and_then(|p| p["status"].as_str()), expected_details);
    }
}

async fn queued_import_with_unreadable_evidence(misp: bool, edit: &str) -> Core {
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        if misp {
            Reply::ok(r#"{"type":"string","list":["live.example"]}"#)
        } else {
            Reply::ok("live.example\n")
        }
    })
    .await;
    let c = core_with(Some(&srv)).await;
    let content = if misp {
        create_feed(&c, json!({"id":"agg","name":"Agg","provider":"http","provider_config":{"url":format!("https://{HOST}/agg.json")},
            "format":"misp-warninglist","modes":{"dns":{"mode":"aggregate"}}})).await;
        runs_done(&c, "agg", 1).await;
        br#"{"type":"string","list":["stale-format.example"]}"#.to_vec()
    } else {
        agg_feed(&c).await;
        b"stale-format.example\n".to_vec()
    };
    let gate = block_heavy_lane(&c).await;
    let (status, body) = import(&c, "/feeds/agg/import?mode=merge", content).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    wait_until("the accepted import's run was refused", || async {
        !c.state.feeds.is_busy("agg")
    })
    .await;
    let edit = edit.to_owned();
    c.state
        .db
        .write(move |db| {
            db.execute_batch(&edit)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    gate.notify_one();
    wait_until("heavy lane is free", || async {
        let s = c.state.scheduler.heavy.stats();
        s.queued == 0 && s.running.is_none()
    })
    .await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    runs_done(&c, "agg", 2).await;
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND kind = 'import' AND gate = 'import_stale'",
            "agg"
        )
        .await,
        1
    );
    let alert = "SELECT count(*) FROM alerts WHERE feed_id = ?1 AND dedupe_key = 'feed_held:agg'
                 AND json_extract(details_json, '$.gate') = 'import_stale'";
    assert_eq!(count(&c, alert, "agg").await, 1);
    assert_eq!(pending_imports(&c).await, 0);
    c
}

/// Files under the feed stores and their staging directory.
fn store_files(c: &Core) -> usize {
    fn walk(p: &std::path::Path) -> usize {
        std::fs::read_dir(p).map_or(0, |d| {
            d.flatten()
                .map(|e| {
                    let p = e.path();
                    if p.is_dir() { walk(&p) } else { 1 }
                })
                .sum()
        })
    }
    let reg = c.state.entries.registry();
    walk(&reg.feeds_root()) + walk(&reg.staging())
}

/// An `aggregate` provider feed `agg` (a MISP warninglist of type `string`, or a plain list)
/// after its first run, and the body of an import into it.
async fn import_target(misp: bool) -> (TestServer, Core, Vec<u8>) {
    let srv = TestServer::start(&[HOST], move |_s: &Seen| {
        if misp {
            Reply::ok(r#"{"type":"string","list":["live.example"]}"#)
        } else {
            Reply::ok("live.example\n")
        }
    })
    .await;
    let c = core_with(Some(&srv)).await;
    let content = if misp {
        create_feed(&c, json!({"id":"agg","name":"Agg","provider":"http","provider_config":{"url":format!("https://{HOST}/agg.json")},
            "format":"misp-warninglist","modes":{"dns":{"mode":"aggregate"}}})).await;
        runs_done(&c, "agg", 1).await;
        br#"{"type":"string","list":["imported.example"]}"#.to_vec()
    } else {
        agg_feed(&c).await;
        b"imported.example\n".to_vec()
    };
    (srv, c, content)
}

/// An import into `agg` accepted and queued (its run waits behind the heavy lane, held), and a
/// job that runs it here instead.
async fn queued_import_job(
    c: &Core,
    body: Vec<u8>,
) -> (
    picket_core::feeds::ingest::IngestJob,
    std::sync::Arc<tokio::sync::Notify>,
) {
    let gate = block_heavy_lane_with(c, false).await;
    let (st, v) = import(c, "/feeds/agg/import?mode=merge", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (import, source_gen): (i64, Option<i64>) = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT id, source_gen FROM feed_imports WHERE feed_id = 'agg'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    let guard = picket_core::feeds::JobGuard::new(c.state.clone(), "agg");
    let job = picket_core::feeds::ingest::IngestJob::new(
        c.state.clone(),
        "agg",
        picket_core::feeds::ingest::Work::Import { import, source_gen },
        guard,
    );
    (job, gate)
}

/// The feed's newest import run: status, gate, blob and its settings' `domains_as`.
async fn import_run(c: &Core) -> (String, Option<String>, Option<String>, Option<String>) {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT status, gate, blob, json_extract(params_json, '$.domains_as') FROM feed_runs
                 WHERE feed_id = 'agg' AND kind = 'import' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?)
        })
        .await
        .unwrap()
}

/// The `feed_run` event item of the feed's import run (an event may carry other runs too).
async fn import_event(rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>) -> Value {
    loop {
        let ev = next_event(rx, "feed_run").await;
        if let Some(r) = ev["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["feed"] == "agg" && r["kind"] == "import")
        {
            return r.clone();
        }
    }
}

/// #136: an import's run is published only while its feed reads files as the import was checked
/// against, as the transaction that would publish it reads the stored configuration. An edit
/// while the run parsed and joined (here once its segment is written, just before its final
/// transaction) of the format, of the effective `format_options` (the stored intent alone), or
/// of a MISP warninglist's list type, or that type's evidence becoming unreadable, stores the run
/// rejected (`import_stale`) instead, once: nothing published, its segment removed, its record
/// gone, the rejection's alert and event. An edit that leaves the feed reading files alike
/// publishes it.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_is_published_only_while_its_feed_reads_it() {
    use picket_core::scheduler::{HeavyJob, Step};
    let accepted = "UPDATE feed_runs SET parse_json = {} WHERE feed_id = 'agg' AND status = 'accepted'";
    for (case, misp, edit, rejected) in [
        ("format", false, "UPDATE feeds SET format = 'hosts' WHERE id = 'agg'".to_string(), true),
        (
            "effective format_options",
            false,
            "UPDATE feeds SET intent_json = json_set(intent_json, '$.format_options.domains_as', 'subdomains') WHERE id = 'agg'".into(),
            true,
        ),
        ("MISP list type", true, accepted.replace("{}", "json_set(parse_json, '$.misp_type', 'cidr')"), true),
        ("unreadable MISP list type", true, accepted.replace("{}", "CAST(x'80' AS TEXT)"), true),
        ("a rename", false, "UPDATE feeds SET name = 'Renamed' WHERE id = 'agg'".into(), false),
    ] {
        let (_srv, c, content) = import_target(misp).await;
        let (mut job, gate) = queued_import_job(&c, content).await;
        let (files, entries_before) = (store_files(&c), entries(&c, "agg"));
        while !job.applied() {
            assert_eq!(job.step().await.unwrap(), Step::More, "{case}");
        }
        assert!(store_files(&c) > files, "{case}: the run's segment is placed");
        c.state
            .db
            .write(move |db| {
                db.execute_batch(&edit)?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let mut rx = c.state.events.subscribe();
        assert_eq!(job.step().await.unwrap(), Step::Done, "{case}");
        drop(job);
        let (status, gate_name, blob, _) = import_run(&c).await;
        let event = import_event(&mut rx).await;
        if rejected {
            assert_eq!(
                (status.as_str(), gate_name.as_deref(), blob),
                ("rejected", Some("import_stale"), None),
                "{case}"
            );
            assert_eq!((&event["status"], &event["gate"]), (&json!("rejected"), &json!("import_stale")), "{case}: {event}");
            assert_eq!(entries(&c, "agg"), entries_before, "{case}: nothing published");
            assert_eq!(store_files(&c), files, "{case}: its segment removed");
            let alert = "SELECT count(*) FROM alerts WHERE feed_id = ?1 AND dedupe_key = 'feed_held:agg'
                         AND json_extract(details_json, '$.gate') = 'import_stale'";
            assert_eq!(count(&c, alert, "agg").await, 1, "{case}");
        } else {
            assert_eq!((status.as_str(), gate_name), ("accepted", None), "{case}");
            assert_eq!(event["status"], "accepted", "{case}: {event}");
            assert!(entries(&c, "agg").iter().any(|e| e.1.contains("imported")), "{case}");
        }
        assert_eq!(
            count(&c, "SELECT count(*) FROM feed_runs WHERE feed_id = ?1 AND kind = 'import'", "agg").await,
            1,
            "{case}: one outcome"
        );
        assert_eq!(pending_imports(&c).await, 0, "{case}: its record is gone");
        gate.notify_one();
    }
}

/// #136: an import's run is set up for its feed as the transaction that registers the run reads
/// it. An edit of the effective `format_options` committed after the run's first read of the
/// feed and before that transaction (the core database's writer held, so the edit is queued
/// first) rejects the import (`import_stale`) under the settings that transaction read, never
/// parsing it under the earlier ones.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_run_is_set_up_for_its_feed_as_registered() {
    use picket_core::scheduler::{HeavyJob, Step};
    let (_srv, c, content) = import_target(false).await;
    let (mut job, gate) = queued_import_job(&c, content).await;
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (started_tx, started) = tokio::sync::oneshot::channel::<()>();
    let db = c.state.db.clone();
    let writer = tokio::spawn(async move {
        db.write(move |_| {
            started_tx.send(()).unwrap();
            held.recv().unwrap();
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    started.await.unwrap();
    let db = c.state.db.clone();
    let edit = tokio::spawn(async move {
        db.write(|db| {
            db.execute(
                "UPDATE feeds SET intent_json = json_set(intent_json, '$.format_options.domains_as', 'subdomains') WHERE id = 'agg'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
    });
    wait_until("the edit queued", || async { c.state.db.pending_writes() >= 1 }).await;
    let queued = c.state.db.pending_writes();
    // The run's first read sees the feed before the edit; its registration, queued after the
    // edit, sees it after.
    let setup = job.step();
    let registering = async {
        wait_until("the run's registration queued", || async {
            c.state.db.pending_writes() > queued
        })
        .await;
        release.send(()).unwrap();
    };
    let (step, ()) = tokio::join!(setup, registering);
    assert_eq!(step.unwrap(), Step::More);
    writer.await.unwrap().unwrap();
    edit.await.unwrap().unwrap();
    while job.step().await.unwrap() == Step::More {}
    drop(job);
    let (status, gate_name, blob, domains_as) = import_run(&c).await;
    assert_eq!(
        (status.as_str(), gate_name.as_deref(), blob, domains_as.as_deref()),
        ("rejected", Some("import_stale"), None, Some("subdomains"))
    );
    assert!(!entries(&c, "agg").iter().any(|e| e.1.contains("imported")));
    assert_eq!(pending_imports(&c).await, 0);
    gate.notify_one();
}

/// The early import check does not authorize registration after a concurrent format edit.
#[tokio::test(flavor = "multi_thread")]
async fn provider_import_rechecks_its_binding_after_preparing_the_file() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    let data = b"pending.example\n".to_vec();
    let digest = blake3::hash(&data).to_hex().to_string();
    let (status, body) = import_across(&c, "agg", data, |db| {
        db.execute("UPDATE feeds SET format = 'hosts' WHERE id = 'agg'", [])
    })
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(pending_imports(&c).await, 0);
    assert_eq!(
        count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &digest).await,
        0
    );
    assert!(!c.state.feeds.is_busy("agg"));
}

/// Q7 (README §2 Bounded; feeds.md §4; storage.md §4): a provider feed holds at most one
/// accepted import waiting for its run: while one waits (here refused by a full heavy lane, its
/// retry a minute away and the feed free), another is refused (`503`, nothing stored) instead of
/// piling up with its blob. A refusal of its run counts as an attempt, so retries are bounded.
/// Deleting the feed deletes its waiting import at once, which unpins its blob.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_feed_holds_one_waiting_import_and_deleting_it_drops_that_import() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    let gate = block_heavy_lane(&c).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"first.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    wait_until("the refused run's retry", || async {
        c.state.feeds.import_retry_at("agg").is_some() && !c.state.feeds.is_busy("agg")
    })
    .await;
    wait_until("the refusal counted", || async { import_attempts(&c).await >= 1 }).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"second.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"]["code"], "busy", "{v}");
    assert_eq!(pending_imports(&c).await, 1, "the second import isn't stored");
    let blob: String = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(db.query_row("SELECT blob FROM feed_imports", [], |r| r.get(0))?))
        .await
        .unwrap();
    for path in ["/feeds/agg", "/feed-providers/agg"] {
        let r = ui(&c, Method::DELETE, path)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
    assert_eq!(
        pending_imports(&c).await,
        0,
        "the deleted feed's waiting import goes with it"
    );
    let pinned: i64 = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_imports WHERE blob = ?1",
                [&blob],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(pinned, 0, "nothing pins its blob for retention");
    gate.notify_one();
}

async fn set_download_limit(c: &Core, mib: u32) {
    let reply = ui(c, Method::PUT, "/settings")
        .json(&json!({"feeds": {"max_download_mib": mib}}))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::OK, "{}", reply.text().await.unwrap());
}

/// Q7 (README §2 Bounded): accepted imports waiting for their runs hold at most four download
/// caps of blobs in all (`feeds.max_download_mib` 1 here: 4 MiB); an import past that is
/// refused (`503`) and stores nothing.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_imports_are_bounded_in_bytes() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}, "feeds": {"max_download_mib": 1}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&srv),
            ..Default::default()
        },
    )
    .await;
    for i in 1..=5 {
        create_feed(
            &c,
            json!({"id": format!("agg{i}"), "name": format!("Agg {i}"), "provider": "http",
                   "provider_config": {"url": format!("https://{HOST}/agg{i}.txt")},
                   "format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
        )
        .await;
        runs_done(&c, &format!("agg{i}"), 1).await;
    }
    let gate = block_heavy_lane(&c).await;
    for i in 1..=5 {
        // About 0.9 MiB each: within the download cap.
        let mut file = String::new();
        let mut n = 0;
        while file.len() < 900 * 1024 {
            file.push_str(&format!("i{i}-{n:07}.example\n"));
            n += 1;
        }
        let body = file.as_bytes().to_vec();
        let (st, v) = import(&c, &format!("/feeds/agg{i}/import?mode=merge"), body).await;
        if i <= 4 {
            assert_eq!(st, StatusCode::OK, "import {i}: {v}");
        } else {
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "import {i}: {v}");
            assert_eq!(v["error"]["code"], "busy", "{v}");

            // A higher limit admits the same upload to compression. Lowering it before
            // publication must preserve the four queued rows and release the new upload.
            set_download_limit(&c, 4).await;
            let (st, body) = import_across(&c, "agg5", file.into_bytes(), |db| {
                db.execute(
                    "UPDATE settings SET value_json = '1' WHERE key = 'feeds.max_download_mib'",
                    [],
                )
            })
            .await;
            set_download_limit(&c, 1).await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(body["error"]["code"], "busy", "{body}");
        }
    }
    assert_eq!(pending_imports(&c).await, 4);
    // A waiting import can outlive its registry row. Until its size is known, even a
    // small new upload cannot be admitted on the strength of a partial total.
    let removed = c
        .state
        .db
        .write(|db| {
            Ok::<_, anyhow::Error>(db.execute(
                "DELETE FROM blobs WHERE blake3 = (SELECT blob FROM feed_imports WHERE feed_id = 'agg1')",
                [],
            )?)
        })
        .await
        .unwrap();
    assert_eq!(removed, 1);
    let (st, body) = import(&c, "/feeds/agg5/import?mode=merge", b"x.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "busy");
    assert_eq!(pending_imports(&c).await, 4);
    // A refusal, early or late, holds nothing: the feed is free and its upload's staging files
    // are gone; once the size is known again, an import is admitted, once.
    async fn let_go(c: &Core) {
        wait_until("the refused upload to let go", || async {
            !c.state.feeds.is_busy("agg5")
                && std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count) == 0
        })
        .await;
    }
    /// The registry row of agg1's waiting import, as its stored file says.
    async fn restore(c: &Core) {
        let data_dir = c.state.data_dir.clone();
        c.state
            .db
            .write(move |db| {
                let b3: String =
                    db.query_row("SELECT blob FROM feed_imports WHERE feed_id = 'agg1'", [], |r| {
                        r.get(0)
                    })?;
                let size = std::io::copy(
                    &mut picket_core::blobs::open_text(&data_dir, &b3)?,
                    &mut std::io::sink(),
                )?;
                let tx = db.transaction()?;
                picket_core::blobs::register(&tx, &b3, "download", size, &picket_core::clock::host_now_ts())?;
                tx.commit()?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }
    let_go(&c).await;
    // Late: the size is known when the upload is admitted, and lost before it is published.
    restore(&c).await;
    let (st, body) = import_across(&c, "agg5", b"x.example\n".to_vec(), |db| {
        db.execute(
            "DELETE FROM blobs WHERE blake3 = (SELECT blob FROM feed_imports WHERE feed_id = 'agg1')",
            [],
        )
    })
    .await;
    assert_eq!(
        (st, &body["error"]["code"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!("busy")),
        "{body}"
    );
    assert_eq!(pending_imports(&c).await, 4);
    let_go(&c).await;
    let digest = blake3::hash(b"x.example\n").to_hex().to_string();
    assert_eq!(
        count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &digest).await,
        0
    );
    // Known again: admitted, once.
    restore(&c).await;
    let (st, body) = import(&c, "/feeds/agg5/import?mode=merge", b"x.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(pending_imports(&c).await, 5);
    assert_eq!(
        count(&c, "SELECT count(*) FROM feed_imports WHERE feed_id = ?1", "agg5").await,
        1
    );
    assert_eq!(
        count(&c, "SELECT count(*) FROM blobs WHERE blake3 = ?1", &digest).await,
        1
    );
    gate.notify_one();
}

/// A raw MISP list merged into a manual MISP feed whose first run gives it its list type only
/// after the merge was accepted (the heavy lane held until the merge's body is arriving) is still
/// taken: as at its acceptance, the import's own list type is held against the feed's applied
/// one only when both are known, and here they are the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_accepted_before_the_feeds_first_run_still_takes_its_list() {
    let c = core_with(None).await;
    let gate = block_heavy_lane_with(&c, false).await;
    let (st, v) = import(
        &c,
        "/feeds/import?id=bare",
        br#"{"name": "n", "type": "string", "list": ["x.example"]}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let version = v["version"].as_str().unwrap().to_string();
    assert_eq!(runs(&c, "bare").await, 0, "its first run waits");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
    let parts = futures_util::stream::unfold(rx, |mut rx| async move {
        let part = rx.recv().await?;
        Some((
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(part.as_bytes())),
            rx,
        ))
    });
    tx.send(r#"{"name": "n", "type": "string", "#).unwrap();
    let merge = ui(
        &c,
        Method::POST,
        &format!("/feeds/bare/import?mode=merge&base_version={version}"),
    )
    .header("content-type", "text/plain")
    .body(reqwest::Body::wrap_stream(parts))
    .send();
    let first_run = async {
        wait_until("the merge accepted, its body arriving", || async {
            std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count) > 0
        })
        .await;
        gate.notify_one();
        wait_until("the feed's first run", || async {
            runs(&c, "bare").await >= 1 && !c.state.feeds.is_busy("bare")
        })
        .await;
        // The run gave the feed its list type: without one the merge is taken either way.
        let applied = c
            .state
            .db
            .read(|db| Ok::<_, anyhow::Error>(picket_core::feeds::store::applied_misp_type(db, "bare")?))
            .await
            .unwrap();
        assert_eq!(
            applied.as_deref(),
            Some("string"),
            "the first run applied the list type"
        );
        tx.send(r#""list": ["y.example"]}"#).unwrap();
        drop(tx);
    };
    let (r, ()) = tokio::join!(merge, first_run);
    let r = r.unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st, StatusCode::OK, "{v}");
    let file = get_json(&c, "/feeds/bare/file").await;
    let content = file["content"].as_str().unwrap();
    assert!(
        content.contains("x.example") && content.contains("y.example"),
        "{content}"
    );
}

async fn import_ids(c: &Core) -> Vec<(i64, String)> {
    c.state
        .db
        .read(|db| {
            let mut st = db.prepare("SELECT id, feed_id FROM feed_imports ORDER BY id")?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap()
}

/// Z1 (feeds.md §4; storage.md §4): an import's cleanup is bound to its own record. A feed's
/// import is queued behind a busy heavy lane, the feed is deleted, and another feed's import is
/// accepted: its record never takes the deleted import's id (ids are never reused), and when the
/// deleted feed's queued job starts and finds its feed gone, the other feed's accepted import
/// survives and is applied.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_feeds_queued_import_never_removes_another_feeds_import() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    create_feed(
        &c,
        json!({"id": "other", "name": "Other", "provider": "http", "provider_config": {"url": format!("https://{HOST}/other.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    runs_done(&c, "other", 1).await;
    let gate = block_heavy_lane_with(&c, false).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"deleted.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let old = import_ids(&c).await;
    assert_eq!(old.len(), 1, "{old:?}");
    let r = ui(&c, Method::DELETE, "/feeds/agg")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(pending_imports(&c).await, 0);
    let (st, v) = import(&c, "/feeds/other/import?mode=merge", b"kept.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let new = import_ids(&c).await;
    assert_eq!(new.len(), 1, "{new:?}");
    assert!(
        new[0].0 > old[0].0,
        "an import id is never reused: {old:?} then {new:?}"
    );
    gate.notify_one();
    wait_until("both jobs finish", || async {
        c.state.scheduler.heavy.stats().queued == 0
            && c.state.scheduler.heavy.stats().running.is_none()
            && !c.state.feeds.is_busy("other")
            && pending_imports(&c).await == 0
    })
    .await;
    assert!(
        entries(&c, "other").iter().any(|e| e.1 == "kept.example"),
        "the deleted feed's queued job removed the other feed's accepted import"
    );
}

/// Z4 (README §2 "dropped and counted"; feeds.md §4): an accepted import whose run the full heavy
/// lane keeps refusing is dropped after its attempts, and the drop is a rejected import run in
/// the feed's runs (gate `import_dropped`) whose reason says the heavy lane was full, never that
/// a run failed that didn't start; one whose run starts only once its attempts are spent says
/// the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_dropped_after_its_attempts_is_a_rejected_run_that_says_why() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    let refusals = |n: i64| {
        let c = &c;
        async move {
            for i in 1..n {
                wait_until("the refusal counted", || async {
                    import_attempts(c).await >= i && !c.state.feeds.is_busy("agg")
                })
                .await;
                // As at a start: the pending import's run is queued again (and refused again).
                picket_core::feeds::resume_imports_now(&c.state).await;
            }
        }
    };
    let import_runs = || async {
        let items = get_json(&c, "/feeds/agg/runs?limit=20").await["items"].clone();
        items
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["kind"] == "import")
            .cloned()
            .collect::<Vec<_>>()
    };
    // Refused every time: dropped once its attempts are spent, as a rejected run.
    let gate = block_heavy_lane(&c).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"refused.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    refusals(picket_core::feeds::ingest::MAX_IMPORT_ATTEMPTS + 1).await;
    wait_until("the import dropped", || async {
        pending_imports(&c).await == 0 && !import_runs().await.is_empty()
    })
    .await;
    let runs = import_runs().await;
    assert_eq!(runs.len(), 1, "{runs:?}");
    let run = &runs[0];
    assert_eq!(
        (run["status"].as_str(), run["gate"].as_str()),
        (Some("rejected"), Some("import_dropped")),
        "{run}"
    );
    let reason = run["error"].as_str().unwrap_or_default();
    assert!(reason.contains("heavy lane was full"), "{reason}");
    assert!(!reason.contains("failed"), "no run of it started: {reason}");
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.stats().queued == 0 && c.state.scheduler.heavy.stats().running.is_none()
    })
    .await;
    assert!(
        !entries(&c, "agg").iter().any(|e| e.1.contains("refused")),
        "nothing of the dropped import was ingested"
    );
    // Refused until its attempts are spent, then started: rejected at its start, saying why.
    let gate = block_heavy_lane(&c).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"late.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    refusals(picket_core::feeds::ingest::MAX_IMPORT_ATTEMPTS).await;
    wait_until("the last refusal counted", || async {
        import_attempts(&c).await >= picket_core::feeds::ingest::MAX_IMPORT_ATTEMPTS
            && !c.state.feeds.is_busy("agg")
    })
    .await;
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.stats().queued == 0
    })
    .await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    wait_until("the late import's run", || async {
        pending_imports(&c).await == 0 && import_runs().await.len() == 2 && !c.state.feeds.is_busy("agg")
    })
    .await;
    let run = import_runs().await[0].clone();
    assert_eq!(
        (run["status"].as_str(), run["gate"].as_str()),
        (Some("rejected"), Some("import_dropped")),
        "{run}"
    );
    let reason = run["error"].as_str().unwrap_or_default();
    assert!(reason.contains("heavy lane was full 10 times"), "{reason}");
    assert!(
        !reason.contains("failed"),
        "no earlier run of it started: {reason}"
    );
}

/// The `issues[0].field` of a refusal.
fn field(v: &Value) -> Option<&str> {
    v["error"]["issues"][0]["field"].as_str()
}

/// F1 (feeds.md §4: a new feed's settings come from the export; api.md §7: another format,
/// `format_options` or MISP list type is `422`): a query setting that differs from what an
/// export declares is refused, naming the field, for a JSON export, a file export's header and a
/// MISP export; one equal to it is fine; an import into an existing feed refuses a setting that
/// isn't the feed's own. A plain list file and a bare MISP list keep taking the query's settings.
#[tokio::test(flavor = "multi_thread")]
async fn query_settings_never_override_an_export() {
    let c = core_with(None).await;
    create_feed(
        &c,
        json!({"id": "src", "name": "Source", "format": "adblock", "category": "security",
               "rule_policy": {"redirects": "drop"}}),
    )
    .await;
    save(&c, "src", "||a.example^\n").await;
    runs_done(&c, "src", 1).await;
    let export = get(&c, "/feeds/src/export").await.bytes().await.unwrap().to_vec();
    let text = get(&c, "/feeds/src/export?as=file").await.text().await.unwrap();
    let text_body = text.as_bytes().to_vec();
    for (query, f) in [
        ("format=hosts", "format"),
        ("category=privacy", "category"),
        ("domains_as=subdomains", "format_options"),
        ("redirects=keep", "rule_policy"),
    ] {
        for (kind, body) in [("JSON export", &export), ("file export", &text_body)] {
            let (st, v) = import(&c, &format!("/feeds/import?id=x&{query}"), body.clone()).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{kind} {query}: {v}");
            assert_eq!(field(&v), Some(f), "{kind} {query}: {v}");
        }
    }
    assert!(c.state.feeds.def("x").is_none(), "nothing was created");
    // Equal to what the export declares: fine.
    let (st, v) = import(
        &c,
        "/feeds/import?id=same&format=adblock&category=security&redirects=drop&client_rules=keep",
        export.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = import(
        &c,
        "/feeds/import?id=same2&format=adblock&category=security",
        text_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let f = get_json(&c, "/feeds/same2").await;
    assert_eq!(
        (
            f["format"].as_str(),
            f["category"].as_str(),
            f["rule_policy"]["redirects"].as_str()
        ),
        (Some("adblock"), Some("security"), Some("drop")),
        "{f}"
    );
    // A MISP export: its format is misp-warninglist whatever the query or the target says.
    create_feed(
        &c,
        json!({"id": "w", "name": "W", "format": "misp-warninglist", "category": "privacy"}),
    )
    .await;
    save(
        &c,
        "w",
        r#"{"name": "w", "type": "hostname", "list": ["a.example"]}"#,
    )
    .await;
    runs_done(&c, "w", 1).await;
    let misp = get(&c, "/feeds/w/export?as=file").await.text().await.unwrap();
    let misp_body = misp.as_bytes().to_vec();
    let (st, v) = import(&c, "/feeds/import?id=w2&format=adblock", misp_body.clone()).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(field(&v), Some("format"), "{v}");
    let (st, v) = import(&c, "/feeds/import?id=w2&category=security", misp_body.clone()).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(field(&v), Some("category"), "{v}");
    let v1 = get_json(&c, "/feeds/same/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, v) = import(
        &c,
        &format!("/feeds/same/import?mode=merge&base_version={v1}"),
        misp_body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a MISP export into an adblock feed: {v}"
    );
    // Into an existing feed: a format in the query must be the feed's; settings don't apply.
    let plain = b"b.example\n".to_vec();
    let (st, v) = import(
        &c,
        &format!("/feeds/same/import?mode=merge&base_version={v1}&format=hosts"),
        plain.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(field(&v), Some("format"), "{v}");
    let (st, v) = import(
        &c,
        &format!("/feeds/same/import?mode=merge&base_version={v1}&category=privacy"),
        plain.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(field(&v), Some("category"), "{v}");
    let (st, v) = import(
        &c,
        &format!(
            "/feeds/same/import?mode=merge&base_version={v1}&format=adblock&category=security&redirects=drop&strict_hostnames=false"
        ),
        plain,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "settings equal to the feed's: {v}");
    // A bare MISP list takes the query's settings.
    let (st, v) = import(
        &c,
        "/feeds/import?id=bare&category=security&redirects=drop&strict_hostnames=true",
        r#"{"name": "n", "type": "string", "list": ["x.example"]}"#
            .as_bytes()
            .to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let f = get_json(&c, "/feeds/bare").await;
    assert_eq!(f["format_options"]["strict_hostnames"], true);
    let version = v["version"].as_str().unwrap();
    let (status, result) = import(
        &c,
        &format!("/feeds/bare/import?mode=merge&base_version={version}&strict_hostnames=true"),
        br#"{"name":"n","type":"string","list":["y.example"]}"#.to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "raw MISP inherits the target's hostname policy: {result}"
    );
    assert_eq!(
        (
            f["format"].as_str(),
            f["category"].as_str(),
            f["rule_policy"]["redirects"].as_str()
        ),
        (Some("misp-warninglist"), Some("security"), Some("drop")),
        "{f}"
    );
}

/// `POST feeds/import` takes `rule_policy` (one switch per parameter) for a plain list file,
/// validated as the feed's own fields.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_list_import_takes_rule_policy() {
    let c = core_with(None).await;
    let list = b"a.example\n".to_vec();
    let (st, v) = import(
        &c,
        "/feeds/import?id=p&format=plain&category=security&redirects=drop&client_rules=drop",
        list.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let f = get_json(&c, "/feeds/p").await;
    assert_eq!(
        f["rule_policy"],
        json!({"redirects": "drop", "client_rules": "drop", "browser_changes": "keep"}),
        "{f}"
    );
    // Defaults: a manual feed keeps all three.
    let (st, v) = import(&c, "/feeds/import?id=p3", list.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let f = get_json(&c, "/feeds/p3").await;
    assert_eq!(
        f["rule_policy"],
        json!({"redirects": "keep", "client_rules": "keep", "browser_changes": "keep"}),
        "{f}"
    );
    let (st, _) = import(&c, "/feeds/import?id=p5&redirects=maybe", list).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "an unknown switch value");
}

/// #144 (api.md §7): an import's media type alone says what it is. A feed export is JSON; a file
/// (a file export, a MISP list, a plain list) is `text/plain` or `application/octet-stream`. A
/// JSON body that isn't an export (a MISP list, the old `{"file": …}`) or an export sent as a
/// file is 422, another type 415. A file body has the download cap (413 past it, as sent or
/// decompressed); an export may be 32 times it. Nothing is created on a refusal.
#[tokio::test(flavor = "multi_thread")]
async fn imports_are_told_apart_by_media_type() {
    let c = common::start_core(Some(
        json!({"web": {"tls": "off"}, "feeds": {"max_download_mib": 1}}),
    ))
    .await;
    let misp = r#"{"name": "n", "type": "hostname", "list": ["a.example", "b.example"]}"#;
    // A MISP list is a file, whichever file type says so; gzip allowed.
    let (st, v) = import_as(&c, "/feeds/import?id=m1", "application/octet-stream", misp.into()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, misp.as_bytes()).unwrap();
    let r = ui(&c, Method::POST, "/feeds/import?id=m2")
        .header("content-type", "text/plain; charset=UTF-8")
        .header("content-encoding", "gzip")
        .body(gz.finish().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    assert_eq!(get_json(&c, "/feeds/m2").await["format"], "misp-warninglist");
    let export = get(&c, "/feeds/m1/export").await.bytes().await.unwrap().to_vec();
    let big = "x.example\n".repeat(110_000);
    for (ct, body, status, says) in [
        (
            "application/json",
            misp.as_bytes().to_vec(),
            422,
            "a MISP list included",
        ),
        (
            "application/json",
            br#"{"file": "a.example\n"}"#.to_vec(),
            422,
            "feed export",
        ),
        ("text/plain", export.clone(), 422, "feed export"),
        (
            "application/octet-stream",
            b"\xff\xfe".to_vec(),
            422,
            "line 1 isn't UTF-8",
        ),
        (
            "multipart/form-data; boundary=x",
            b"a.example\n".to_vec(),
            415,
            "application/json",
        ),
        (
            "text/plain",
            big.clone().into_bytes(),
            413,
            "raise feeds.max_download_mib",
        ),
    ] {
        let (st, v) = import_as(&c, "/feeds/import?id=refused&format=plain", ct, body).await;
        assert_eq!(st.as_u16(), status, "{ct}: {v}");
        assert!(v.to_string().contains(says), "{ct}: {v}");
    }
    assert_eq!(get(&c, "/feeds/refused").await.status(), StatusCode::NOT_FOUND);
    // An export past the file cap is within its own (the file it makes fits the cap).
    let entries: Vec<Value> = (0..60_000)
        .map(|i| json!({"raw": format!("x{i}.example"), "first_seen_at": null}))
        .collect();
    // Written by hand: an export's first key is picket_feed_export (json! sorts keys).
    let body = format!(
        r#"{{"picket_feed_export": 1, "feed": {{"id": "e", "format": "plain"}}, "entries": {}}}"#,
        Value::from(entries)
    )
    .into_bytes();
    assert!(body.len() > 1024 * 1024);
    let (st, v) = import_as(&c, "/feeds/import?id=e", "application/json", body).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
}

/// The applied MISP list type of `feed`.
async fn applied_type(c: &Core, feed: &'static str) -> Option<String> {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(picket_core::feeds::store::applied_misp_type(db, feed)?))
        .await
        .unwrap()
}

/// An untyped MISP list replacing a manual MISP feed's file, accepted before the feed's first run
/// gives it its list type (the heavy lane held until the replacement's body is arriving), is
/// refused once that run has applied the type: stored, it would leave the feed a file the MISP
/// parser reads no rules from.
#[tokio::test(flavor = "multi_thread")]
async fn an_untyped_replacement_is_refused_once_the_feeds_first_run_types_it() {
    let c = core_with(None).await;
    let gate = block_heavy_lane_with(&c, false).await;
    let (st, v) = import(
        &c,
        "/feeds/import?id=bare",
        br#"{"name": "n", "type": "string", "list": ["x.example"]}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let version = v["version"].as_str().unwrap().to_string();
    assert_eq!(runs(&c, "bare").await, 0, "its first run waits");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
    let parts = futures_util::stream::unfold(rx, |mut rx| async move {
        let part = rx.recv().await?;
        Some((
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(part.as_bytes())),
            rx,
        ))
    });
    tx.send(r#"{"name": "n", "#).unwrap();
    let replace = ui(
        &c,
        Method::POST,
        &format!("/feeds/bare/import?mode=replace&base_version={version}"),
    )
    .header("content-type", "text/plain")
    .body(reqwest::Body::wrap_stream(parts))
    .send();
    let first_run = async {
        wait_until("the replacement accepted, its body arriving", || async {
            std::fs::read_dir(c.state.data_dir.join("staging")).map_or(0, Iterator::count) > 0
        })
        .await;
        gate.notify_one();
        runs_done(&c, "bare", 1).await;
        assert_eq!(applied_type(&c, "bare").await.as_deref(), Some("string"));
        tx.send(r#""list": ["y.example"]}"#).unwrap();
        drop(tx);
    };
    let (r, ()) = tokio::join!(replace, first_run);
    let r = r.unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    let file = get_json(&c, "/feeds/bare/file").await;
    assert_eq!(file["version"].as_str(), Some(version.as_str()), "{file}");
}

/// A merge into a manual MISP feed builds its list from the feed's current file and keeps that
/// file's type, so it is held against that type, not only the applied run's: a newer save of
/// another type whose run hasn't applied yet refuses a merge of the applied type (`422`), and the
/// file stays as saved. An untyped list is refused into a feed whose type is known.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_is_held_against_the_current_files_list_type() {
    let c = core_with(None).await;
    let (st, v) = import(
        &c,
        "/feeds/import?id=bare",
        br#"{"name": "n", "type": "string", "list": ["x.example"]}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "bare", 1).await;
    let gate = block_heavy_lane_with(&c, false).await;
    save(&c, "bare", r#"{"type": "hostname", "list": ["h.example"]}"#).await;
    let version = get_json(&c, "/feeds/bare/file").await["version"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        applied_type(&c, "bare").await.as_deref(),
        Some("string"),
        "the save's run waits"
    );
    for body in [
        br#"{"name": "n", "type": "string", "list": ["y.example"]}"#.as_slice(),
        br#"{"name": "n", "list": ["y.example"]}"#.as_slice(),
    ] {
        let (st, v) = import(
            &c,
            &format!("/feeds/bare/import?mode=merge&base_version={version}"),
            body.to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    }
    let file = get_json(&c, "/feeds/bare/file").await;
    assert_eq!(file["version"].as_str(), Some(version.as_str()), "{file}");
    gate.notify_one();
}

/// F3 (feeds.md §1, api.md §7): saves, appends and imports into manual feeds return the file's
/// `saved_at` beside its version; the run that reads the file carries it as `updated_at`, and
/// `GET feeds/{id}/file` gives the same.
#[tokio::test(flavor = "multi_thread")]
async fn manual_writes_return_saved_at_which_the_run_carries() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "m", "name": "M", "format": "adblock"})).await;
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body("||a.example^\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let saved: Value = r.json().await.unwrap();
    let at = saved["saved_at"].as_str().expect("saved_at").to_string();
    runs_done(&c, "m", 1).await;
    let file = get_json(&c, "/feeds/m/file").await;
    assert_eq!(file["saved_at"].as_str(), Some(at.as_str()));
    let run = get_json(&c, "/feeds/m/runs?limit=1").await["items"][0].clone();
    assert_eq!(run["updated_at"].as_str(), Some(at.as_str()), "{run}");
    assert_eq!(run["version"], saved["version"], "{run}");
    // An append: a new save.
    let r = ui(&c, Method::POST, "/feeds/m/file/lines")
        .json(&json!({"lines": ["||b.example^"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let appended: Value = r.json().await.unwrap();
    let at2 = appended["saved_at"].as_str().expect("saved_at").to_string();
    assert_ne!(at2, at);
    runs_done(&c, "m", 2).await;
    let run = get_json(&c, "/feeds/m/runs?limit=1").await["items"][0].clone();
    assert_eq!(run["updated_at"].as_str(), Some(at2.as_str()), "{run}");
    // An unchanged save gives the current file's.
    let v = appended["version"].as_str().unwrap();
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .base_version(v)
        .header("content-type", "text/plain")
        .body("||a.example^\n||b.example^\n".to_string())
        .send()
        .await
        .unwrap();
    let same: Value = r.json().await.unwrap();
    assert_eq!(same["changed"], false, "{same}");
    assert_eq!(same["saved_at"].as_str(), Some(at2.as_str()), "{same}");
    // An import into a new manual feed and into an existing one.
    let (st, v) = import(&c, "/feeds/import?id=n", b"||c.example^\n".to_vec()).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    runs_done(&c, "n", 1).await;
    let run = get_json(&c, "/feeds/n/runs?limit=1").await["items"][0].clone();
    assert_eq!(run["updated_at"], v["saved_at"], "{run} {v}");
    let mv = appended["version"].as_str().unwrap();
    let (st, v) = import(
        &c,
        &format!("/feeds/m/import?mode=merge&base_version={mv}"),
        b"||d.example^\n".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["saved_at"].is_string(), "{v}");
    assert_eq!(get_json(&c, "/feeds/m/file").await["saved_at"], v["saved_at"]);
}

/// The next UI event of `kind` (api.md §7 UI WebSocket), within 30 s.
async fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    kind: &str,
) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            match rx.recv().await {
                Ok(e) if e.kind == kind => return e.data,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("events closed: {e}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} event"))
}

/// The next coalesced `feed_run` event's item for a run of `feed` (api.md §7: each event lists
/// the runs stored since the previous one).
async fn next_run_of(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
    feed: &str,
) -> Value {
    loop {
        let ev = next_event(rx, "feed_run").await;
        assert!(
            ev["stored"].as_u64().unwrap() >= ev["runs"].as_array().unwrap().len() as u64,
            "{ev}"
        );
        if let Some(run) = ev["runs"].as_array().unwrap().iter().find(|r| r["feed"] == feed) {
            return run.clone();
        }
    }
}

/// F4 and F5 (feeds.md §1, api.md §7): a manual feed's status gives its file's `version` and
/// `saved_at` without the content, and the retry core makes after a full heavy lane refused its
/// run (`manual_retry_at`), so "no run yet" differs from "no run coming"; the `feed_run` event
/// carries the run's `version` and, for a manual feed, `saved_at`.
#[tokio::test(flavor = "multi_thread")]
async fn manual_status_and_feed_run_events_carry_version_and_saved_at() {
    let body = std::sync::Arc::new(std::sync::Mutex::new("live.example\n".to_string()));
    let b2 = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(b2.lock().unwrap().clone())).await;
    let c = core_with(Some(&srv)).await;
    create_feed(&c, json!({"id": "m", "name": "M", "format": "adblock"})).await;
    let st = get_json(&c, "/feeds/m/status").await;
    assert_eq!(
        (st["version"].clone(), st["saved_at"].clone()),
        (Value::Null, Value::Null),
        "{st}"
    );
    let mut rx = c.state.events.subscribe();
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .header("content-type", "text/plain")
        .body("||a.example^\n".to_string())
        .send()
        .await
        .unwrap();
    let saved: Value = r.json().await.unwrap();
    let ev = next_run_of(&mut rx, "m").await;
    assert_eq!(ev["version"], saved["version"], "{ev}");
    assert_eq!(ev["saved_at"], saved["saved_at"], "{ev}");
    runs_done(&c, "m", 1).await;
    let st = get_json(&c, "/feeds/m/status").await;
    assert_eq!(st["version"], saved["version"], "{st}");
    assert_eq!(st["saved_at"], saved["saved_at"], "{st}");
    assert_eq!(st["manual_retry_at"], Value::Null, "{st}");
    // A full heavy lane refuses the next save's run: the status shows the retry coming.
    let gate = block_heavy_lane(&c).await;
    let r = ui(&c, Method::PUT, "/feeds/m/file")
        .base_version(&saved["version"])
        .header("content-type", "text/plain")
        .body("||a.example^\n||b.example^\n".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let saved2: Value = r.json().await.unwrap();
    wait_until("the refused run's retry", || async {
        c.state.feeds.manual_retry("m").is_some() && !c.state.feeds.is_busy("m")
    })
    .await;
    let st = get_json(&c, "/feeds/m/status").await;
    assert!(st["manual_retry_at"].is_string(), "{st}");
    assert_eq!(
        st["version"], saved2["version"],
        "the file's version without a run: {st}"
    );
    assert_eq!(st["busy"], false, "{st}");
    gate.notify_one();
    wait_until("the heavy lane to drain", || async {
        c.state.scheduler.heavy.stats().queued == 0
    })
    .await;
    c.state.feeds.retry_manual("m", Timestamp::now());
    runs_done(&c, "m", 2).await;
    let st = get_json(&c, "/feeds/m/status").await;
    assert_eq!(st["manual_retry_at"], Value::Null, "{st}");
    assert_eq!(st["latest_run"]["version"], saved2["version"], "{st}");
    // A provider feed's run event: its version, no saved_at.
    agg_feed(&c).await;
    let st = get_json(&c, "/feeds/agg/status").await;
    assert_eq!(
        (st["version"].clone(), st["saved_at"].clone()),
        (Value::Null, Value::Null),
        "{st}"
    );
    let mut rx = c.state.events.subscribe();
    *body.lock().unwrap() = "live.example\nmore.example\n".to_string();
    common::feeds::check_provider(&c, "agg").await;
    let ev = next_run_of(&mut rx, "agg").await;
    assert!(ev["version"].is_string(), "{ev}");
    assert!(ev["saved_at"].is_null(), "{ev}");
}

/// X1 (feeds.md §4: a `.txt` export's header declares its settings; api.md §7: another format
/// → `422`): a line-format file export is read as one whatever format the query or the target
/// expects, so it is never taken for a MISP list. As a new feed with `format=misp-warninglist`
/// it is refused naming `format` (nothing created); replacing or merging a MISP feed's file
/// with it is refused and leaves the file as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_line_format_export_is_never_read_as_a_misp_list() {
    let c = core_with(None).await;
    create_feed(
        &c,
        json!({"id": "src", "name": "Source", "format": "adblock", "category": "security",
               "rule_policy": {"redirects": "drop"}}),
    )
    .await;
    save(&c, "src", "||a.example^\n||b.example^\n").await;
    runs_done(&c, "src", 1).await;
    let text = get(&c, "/feeds/src/export?as=file").await.text().await.unwrap();
    let text_body = text.as_bytes().to_vec();
    for query in [
        "id=m1&format=misp-warninglist&category=privacy",
        "id=m1&format=misp-warninglist",
    ] {
        let (st, v) = import(&c, &format!("/feeds/import?{query}"), text_body.clone()).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{query}: {v}");
        assert_eq!(field(&v), Some("format"), "{query}: {v}");
    }
    assert!(c.state.feeds.def("m1").is_none(), "nothing was created");
    create_feed(&c, json!({"id": "w", "name": "W", "format": "misp-warninglist"})).await;
    save(
        &c,
        "w",
        r#"{"name": "w", "type": "hostname", "list": ["a.example"]}"#,
    )
    .await;
    runs_done(&c, "w", 1).await;
    let before = get_json(&c, "/feeds/w/file").await;
    let v1 = before["version"].as_str().unwrap().to_string();
    for mode in ["replace", "merge"] {
        let (st, v) = import(
            &c,
            &format!("/feeds/w/import?mode={mode}&base_version={v1}"),
            text_body.clone(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{mode} a MISP feed with an adblock export: {v}"
        );
    }
    let after = get_json(&c, "/feeds/w/file").await;
    assert_eq!(after["version"], before["version"], "the file is unchanged");
    assert_eq!(after["content"], before["content"]);
}

/// #195: a `plain` feed without `domains_as` reads its file like one with `exact`, so exports
/// of either merge into the other, both export forms; `subdomains` reads it differently and
/// is refused either way. Spelling the default out is no format change: no re-ingest.
#[tokio::test(flavor = "multi_thread")]
async fn plain_options_that_read_alike_are_the_same_setting() {
    let c = core_with(None).await;
    for (id, opts) in [
        ("omitted", json!({})),
        ("exact", json!({"domains_as": "exact"})),
        ("subs", json!({"domains_as": "subdomains"})),
    ] {
        create_feed(
            &c,
            json!({"id": id, "name": id, "format": "plain", "format_options": opts}),
        )
        .await;
        save(&c, id, &format!("{id}.example\n")).await;
        runs_done(&c, id, 1).await;
    }
    let exports = |id: &'static str| {
        let c = &c;
        async move {
            let json = get(c, &format!("/feeds/{id}/export"))
                .await
                .bytes()
                .await
                .unwrap()
                .to_vec();
            let file = get(c, &format!("/feeds/{id}/export?as=file"))
                .await
                .bytes()
                .await
                .unwrap()
                .to_vec();
            [json, file]
        }
    };
    let merge = |from: &'static str, into: &'static str, body: Vec<u8>| {
        let c = &c;
        async move {
            let v = get_json(c, &format!("/feeds/{into}/file")).await["version"]
                .as_str()
                .unwrap()
                .to_string();
            let (st, v) = import(
                c,
                &format!("/feeds/{into}/import?mode=merge&base_version={v}"),
                body,
            )
            .await;
            (st, format!("{from} into {into}: {v}"))
        }
    };
    for (from, into) in [("omitted", "exact"), ("exact", "omitted")] {
        for body in exports(from).await {
            let (st, what) = merge(from, into, body).await;
            assert_eq!(st, StatusCode::OK, "{what}");
        }
    }
    for (from, into) in [
        ("subs", "omitted"),
        ("subs", "exact"),
        ("omitted", "subs"),
        ("exact", "subs"),
    ] {
        for body in exports(from).await {
            let (st, what) = merge(from, into, body).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{what}");
        }
    }
    common::settled(&c).await;
    let before = runs(&c, "omitted").await;
    put_feed(&c, "omitted", |v| {
        v["format_options"] = json!({"domains_as": "exact"})
    })
    .await;
    common::settled(&c).await;
    assert_eq!(runs(&c, "omitted").await, before, "no re-ingest");
    put_feed(&c, "omitted", |v| {
        v["format_options"] = json!({"domains_as": "subdomains"})
    })
    .await;
    runs_done(&c, "omitted", before + 1).await;
}

/// X7 (Z1; feeds.md §4, storage.md §4): a queued import job's cleanup is bound to its record's
/// id, feed and source generation, not to the id alone. Another feed's accepted import record
/// is moved onto the deleted feed's old import id (as ids could meet after a restore of an
/// older core.db); when the deleted feed's queued job (it runs first) finds its feed gone, it
/// leaves that record alone, so the record is applied (by the other feed's run of its oldest
/// pending import once its own job found nothing, else as at a start).
#[tokio::test(flavor = "multi_thread")]
async fn an_import_cleanup_never_removes_another_feeds_record_with_the_same_id() {
    let srv = TestServer::start(&[HOST], |_s: &Seen| Reply::ok("live.example\n")).await;
    let c = core_with(Some(&srv)).await;
    agg_feed(&c).await;
    create_feed(
        &c,
        json!({"id": "other", "name": "Other", "provider": "http", "provider_config": {"url": format!("https://{HOST}/other.txt")},
               "format": "plain", "modes": {"dns": {"mode": "aggregate"}}}),
    )
    .await;
    runs_done(&c, "other", 1).await;
    let gate = block_heavy_lane_with(&c, false).await;
    let (st, v) = import(&c, "/feeds/agg/import?mode=merge", b"deleted.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let old = import_ids(&c).await;
    assert_eq!(old.len(), 1, "{old:?}");
    let r = ui(&c, Method::DELETE, "/feeds/agg")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, v) = import(&c, "/feeds/other/import?mode=merge", b"kept.example\n".to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let old_id = old[0].0;
    c.state
        .db
        .write(move |db| {
            db.execute("UPDATE feed_imports SET id = ?1", [old_id])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    assert_eq!(import_ids(&c).await, vec![(old_id, "other".to_string())]);
    gate.notify_one();
    wait_until("both queued jobs ran", || async {
        let h = c.state.scheduler.heavy.stats();
        h.queued == 0 && h.running.is_none() && !c.state.feeds.is_busy("other")
    })
    .await;
    picket_core::feeds::resume_imports_now(&c.state).await;
    wait_until("the moved record applied", || async {
        entries(&c, "other").iter().any(|e| e.1 == "kept.example")
    })
    .await;
    wait_until("its record gone once applied", || async {
        import_ids(&c).await.is_empty() && !c.state.feeds.is_busy("other")
    })
    .await;
}

/// Merging compatible exports into an existing Suricata provider feed configured with
/// `modes.suricata = aggregate` preserves original Suricata signatures additively across
/// signature-only merges, mixed extracted/original merges, revision precedence, identical
/// reimports, subsequent provider downloads and expiry, without altering the provider's source.
#[tokio::test(flavor = "multi_thread")]
async fn merging_original_suricata_signatures_into_an_aggregate_provider_feed() {
    let initial = concat!(
        "alert dns any any -> any any (msg:\"Prov DNS\"; dns.query; content:\"prov.example\"; bsize:12; sid:1001; rev:1;)\n",
        "alert http any any -> any any (msg:\"Prov HTTP v1\"; http.uri; content:\"/prov\"; sid:1002; rev:1;)\n",
    );
    let body = std::sync::Arc::new(std::sync::Mutex::new(initial.to_string()));
    let b = body.clone();
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(b.lock().unwrap().clone())).await;
    let c = core_with(Some(&srv)).await;
    create_feed(
        &c,
        json!({
            "id": "et-agg",
            "name": "ET Agg",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/et.rules")},
            "format": "suricata",
            "category": "security",
            "modes": {
                "dns": {"mode": "aggregate", "expire_after": "1h"},
                "ip": {"mode": "replace"},
                "suricata": {"mode": "aggregate", "expire_after": "1h"}
            }
        }),
    )
    .await;
    let r = ui(&c, Method::POST, "/bundles")
        .json(&json!({
            "id": "ids-agg",
            "name": "IDS Agg",
            "purpose": "ids",
            "feeds": [{"feed": "et-agg"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    runs_done(&c, "et-agg", 1).await;

    async fn read_last(c: &Core) -> Option<String> {
        c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT last_json FROM feed_state WHERE feed_id = 'et-agg'",
                    [],
                    |r| r.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
    }
    async fn fetch_rules(c: &Core, etag: Option<&str>) -> reqwest::Response {
        let mut req = client().get(format!("{}/lists/ids-agg.rules", c.downloads("http")));
        if let Some(tag) = etag {
            req = req.header("If-None-Match", tag);
        }
        req.send().await.unwrap()
    }

    let last_before = read_last(&c).await;
    assert!(last_before.is_some(), "provider download recorded last_json");
    let st0 = get_json(&c, "/feeds/et-agg/status").await;
    assert_eq!(st0["totals"]["dns"], 1, "{st0}");
    assert_eq!(st0["original_signatures"], 2, "{st0}");
    let rules0 = fetch_rules(&c, None).await;
    assert_eq!(rules0.status(), StatusCode::OK);
    let etag0 = rules0
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let rules0_body = rules0.text().await.unwrap();
    assert!(
        rules0_body.contains("sid:1001;") && rules0_body.contains("sid:1002;"),
        "{rules0_body}"
    );

    // 1. Signature-only merge (payload-only signature in a compatible Picket JSON export).
    // Written by hand so `picket_feed_export` is the first key (`json!` sorts keys).
    let sig_only_export = br#"{"picket_feed_export": 1, "feed": {"id": "other-et", "format": "suricata", "format_options": {}}, "entries": [{"raw": "alert http any any -> any any (msg:\"Merged Payload\"; http.uri; content:\"/merged\"; sid:1003; rev:1;)", "rule_type": "suricata", "kind": "suricata", "first_seen_at": "2020-03-04T00:00:00Z"}]}"#.to_vec();
    let (st, v) = import(&c, "/feeds/et-agg/import?mode=merge", sig_only_export).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["run_queued"], true, "{v}");
    runs_done(&c, "et-agg", 2).await;

    let run1 = get_json(&c, "/feeds/et-agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(
        (run1["kind"].as_str(), run1["status"].as_str()),
        (Some("import"), Some("accepted")),
        "{run1}"
    );
    assert_eq!(run1["added"]["dns"], 0, "{run1}");
    assert_eq!(run1["sig_added"], 1, "{run1}");
    assert_eq!(run1["sig_removed"], 0, "{run1}");
    assert_eq!(run1["sig_total"], 3, "{run1}");
    assert_eq!(
        read_last(&c).await,
        last_before,
        "signature-only merge must preserve the provider's downloaded source"
    );

    let st1 = get_json(&c, "/feeds/et-agg/status").await;
    assert_eq!(st1["totals"]["dns"], 1, "{st1}");
    assert_eq!(st1["original_signatures"], 3, "{st1}");
    let sigs1 = get_json(&c, "/feeds/et-agg/entries?rule_type=suricata").await["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(sigs1.len(), 3, "{sigs1:?}");
    let sig1003 = sigs1
        .iter()
        .find(|e| e["key"] == "1:1003")
        .expect("sid:1003 stored");
    assert_eq!(sig1003["first_seen_at"], "2020-03-04T00:00:00.000000Z");
    assert!(sig1003["dropped_at"].is_null());

    // Both JSON and file exports and the served bundle rules include the merged signature.
    let exp_json: Value = get_json(&c, "/feeds/et-agg/export").await;
    assert!(
        exp_json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["raw"].as_str().is_some_and(|r| r.contains("sid:1003;"))),
        "JSON export includes merged signature: {exp_json}"
    );
    let exp_file = get(&c, "/feeds/et-agg/export?as=file")
        .await
        .text()
        .await
        .unwrap();
    assert!(
        exp_file.contains("sid:1001;") && exp_file.contains("sid:1002;") && exp_file.contains("sid:1003;"),
        "file export includes all signatures:\n{exp_file}"
    );
    let rules1 = fetch_rules(&c, None).await;
    assert_eq!(rules1.status(), StatusCode::OK);
    let etag1 = rules1
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(etag1, etag0, "bundle rules ETag updates after merge");
    let rules1_body = rules1.text().await.unwrap();
    assert!(rules1_body.contains("sid:1003;"), "{rules1_body}");

    // 2. Mixed extracted + original merge with identity and revision precedence.
    let mixed_export = br#"{"picket_feed_export": 1, "feed": {"id": "other-et", "format": "suricata", "format_options": {}}, "entries": [
        {"raw": "alert dns any any -> any any (msg:\"Mixed DNS\"; dns.query; content:\"mixed.example\"; bsize:13; sid:1004; rev:1;)", "rule_type": "dns", "kind": "exact", "signature": true, "first_seen_at": "2021-05-06T00:00:00Z"},
        {"raw": "alert ip any any -> 198.51.100.42 any (msg:\"Mixed IP\"; sid:1005; rev:1;)", "rule_type": "ip", "kind": "ip_literal", "signature": true, "first_seen_at": "2021-05-06T00:00:00Z"},
        {"raw": "alert http any any -> any any (msg:\"Prov HTTP v2\"; http.uri; content:\"/prov-v2\"; sid:1002; rev:2;)", "rule_type": "suricata", "kind": "suricata", "first_seen_at": "2019-01-01T00:00:00Z"},
        {"raw": "alert dns any any -> any any (msg:\"Downgraded\"; dns.query; content:\"prov.example\"; bsize:12; sid:1001; rev:0;)", "rule_type": "suricata", "kind": "suricata", "first_seen_at": "2018-01-01T00:00:00Z"}
    ]}"#.to_vec();
    let (st, v) = import(&c, "/feeds/et-agg/import?mode=merge", mixed_export.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "et-agg", 3).await;

    let run2 = get_json(&c, "/feeds/et-agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(run2["kind"], "import", "{run2}");
    assert_eq!(run2["status"], "accepted", "{run2}");
    assert_eq!(run2["added"]["dns"], 1, "{run2}");
    assert_eq!(
        run2["parse"]["import_skipped"]["ip"], 1,
        "replace IP skipped: {run2}"
    );
    assert_eq!(run2["sig_added"], 2, "sid:1004 and sid:1005 added: {run2}");
    assert_eq!(run2["sig_removed"], 0, "{run2}");
    assert_eq!(run2["sig_total"], 5, "{run2}");
    assert_eq!(read_last(&c).await, last_before);

    let sigs2 = get_json(&c, "/feeds/et-agg/entries?rule_type=suricata").await["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(sigs2.len(), 5, "{sigs2:?}");
    let find_sig = |key: &str| sigs2.iter().find(|e| e["key"] == key).unwrap().clone();
    let s1001 = find_sig("1:1001");
    assert_eq!(
        s1001["flags"], 1,
        "lower rev must not downgrade sid:1001: {s1001}"
    );
    assert!(s1001["raw"].as_str().unwrap().contains("Prov DNS"), "{s1001}");
    assert_eq!(
        s1001["first_seen_at"], "2018-01-01T00:00:00.000000Z",
        "earliest first_seen_at wins even on lower rev: {s1001}"
    );
    let s1002 = find_sig("1:1002");
    assert_eq!(s1002["flags"], 2, "higher rev upgrades sid:1002: {s1002}");
    assert!(s1002["raw"].as_str().unwrap().contains("Prov HTTP v2"), "{s1002}");
    assert_eq!(s1002["first_seen_at"], "2019-01-01T00:00:00.000000Z");
    assert_eq!(find_sig("1:1003")["flags"], 1, "unrelated sid:1003 preserved");
    assert_eq!(find_sig("1:1004")["flags"], 1);
    assert_eq!(find_sig("1:1005")["flags"], 1);

    let dns_entries = entries(&c, "et-agg");
    assert!(
        dns_entries
            .iter()
            .any(|e| e.0 == "dns" && e.1.contains("prov.example"))
    );
    assert!(
        dns_entries
            .iter()
            .any(|e| e.0 == "dns" && e.1.contains("mixed.example"))
    );
    assert!(
        !dns_entries.iter().any(|e| e.0 == "ip"),
        "replace IP stays skipped"
    );

    let rules2 = fetch_rules(&c, None).await;
    assert_eq!(rules2.status(), StatusCode::OK);
    let etag2 = rules2
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let rules2_body = rules2.text().await.unwrap();
    assert!(
        rules2_body.contains("Prov HTTP v2")
            && !rules2_body.contains("Prov HTTP v1")
            && !rules2_body.contains("Downgraded")
            && rules2_body.contains("sid:1003;")
            && rules2_body.contains("sid:1004;")
            && rules2_body.contains("sid:1005;"),
        "{rules2_body}"
    );

    // 3. Identical reimport is a no-op for counts and served rules ETag.
    let (st, v) = import(&c, "/feeds/et-agg/import?mode=merge", mixed_export).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "et-agg", 4).await;
    let run3 = get_json(&c, "/feeds/et-agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(run3["kind"], "import", "{run3}");
    assert_eq!(run3["status"], "accepted", "{run3}");
    assert_eq!(run3["added"]["dns"], 0, "{run3}");
    assert_eq!(run3["sig_added"], 0, "{run3}");
    assert_eq!(run3["sig_removed"], 0, "{run3}");
    assert_eq!(run3["sig_total"], 5, "{run3}");
    assert_eq!(
        fetch_rules(&c, Some(&etag2)).await.status(),
        StatusCode::NOT_MODIFIED,
        "identical reimport must not churn bundle rules ETag"
    );
    assert_eq!(read_last(&c).await, last_before);

    // 4. Subsequent provider download marks absent merged signatures dropped; re-merging
    //    refreshes only the re-merged signature while expiry removes the others.
    *body.lock().unwrap() = concat!(
        "alert dns any any -> any any (msg:\"Prov DNS\"; dns.query; content:\"prov.example\"; bsize:12; sid:1001; rev:1;)\n",
        "alert http any any -> any any (msg:\"Prov HTTP v2\"; http.uri; content:\"/prov-v2\"; sid:1002; rev:2;)\n",
    )
    .to_string();
    common::feeds::check_now(&c, "et-agg").await;
    let sigs_after_dl = get_json(&c, "/feeds/et-agg/entries?rule_type=suricata").await["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        sigs_after_dl.len(),
        5,
        "aggregate keeps merged sigs after provider download"
    );
    for key in ["1:1003", "1:1004", "1:1005"] {
        let item = sigs_after_dl.iter().find(|e| e["key"] == key).unwrap();
        assert!(item["dropped_at"].is_string(), "{key} marked dropped: {item}");
        assert!(item["expires_at"].is_string(), "{key} has expires_at: {item}");
    }
    // Re-merge only sid:1003 to clear its dropped_at while preserving sid:1004 and sid:1005's dropped_at.
    let refresh_1003 = b"alert http any any -> any any (msg:\"Merged Payload\"; http.uri; content:\"/merged\"; sid:1003; rev:1;)\n";
    let before_refresh = runs(&c, "et-agg").await;
    let (st, v) = import(&c, "/feeds/et-agg/import?mode=merge", refresh_1003.to_vec()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "et-agg", before_refresh + 1).await;
    let sigs_refreshed = get_json(&c, "/feeds/et-agg/entries?rule_type=suricata").await["items"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        sigs_refreshed.iter().find(|e| e["key"] == "1:1003").unwrap()["dropped_at"].is_null(),
        "re-merged sid:1003 cleared dropped_at"
    );
    assert!(
        sigs_refreshed.iter().find(|e| e["key"] == "1:1005").unwrap()["dropped_at"].is_string(),
        "unrelated dropped sid:1005 kept dropped_at"
    );

    // Age dropped rows past 1h and sweep: sid:1004 and sid:1005 expire, sid:1003 stays.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE feed_suricata_signatures SET dropped_at = '2020-01-01T00:00:00.000000Z'
                 WHERE feed_id = 'et-agg' AND dropped_at IS NOT NULL",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let before_exp = runs(&c, "et-agg").await;
    picket_core::feeds::sweep_expired(&c.state);
    runs_done(&c, "et-agg", before_exp + 1).await;
    let exp_run = get_json(&c, "/feeds/et-agg/runs?limit=1").await["items"][0].clone();
    assert_eq!(exp_run["kind"], "expire", "{exp_run}");
    assert_eq!(exp_run["sig_removed"], 2, "{exp_run}");
    assert_eq!(exp_run["sig_total"], 3, "{exp_run}");
    let rules_final = fetch_rules(&c, None).await.text().await.unwrap();
    assert!(
        rules_final.contains("sid:1001;")
            && rules_final.contains("sid:1002;")
            && rules_final.contains("sid:1003;")
            && !rules_final.contains("sid:1004;")
            && !rules_final.contains("sid:1005;"),
        "{rules_final}"
    );
}

/// Merging into a Suricata provider feed refuses `modes.suricata = replace` before reporting
/// success (since the next provider download would undo merged originals), and respects
/// `modes.suricata = drop` (Ignore) while still merging aggregate extracted rules.
#[tokio::test(flavor = "multi_thread")]
async fn suricata_provider_merge_respects_ignore_and_refuses_replace_mode() {
    let initial = "alert dns any any -> any any (msg:\"Prov DNS\"; dns.query; content:\"prov.example\"; bsize:12; sid:2001; rev:1;)\n";
    let srv = TestServer::start(&[HOST], move |_s: &Seen| Reply::ok(initial)).await;
    let c = core_with(Some(&srv)).await;

    // 1. modes.suricata = replace (default) refuses provider merge with 422 before queueing a run.
    create_feed(
        &c,
        json!({
            "id": "et-rep",
            "name": "ET Replace",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/rep.rules")},
            "format": "suricata",
            "category": "security",
            "modes": {
                "dns": {"mode": "aggregate"},
                "suricata": {"mode": "replace"}
            }
        }),
    )
    .await;
    runs_done(&c, "et-rep", 1).await;
    let export = br#"{"picket_feed_export": 1, "feed": {"id": "other", "format": "suricata", "format_options": {}}, "entries": [{"raw": "alert http any any -> any any (msg:\"Payload\"; http.uri; content:\"/x\"; sid:2002; rev:1;)", "rule_type": "suricata", "kind": "suricata"}]}"#.to_vec();
    let (st, v) = import(&c, "/feeds/et-rep/import?mode=merge", export).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let msg = v.to_string();
    assert!(
        msg.contains("modes.suricata") && msg.contains("aggregate") && msg.contains("drop"),
        "refusal explains supported modes: {v}"
    );
    assert_eq!(runs(&c, "et-rep").await, 1, "refused before queuing any run");
    assert_eq!(
        get_json(&c, "/feeds/et-rep/status").await["original_signatures"],
        1
    );

    // 2. modes.suricata = drop (Ignore) merges aggregate DNS rules while ignoring originals.
    create_feed(
        &c,
        json!({
            "id": "et-drop",
            "name": "ET Drop",
            "provider": "http",
            "provider_config": {"url": format!("https://{HOST}/drop.rules")},
            "format": "suricata",
            "category": "security",
            "modes": {
                "dns": {"mode": "aggregate"},
                "suricata": {"mode": "drop"}
            }
        }),
    )
    .await;
    let r = ui(&c, Method::POST, "/bundles")
        .json(&json!({
            "id": "ids-drop",
            "name": "IDS Drop",
            "purpose": "ids",
            "feeds": [{"feed": "et-drop"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    runs_done(&c, "et-drop", 1).await;

    let mixed_export = br#"{"picket_feed_export": 1, "feed": {"id": "other", "format": "suricata", "format_options": {}}, "entries": [
        {"raw": "alert dns any any -> any any (msg:\"Extra DNS\"; dns.query; content:\"extra.example\"; bsize:13; sid:2003; rev:1;)", "rule_type": "dns", "kind": "exact"},
        {"raw": "alert http any any -> any any (msg:\"Ignored Payload\"; http.uri; content:\"/ign\"; sid:2004; rev:1;)", "rule_type": "suricata", "kind": "suricata"}
    ]}"#.to_vec();
    let (st, v) = import(&c, "/feeds/et-drop/import?mode=merge", mixed_export).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    runs_done(&c, "et-drop", 2).await;

    let run = get_json(&c, "/feeds/et-drop/runs?limit=1").await["items"][0].clone();
    assert_eq!(run["added"]["dns"], 1, "{run}");
    assert_eq!(run["sig_added"], 0, "{run}");
    assert_eq!(run["sig_total"], 0, "{run}");
    let drop_st = get_json(&c, "/feeds/et-drop/status").await;
    assert_eq!(drop_st["totals"]["dns"], 2, "{drop_st}");
    assert_eq!(drop_st["original_signatures"], 0, "{drop_st}");
    let rules_resp = client()
        .get(format!("{}/lists/ids-drop.rules", c.downloads("http")))
        .send()
        .await
        .unwrap();
    assert_eq!(rules_resp.status(), StatusCode::NOT_FOUND);
}

/// An `!#if` left open in the feed's own file takes in no imported line.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_ends_a_condition_the_feeds_file_left_open() {
    let c = core_with(None).await;
    create_feed(
        &c,
        json!({"id": "own", "name": "Own", "format": "adblock", "modes": {"browser": {"mode": "replace"}}}),
    )
    .await;
    let left_open = "||own.example^\n!#if env_mobile\n!#if env_firefox\nown.example##.ad\n!#endif\n";
    save(&c, "own", left_open).await;
    runs_done(&c, "own", 1).await;
    let base = get_json(&c, "/feeds/own/file").await["version"].clone();
    let path = format!(
        "/feeds/own/import?mode=merge&base_version={}",
        base.as_str().unwrap()
    );
    let (st, v) = import(&c, &path, b"other.example##.ad\n".to_vec()).await;
    assert!(st.is_success(), "{v}");
    runs_done(&c, "own", 2).await;
    let raws: Vec<String> = entries(&c, "own").into_iter().map(|e| e.1).collect();
    assert!(raws.iter().any(|r| r == "other.example##.ad"), "{raws:?}");
    assert!(!raws.iter().any(|r| r == "own.example##.ad"), "{raws:?}");
}

/// A file core can't store is refused with what went wrong.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_that_cannot_be_written_says_why() {
    let c = core_with(None).await;
    create_feed(&c, json!({"id": "own", "name": "Own", "format": "plain"})).await;
    let staging = c.state.data_dir.join("staging");
    std::fs::remove_dir_all(&staging).unwrap();
    std::fs::write(&staging, "").unwrap();
    let r = ui(&c, Method::PUT, "/feeds/own/file")
        .header("content-type", "text/plain")
        .body("a.example\n")
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "write_failed", "{v}");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("can't be stored"), "{message}");
}
