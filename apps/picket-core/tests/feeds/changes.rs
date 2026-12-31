//! A provider whose source offers only the files that changed lately (`ProviderCheck::of_changed`), end to
//! end: what isn't offered stays as it is, a new file becomes a feed, and a failed download is retried.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::common;

use common::Core;
use common::feeds::{check_provider, config_seen, open_entry_keys, ui, wait_until};
use picket_core::clock::far_away_schedule;
use picket_download::{
    CheckError, CheckOutcome, Ctx, DownloadModule, FileCheck, Listing, Normalized, ProviderCheck, Req,
};
use picket_provider_sdk::download::archive::{Format, Limits, extract_staged};
use picket_provider_sdk::testkit::{Reply, TestServer, tar};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// `/list` names the files the source offers; `/files/<name>` is one of them. With `archive` in its config,
/// `/all.tar` holds them all. With `counts`, `/since/<n>` says what changed since the `n`th check.
struct Folder;

#[async_trait::async_trait]
impl DownloadModule for Folder {
    fn id(&self) -> &'static str {
        "folder"
    }
    fn config_schema(&self) -> schemars::Schema {
        schemars::schema_for!(Value)
    }
    fn location(&self, _: &Value) -> String {
        "https://folder.example/".to_owned()
    }
    fn lists_files(&self) -> bool {
        true
    }
    fn default_files(&self) -> Vec<(String, Value)> {
        let feed = json!({"format": "plain", "format_options": {"domains_as": "exact"}});
        vec![("*.txt".to_owned(), feed)]
    }
    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }
    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        _: Option<&Value>,
        feeds: &[FileCheck],
        _: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let get = |path: String| Req::get(format!("https://folder.example/{path}").parse().unwrap());
        if cfg["archive"] == true {
            let limits = Limits::default();
            let answer = ctx.send(get("all.tar".into())).await?;
            let archive = ctx.download(answer, limits.compressed_bytes).await?;
            let asked = feeds.iter().map(|f| f.file.clone()).collect();
            let members = extract_staged(ctx, archive, Format::Tar, &limits, asked).await?;
            let (mut check, _) = ProviderCheck::of_changed(feeds, members.names);
            check.files.extend(members.staged.into_iter().map(|(name, file)| {
                let result = CheckOutcome::downloaded(file, None, ctx.now, Value::Null);
                (name, Ok(result))
            }));
            return Ok(check);
        }
        if cfg["counts"] == true {
            let mut files = vec![];
            for f in feeds {
                let before = f.last.as_ref().and_then(|l| l.state.as_u64());
                let n = before.unwrap_or(0);
                let resp = ctx.send(get(format!("since/{n}"))).await?;
                let result = if before.is_none() {
                    let file = ctx.stage(resp).await?;
                    CheckOutcome::downloaded(file, None, ctx.now, json!(1))
                } else {
                    CheckOutcome::Unchanged {
                        state: Some(json!(n + 1)),
                        observed: vec![],
                        bytes: 0,
                        method: "conditional",
                    }
                };
                files.push((f.file.clone(), Ok(result)));
            }
            return Ok(ProviderCheck {
                state: Value::Null,
                files,
                listing: Some(Listing {
                    files: vec!["a.txt".into()],
                    whole: true,
                    adds: false,
                }),
                ..Default::default()
            });
        }
        let list = ctx.send(get("list".into())).await?;
        if list.status != StatusCode::OK {
            return Err(picket_download::http::bad_status(&list));
        }
        let list = String::from_utf8(list.bytes_limited(1024).await?.to_vec()).unwrap();
        let offered = list.lines().map(str::to_owned).collect();
        let (mut check, changed) = ProviderCheck::of_changed(feeds, offered);
        for f in changed {
            let result = download(ctx, get(format!("files/{}", f.file))).await;
            check.files.push((f.file.clone(), result));
        }
        Ok(check)
    }
}

async fn download(ctx: &Ctx, req: Req) -> Result<CheckOutcome, CheckError> {
    let resp = ctx.send(req).await?;
    if resp.status != StatusCode::OK {
        return Err(picket_download::http::bad_status(&resp));
    }
    let file = ctx.stage(resp).await?;
    Ok(CheckOutcome::downloaded(file, None, ctx.now, Value::Null))
}

/// The source: the files it offers now, and what can't be read.
#[derive(Default)]
struct Source {
    files: BTreeMap<&'static str, String>,
    broken: Option<&'static str>,
}

impl Source {
    fn offer(&mut self, files: &[(&'static str, &str)], broken: Option<&'static str>) {
        self.files = files
            .iter()
            .map(|(file, text)| (*file, (*text).to_owned()))
            .collect();
        self.broken = broken;
    }

    fn answer(&self, path: &str) -> Reply {
        if self.broken == Some(path) {
            return Reply::status(500);
        }
        if path == "/list" {
            return Reply::ok(self.files.keys().map(|f| format!("{f}\n")).collect::<String>());
        }
        if path == "/all.tar" {
            let files: Vec<_> = self
                .files
                .iter()
                .map(|(f, name)| (*f, format!("{name}\n")))
                .collect();
            let members: Vec<_> = files
                .iter()
                .map(|(f, text)| (f.as_bytes(), 0, text.as_bytes()))
                .collect();
            return Reply::ok(tar(&members));
        }
        if path.starts_with("/since/") {
            return Reply::ok("one.example\n");
        }
        let name = path.strip_prefix("/files/").and_then(|f| self.files.get(f));
        name.map_or_else(|| Reply::status(404), |name| Reply::ok(format!("{name}\n")))
    }
}

/// The feed of the provider's `file`.
fn feed(c: &Core, file: &str) -> Option<String> {
    let feeds = c.state.feeds.provider_feeds("src");
    Some(feeds.into_iter().find(|f| f.file.as_deref() == Some(file))?.id)
}

/// Waits until `file`'s feed blocks `name` alone.
async fn gives(c: &Core, file: &str, name: &str) {
    let key = format!("dns:example.{}", name.strip_suffix(".example").unwrap());
    wait_until(&format!("{file} to give {name}"), || async {
        feed(c, file).is_some_and(|id| open_entry_keys(c, &id) == [key.as_str()])
    })
    .await;
}

/// Checks the provider with none of its feeds busy, and waits for the end of the check.
async fn check(c: &Core) {
    let free = || async {
        let feeds = c.state.feeds.provider_feeds("src");
        !c.state.feeds.is_checking("src") && !feeds.iter().any(|f| c.state.feeds.is_busy(&f.id))
    };
    config_seen(c).await;
    wait_until("the provider to be free", free).await;
    let before = provider_checks(c).await;
    check_provider(c, "src").await;
    wait_until("the check", || async {
        provider_checks(c).await > before && free().await
    })
    .await;
}

async fn provider_checks(c: &Core) -> i64 {
    let count = |db: &rusqlite::Connection| {
        let sql = "SELECT count(*) FROM feed_provider_checks WHERE provider_id = 'src'";
        Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?)
    };
    c.state.db.read(move |db| count(db)).await.unwrap()
}

async fn get(c: &Core, path: &str) -> Value {
    let r = ui(c, Method::GET, path).send().await.unwrap();
    r.json().await.unwrap()
}

/// The changes recorded for the provider's feeds.
async fn change_count(c: &Core) -> i64 {
    let count = |db: &rusqlite::Connection| {
        Ok::<_, anyhow::Error>(db.query_row("SELECT count(*) FROM feed_changes", [], |r| r.get(0))?)
    };
    c.state.db.read(move |db| count(db)).await.unwrap()
}

/// Whether the provider's last check succeeded.
async fn provider_ok(c: &Core) -> bool {
    let ok = |db: &rusqlite::Connection| {
        let sql = "SELECT ok FROM feed_provider_checks WHERE provider_id = 'src' ORDER BY id DESC LIMIT 1";
        Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get(0))?)
    };
    c.state.db.read(move |db| ok(db)).await.unwrap()
}

/// The last check of `file`'s feed: whether it succeeded, and its error.
async fn last_check(c: &Core, file: &str) -> (bool, Option<String>) {
    let id = feed(c, file).unwrap();
    c.state
        .db
        .read(move |db| {
            let sql = "SELECT ok, error FROM feed_checks WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1";
            Ok::<_, anyhow::Error>(db.query_row(sql, [id], |r| Ok((r.get(0)?, r.get(1)?)))?)
        })
        .await
        .unwrap()
}

/// A core with a provider of `source`'s `*.txt` files, whose feeds have the settings `feed`.
async fn start(source: &Arc<Mutex<Source>>, feed: Value) -> (TestServer, Core) {
    start_with(source, json!({}), json!([{"match": "*.txt", "feed": feed}])).await
}

/// A core with a provider of `source` that has this `config` and these `files`.
async fn start_with(source: &Arc<Mutex<Source>>, config: Value, files: Value) -> (TestServer, Core) {
    let s = source.clone();
    let srv = TestServer::start(&["folder.example"], move |seen| {
        s.lock().unwrap().answer(&seen.path)
    })
    .await;
    let mut opts = picket_core::run::StartOptions {
        feed_http: picket_download::testkit::http_options(&srv),
        ..Default::default()
    };
    Arc::make_mut(&mut opts.modules.downloads)
        .register(Arc::new(Folder))
        .unwrap();
    let c = common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(&json!({
            "id": "src", "name": "src", "module": "folder", "config": config, "files": files,
            "trigger": {"kind": "cron", "cron": far_away_schedule()}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    (srv, c)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_offers_only_changed_files() {
    let source = Arc::new(Mutex::new(Source::default()));
    let offer = |files: &[(&'static str, &str)], broken| source.lock().unwrap().offer(files, broken);
    offer(&[("a.txt", "a1.example"), ("b.txt", "b1.example")], None);
    let (srv, c) = start(
        &source,
        json!({"format": "plain", "format_options": {"domains_as": "exact"}}),
    )
    .await;
    let c = &c;
    gives(c, "a.txt", "a1.example").await;
    gives(c, "b.txt", "b1.example").await;

    // Only `b.txt` changed, and `c.txt` is new: `a.txt` isn't asked for, and stays as it is.
    offer(&[("b.txt", "b2.example"), ("c.txt", "c1.example")], None);
    let asked = srv.seen().len();
    check(c).await;
    gives(c, "b.txt", "b2.example").await;
    gives(c, "c.txt", "c1.example").await;
    gives(c, "a.txt", "a1.example").await;
    assert_eq!(last_check(c, "a.txt").await, (true, None));
    let paths: Vec<String> = srv.seen()[asked..].iter().map(|s| s.path.clone()).collect();
    assert!(!paths.contains(&"/files/a.txt".to_owned()), "{paths:?}");

    // The same files offered again are downloaded again, which is no change of theirs.
    let changes = change_count(c).await;
    check(c).await;
    assert_eq!(change_count(c).await, changes);

    // Nothing changed, also after an edit of the provider, which makes every feed ask afresh. The files
    // offered before are still listed.
    offer(&[], None);
    check(c).await;
    let path = "/feed-providers/src";
    let mut def = get(c, path).await;
    def["config"] = json!({"label": "new"});
    let r = ui(c, Method::PUT, path).json(&def).send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    check(c).await;
    assert_eq!(get(c, "/feed-providers/src/listing").await["listing"]["files"], 3);
    for (file, name) in [
        ("a.txt", "a1.example"),
        ("b.txt", "b2.example"),
        ("c.txt", "c1.example"),
    ] {
        gives(c, file, name).await;
        assert_eq!(last_check(c, file).await, (true, None));
    }

    // A new file whose only offer couldn't be downloaded: its feed says that it has nothing.
    offer(&[("never.txt", "")], Some("/files/never.txt"));
    check(c).await;
    offer(&[], None);
    check(c).await;
    let (ok, error) = last_check(c, "never.txt").await;
    assert!(!ok && error.unwrap().starts_with("nothing downloaded yet"));

    // A failed download fails its own file, and is asked for again while the source offers it.
    let both = [("a.txt", "a2.example"), ("b.txt", "b3.example")];
    offer(&both, Some("/files/b.txt"));
    check(c).await;
    gives(c, "a.txt", "a2.example").await;
    gives(c, "b.txt", "b2.example").await;
    let failed = (false, Some("the server answered HTTP 500".to_owned()));
    assert_eq!(last_check(c, "b.txt").await, failed);
    offer(&both, None);
    check(c).await;
    gives(c, "b.txt", "b3.example").await;

    // Without the list, no file counts as unchanged.
    offer(&[], Some("/list"));
    check(c).await;
    gives(c, "a.txt", "a2.example").await;
    assert_eq!(last_check(c, "a.txt").await, failed);
}

/// A source whose files hold only the new records, some of them twice: the feed's own `aggregate` mode
/// adds them to what it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_offers_only_new_records() {
    let source = Arc::new(Mutex::new(Source::default()));
    let offer = |text: &str| source.lock().unwrap().offer(&[("a.txt", text)], None);
    offer("a.example\nb.example");
    let feed_settings = json!({
        "format": "plain",
        "format_options": {"domains_as": "exact"},
        "modes": {"dns": {"mode": "aggregate"}},
        "update_gates": {"min_change_allowance": 1_000_000}
    });
    let (_srv, c) = start(&source, feed_settings).await;
    let c = &c;
    let entries = || feed(c, "a.txt").map_or(0, |id| open_entry_keys(c, &id).len());
    wait_until("the first records", || async { entries() == 2 }).await;

    // One again, and more new ones than the change gate lets through by default: it would hold them, and
    // the next file would take their place.
    let many: String = (0..200).map(|n| format!("n{n}.example\n")).collect();
    offer(&format!("b.example\n{many}"));
    check(c).await;
    offer("c.example");
    check(c).await;
    assert_eq!(entries(), 203);

    // Nothing new: they all stay.
    source.lock().unwrap().offer(&[], None);
    check(c).await;
    assert_eq!(entries(), 203);
}

/// A source that offers its changed files in one archive: new files start with the download that names them,
/// also when the module's default patterns select them.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_offers_an_archive_of_the_changed_files() {
    let source = Arc::new(Mutex::new(Source::default()));
    let offer = |files: &[(&'static str, &str)]| source.lock().unwrap().offer(files, None);
    offer(&[("a.txt", "a1.example"), ("b.txt", "b1.example"), ("readme", "x")]);
    let (srv, c) = start_with(&source, json!({"archive": true}), json!([])).await;
    let c = &c;
    let none_queued = || async {
        let feeds = &c.state.feeds;
        !feeds.is_checking("src") && picket_core::feeds::testkit::queued_check(feeds, "src").is_none()
    };
    gives(c, "a.txt", "a1.example").await;
    gives(c, "b.txt", "b1.example").await;
    wait_until("the end of the first check", none_queued).await;
    assert_eq!((srv.seen().len(), feed(c, "readme")), (1, None));

    offer(&[("b.txt", "b2.example"), ("c.txt", "c1.example")]);
    check(c).await;
    gives(c, "a.txt", "a1.example").await;
    gives(c, "b.txt", "b2.example").await;
    gives(c, "c.txt", "c1.example").await;
    wait_until("the end of the second check", none_queued).await;
    assert_eq!(srv.seen().len(), 2);
}

/// A source that offers nothing isn't down, also when none of its files was ever downloaded: its checks go on
/// as often as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_offers_nothing_yet_is_not_down() {
    let source = Arc::new(Mutex::new(Source::default()));
    source
        .lock()
        .unwrap()
        .offer(&[("a.txt", "")], Some("/files/a.txt"));
    let (_srv, c) = start(&source, json!({"format": "plain"})).await;
    let c = &c;
    wait_until("the feed", || async { feed(c, "a.txt").is_some() }).await;
    check(c).await;
    assert!(!provider_ok(c).await);

    source.lock().unwrap().offer(&[], None);
    check(c).await;
    let (ok, error) = last_check(c, "a.txt").await;
    assert!(!ok && error.unwrap().starts_with("nothing downloaded yet"));
    assert!(provider_ok(c).await);
}

/// A module's state of a file moves on with every check, also when the file didn't change: the next one asks
/// for what came after it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_files_new_state_is_kept() {
    let source = Arc::new(Mutex::new(Source::default()));
    let feed = json!({"format": "plain", "format_options": {"domains_as": "exact"}});
    let files = json!([{"match": "a.txt", "feed": feed}]);
    let (srv, c) = start_with(&source, json!({"counts": true}), files).await;
    gives(&c, "a.txt", "one.example").await;
    for _ in 0..3 {
        check(&c).await;
    }
    let asked: Vec<String> = srv.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(asked, ["/since/0", "/since/1", "/since/2", "/since/3"]);
}
