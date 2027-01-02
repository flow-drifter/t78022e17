//! Helpers for the compiler's tests: manual feeds and bundles through the UI API, builds, and
//! loading a published head from core's blob store with picket-bundle's reader.

use std::path::PathBuf;

use picket_bundle::page::MemPages;
use picket_bundle::{Bundle, Head};
use picket_core::compiler::source::{Row, View};
use picket_core::compiler::spec::{self, Spec};
use picket_rules::matcher::{BundleMatcher, Outcome};
use picket_rules::{QueryCtx, Rule};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::FileSave;
use super::{Core, client};

pub fn ui(c: &Core, method: Method, path: &str) -> reqwest::RequestBuilder {
    client()
        .request(method, format!("{}/api/ui/v1{path}", c.base("http")))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
}

pub async fn get(c: &Core, path: &str) -> (StatusCode, Value) {
    let r = ui(c, Method::GET, path).send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

pub async fn put_entity(c: &Core, kind: &str, id: &str, body: Value) {
    let r = ui(c, Method::POST, &format!("/{kind}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    if r.status() == StatusCode::CONFLICT {
        let r = ui(c, Method::PUT, &format!("/{kind}/{id}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let st = r.status();
        assert!(st.is_success(), "{kind}/{id}: {st} {}", r.text().await.unwrap());
        return;
    }
    let st = r.status();
    assert!(st.is_success(), "{kind}/{id}: {st} {}", r.text().await.unwrap());
}

/// Gives `id` in `table` another name, as a save of it does.
pub async fn rename(c: &Core, table: &'static str, id: &str, name: &str) {
    let args = [id.to_owned(), name.to_owned()];
    let sql = format!("UPDATE {table} SET name = ?2 WHERE id = ?1");
    let write = c
        .state
        .db
        .write(move |conn| Ok::<_, anyhow::Error>(conn.execute(&sql, args)?));
    assert_eq!(write.await.unwrap(), 1, "{table} {id}");
}

/// "Check a name" for a profile.
pub async fn check_name(c: &Core, profile: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, Method::POST, &format!("/profiles/{profile}/check-name"));
    let r = r.json(&body).send().await.unwrap();
    (r.status(), r.json().await.unwrap())
}

/// A manual feed in adblock format.
pub async fn manual_feed(c: &Core, id: &str, extra: Value) {
    let mut body = json!({"id": id, "name": id, "format": "adblock"});
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(e.clone());
    }
    put_entity(c, "feeds", id, body).await;
}

/// Downloaded lists: a server whose files tests set, and the feeds that download them.
pub struct Lists {
    srv: picket_provider_sdk::testkit::TestServer,
    files: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
}

const LISTS_HOST: &str = "lists.test";

impl Lists {
    pub async fn start() -> Lists {
        use picket_provider_sdk::testkit::{Reply, Seen, TestServer};
        let files = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let served: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>> =
            files.clone();
        let srv = TestServer::start(&[LISTS_HOST], move |s: &Seen| {
            match served.lock().unwrap().get(s.path.trim_start_matches('/')) {
                Some(text) => Reply::ok(text.clone().into_bytes()),
                None => Reply::status(404),
            }
        })
        .await;
        Lists { srv, files }
    }

    /// Core, downloading from this server.
    pub async fn core(&self) -> Core {
        super::start_core_with(Some(json!({"web": {"tls": "off"}})), self.options()).await
    }

    pub fn options(&self) -> picket_core::run::StartOptions {
        picket_core::run::StartOptions {
            release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: picket_download::testkit::http_options(&self.srv),
            ..Default::default()
        }
    }

    /// Makes `text` the list feed `id` downloads, creating the feed with its first text, and waits
    /// for the run.
    pub async fn set(&self, c: &Core, id: &str, text: &str) {
        self.set_as(c, id, text, json!({})).await;
    }

    /// [`Lists::set`], creating the feed with the settings `extra` adds.
    pub async fn set_as(&self, c: &Core, id: &str, text: &str, extra: Value) {
        let new = self
            .files
            .lock()
            .unwrap()
            .insert(id.into(), text.into())
            .is_none();
        if new {
            let mut def = json!({"id": id, "name": id, "provider": "http", "format": "adblock",
                       "provider_config": {"url": format!("https://{LISTS_HOST}/{id}")},
                       "update_gates": {"max_change_ratio": 1.0, "max_parse_error_ratio": 1.0}});
            if let (Some(d), Some(e)) = (def.as_object_mut(), extra.as_object()) {
                d.extend(e.clone());
            }
            super::feeds::create_feed(c, def).await;
            wait("the list's first run", || async {
                runs(c, id).await > 0 && !c.state.feeds.is_busy(id)
            })
            .await;
        } else {
            super::feeds::check_now(c, id).await;
        }
    }
}

/// The bundle's open alerts of a kind.
pub async fn open_alerts(c: &Core, kind: &str, bundle: &str) -> Vec<picket_core::alerts::Alert> {
    c.state
        .alerts
        .list(
            picket_core::alerts::AlertFilter {
                kind: Some(kind.into()),
                bundle: Some(bundle.into()),
                state: Some(picket_core::alerts::AlertState::Open),
                ..Default::default()
            },
            None,
            100,
        )
        .await
        .unwrap()
}

/// The number of runs a feed has.
pub async fn runs(c: &Core, feed: &str) -> i64 {
    let f = feed.to_string();
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM feed_runs WHERE feed_id = ?1",
                [f],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
}

/// Saves a manual feed's file and waits for its run to be stored.
pub async fn save(c: &Core, feed: &str, content: &str) {
    let (_, file) = get(c, &format!("/feeds/{feed}/file")).await;
    let base = file["version"].as_str().map(str::to_string);
    let before = runs(c, feed).await;
    let r = ui(c, Method::PUT, &format!("/feeds/{feed}/file"))
        .base_version(&base)
        .header("content-type", "text/plain")
        .body(content.to_string())
        .send()
        .await
        .unwrap();
    let st = r.status();
    let v: Value = r.json().await.unwrap();
    assert_eq!(st, StatusCode::OK, "{v}");
    if v["changed"] == false {
        return;
    }
    save_ran(c, feed, before).await;
}

/// Waits for the end of a save's run of manual feed `feed`, which had `before` runs. A settings
/// edit just before the save reads the old file again first. That run counts too, and when it ends
/// the feed isn't busy for a moment before the save's run starts, so `Feeds::is_busy` can't tell
/// that the save has run. `Feeds::busy_manual_feeds` counts the save that still waits.
pub async fn save_ran(c: &Core, feed: &str, before: i64) {
    wait("the save's run", || async {
        runs(c, feed).await > before && !c.state.feeds.busy_manual_feeds().iter().any(|f| f == feed)
    })
    .await;
}

/// Saves `feed` with automatic debounced dispatch suspended, then clears pending dirty marks for
/// `bundles` before restoring the sink, so the test's own job is their only build.
pub async fn save_only(c: &Core, feed: &str, text: &str, bundles: &[&str]) {
    // A build that a new bundle or a changed one still waits for would take the file in.
    super::idle(c).await;
    let _suppress = c.state.feeds.dirty().suppress_dispatch();
    save(c, feed, text).await;
    super::idle(c).await;
    for b in bundles {
        c.state.feeds.dirty().take(b);
    }
}

/// Waits (generously: CI is slow, and tests may run as root on a shared machine) until `f` holds,
/// polling. For a condition over builds, heavy jobs or the configuration, prefer
/// `super::wait::Signals::until`, which wakes on core's own signals.
pub async fn wait<F, Fut>(what: &str, f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    // A deadline, not a number of polls: a slow check (a large bundle's tables) must not shorten
    // it, and a 75,000-key build plus its re-rank can take minutes on a loaded CI machine.
    super::wait::poll(what, f).await;
}

/// The bundle's build row: (status, head, feed runs).
pub async fn build_row(c: &Core, bundle: &str) -> Option<(String, Option<String>, spec::Runs)> {
    let b = bundle.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(db, &b)?))
        .await
        .unwrap()
        .map(|r| (r.status, r.head_id, r.feed_runs))
}

/// Requests a build of `bundle` and waits until it reflects its feeds' newest runs. Returns its
/// head.
pub async fn build(c: &Core, bundle: &str) -> Option<String> {
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        bundle,
        picket_core::compiler::Request {
            reasons: ["test".to_string()].into(),
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    settle(c, bundle).await
}

/// From the next build of `bundle` on it is one created again under a deleted one's id, and its
/// versions pass every edge's budget. In one step with that build, so that no render comes between:
/// an edge would get a configuration without the bundle.
pub async fn created_again_too_large(c: &Core, bundle: &str) {
    let b = bundle.to_string();
    c.state
        .db
        .write(move |db| {
            let was: i64 = db.query_row("SELECT incarnation FROM bundles WHERE id = ?1", [&b], |r| r.get(0))?;
            db.execute_batch(&format!(
                "CREATE TRIGGER too_large AFTER INSERT ON bundle_versions WHEN NEW.bundle_id = '{b}'
                 BEGIN UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 1073741824)
                       WHERE bundle_id = NEW.bundle_id AND head_id = NEW.head_id; END;
                 CREATE TRIGGER created_again AFTER UPDATE OF head_id ON bundle_builds
                 WHEN NEW.bundle_id = '{b}' AND NEW.incarnation = {was}
                 BEGIN UPDATE bundles SET incarnation = ~{was} WHERE id = '{b}';
                       UPDATE bundle_builds SET incarnation = ~{was} WHERE bundle_id = '{b}'; END;"
            ))?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Makes version `head` take `bytes` of an edge's memory, as the budgets count it.
pub async fn resize_bundle(c: &Core, head: &str, bytes: i64) {
    let head = head.to_owned();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', ?1) WHERE head_id = ?2",
                rusqlite::params![bytes, head],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Waits until `bundle` is built at its feeds' newest runs and no build of it waits. Event-driven:
/// a build's commit, a feed run and the end of a build are each a heavy job or the compiler's
/// activity, so the check runs again exactly when one of them changes.
pub async fn settle(c: &Core, bundle: &str) -> Option<String> {
    let model = c.state.config.model().await.unwrap();
    let def = model.bundles.get(bundle).unwrap().clone();
    let spec = Spec::of(&def, &model);
    let mut signals = super::wait::Signals::of(&c.state);
    signals
        .until(&format!("bundle {bundle}'s build"), || {
            let spec = spec.clone();
            async move {
                if c.state.compiler.busy(bundle) {
                    return false;
                }
                let changed = c
                    .state
                    .db
                    .read({
                        let spec = spec.clone();
                        let entries = c.state.entries.clone();
                        move |_| Ok::<_, anyhow::Error>(spec::snapshot(&entries, &spec).changed_runs)
                    })
                    .await
                    .unwrap();
                // At its definition's hash too: a proposed split waits for its tiering dry run,
                // then builds.
                let b = bundle.to_string();
                let row = c
                    .state
                    .db
                    .read(move |db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(db, &b)?))
                    .await
                    .unwrap();
                match row {
                    Some(r) => {
                        r.status == "ok"
                            && spec::feeds_up_to_date(&r.feed_runs, &changed)
                            && r.definition_hash == spec.def_hash
                    }
                    None => false,
                }
            }
        })
        .await;
    build_row(c, bundle).await.and_then(|r| r.1)
}

/// Retires what `bundle` has built, so its next build is a fresh one. `compiler::retire` empties the
/// work of the bundle's build, so one that runs meanwhile would publish without the keys it had
/// collected. Saving a bundle or one of its feeds starts a build of its own: those end first, and no
/// other starts until the bundle is retired.
pub async fn retire(c: &Core, bundle: &str) {
    let _suppress = c.state.feeds.dirty().suppress_dispatch();
    super::idle(c).await;
    picket_core::compiler::retire(&picket_core::compiler::BuildCx::of(&c.state), bundle, None)
        .await
        .unwrap();
}

/// Blobs from core's blob store.
pub struct DirBlobs(pub PathBuf);

impl picket_bundle::compile::BlobSource for DirBlobs {
    fn blob(&self, id: &str) -> Option<Vec<u8>> {
        std::fs::read(picket_core::blobs::path(&self.0, id).ok()?).ok()
    }
}

/// Loads a published head with picket-bundle's reader, cold page files from the blob store.
pub fn load(c: &Core, head_id: &str) -> (Bundle, MemPages, Head) {
    let blobs = DirBlobs(c.dir.path().to_path_buf());
    use picket_bundle::compile::BlobSource;
    let bytes = blobs.blob(head_id).expect("head blob");
    let head = Head::from_bytes(&bytes).unwrap();
    let mut pages = MemPages::default();
    for s in &head.cold_shards {
        let m = picket_bundle::head::Manifest::from_bytes(&blobs.blob(&s.base).unwrap()).unwrap();
        let id = m.file(picket_bundle::head::COLD_PAGES).unwrap().blake3.clone();
        pages.files.insert(id.clone(), blobs.blob(&id).unwrap());
    }
    let b = picket_bundle::compile::load_bundle(&bytes, &blobs, Some(&pages), head.pattern_budget)
        .expect("load the published head");
    (b, pages, head)
}

/// Checks a published head's `ram` hints against what picket-bundle's reader builds from it, part
/// by part (#153 §5.1, §5.5: they are equal).
pub fn check_hints(c: &Core, head_id: &str) {
    use picket_bundle::compile::BlobSource;
    use picket_bundle::head::{PATTERNS, RICH};
    use picket_bundle::matcher::Cold;
    let (b, _, h) = load(c, head_id);
    for s in b.hot_shards() {
        assert_eq!(
            s.memory_usage() as u64,
            h.shard(s.number).unwrap().ram,
            "hot shard {}",
            s.number
        );
    }
    if let Cold::Loaded(cp) = b.cold() {
        for s in cp.shards() {
            assert_eq!(
                s.memory_usage() as u64,
                h.cold_shard(s.number).unwrap().ram,
                "cold shard {}",
                s.number
            );
        }
    }
    for s in b.ip_shards() {
        assert_eq!(
            s.memory_usage() as u64,
            h.ip_shard(s.id).unwrap().ram,
            "ip shard {}",
            s.id
        );
    }
    assert_eq!(
        b.patterns().patterns.memory_usage() as u64,
        h.segment_hint(PATTERNS).ram,
        "patterns.bin"
    );
    assert_eq!(
        b.patterns().rich.memory_usage() as u64,
        h.segment_hint(RICH).ram,
        "rich.json"
    );
    // `overrides.bin` as an edge's layer loads it (#153 §5.5).
    if let Some(o) = &h.overrides {
        let bytes = DirBlobs(c.dir.path().to_path_buf())
            .blob(&o.blob)
            .expect("overrides.bin");
        let part = picket_bundle::overrides::OverridesPart::load_within(
            std::sync::Arc::from(head_id),
            o,
            &bytes,
            h.hash_seed,
            &picket_bundle::alloc::Allowance::unlimited(),
        )
        .expect("overrides.bin loads");
        assert_eq!(part.memory_usage() as u64, o.ram, "overrides.bin");
        assert_eq!(bytes.len() as u64, o.size, "overrides.bin size");
    }
    let total: u64 = h
        .shards
        .iter()
        .chain(&h.cold_shards)
        .map(|r| r.ram)
        .chain(h.ip_shards.iter().map(|r| r.ram))
        .chain(h.segment_hints.values().map(|s| s.ram))
        .sum();
    assert_eq!(
        total,
        b.memory_usage() as u64,
        "the bundle holds the sum of its parts' hints"
    );
}

/// picket-rules' reference matcher over the bundle's rules as its feeds stand now, in bundle
/// order.
pub async fn reference(c: &Core, bundle: &str) -> BundleMatcher {
    let (spec, rows) = reference_rows(c, bundle).await;
    picket_core::compiler::source::reference_matcher(spec.purpose, &rows)
        .with_regex_budget(spec.pattern_budget)
        .with_public_suffix_list(picket_core::psl::rules_list())
}

/// The head picket-bundle's reference compile builds from the bundle's rules as its feeds stand
/// now, in bundle order: its `overrides`, `answers_digest` and `has_answers` don't depend on how
/// core shards and tiers the keys (#153 §6.6), so a core head's equal them.
pub async fn reference_head(c: &Core, bundle: &str) -> Head {
    let (spec, rows) = reference_rows(c, bundle).await;
    let action = spec.rules_action();
    let rules: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
    let feeds: Vec<&str> = rows.iter().map(|r| r.feed.as_str()).collect();
    let mut opts = picket_bundle::compile::CompileOptions::new(action, Some(picket_core::psl::rules_list()));
    opts.pattern_budget = spec.pattern_budget;
    opts.feeds = spec.isolates_feeds().then_some(feeds.as_slice());
    let compiled = picket_bundle::compile::compile_rules(&rules, &opts);
    picket_bundle::compile::build(
        &compiled,
        &picket_bundle::compile::BuildOptions::new(bundle, action),
    )
    .expect("the reference build")
    .head
}

/// Every rule of a view in bundle order. Each feed is one page, so it is read once: smaller pages read
/// the whole feed again for each.
pub fn rows_in_order(view: &View<'_>, db: &rusqlite::Connection) -> picket_core::entries::Result<Vec<Row>> {
    let mut rows = Vec::new();
    for (feed, _) in view.feeds() {
        rows.extend(view.order_page(db, feed, None, usize::MAX, &mut 0)?.0);
    }
    Ok(rows)
}

/// The bundle and its rules as its feeds stand now, in bundle order.
pub async fn reference_rows(c: &Core, bundle: &str) -> (Spec, Vec<Row>) {
    let model = c.state.config.model().await.unwrap();
    let def = model.bundles.get(bundle).unwrap().clone();
    let spec = Spec::of(&def, &model);
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            let snapshot = spec::snapshot(&entries, &spec);
            let view = View::new(&entries, &spec, &snapshot.runs)?;
            let out = rows_in_order(&view, db)?;
            drop(view);
            Ok::<_, anyhow::Error>((spec, out))
        })
        .await
        .unwrap()
}

/// A query.
#[derive(Clone, Debug)]
pub struct Q {
    pub name: Option<String>,
    pub ip: Option<std::net::IpAddr>,
    pub qtype: u16,
    pub client_ip: Option<std::net::IpAddr>,
    pub client: Option<String>,
    pub tags: Vec<String>,
}

impl Q {
    pub fn name(n: &str) -> Q {
        Q {
            name: Some(n.to_string()),
            ip: None,
            qtype: 1,
            client_ip: None,
            client: None,
            tags: vec![],
        }
    }
    pub fn ip(ip: &str) -> Q {
        Q {
            ip: Some(ip.parse().unwrap()),
            ..Q::name("")
        }
    }
}

fn with_ctx<R>(q: &Q, f: impl FnOnce(&QueryCtx<'_>) -> R) -> R {
    let names: Vec<&str> = q.client.iter().map(String::as_str).collect();
    let tags: Vec<&str> = q.tags.iter().map(String::as_str).collect();
    f(&QueryCtx {
        qtype: q.qtype,
        client_ip: q.client_ip,
        client_names: &names,
        client_tags: &tags,
    })
}

fn labels(n: &str) -> Vec<&[u8]> {
    if n.is_empty() {
        return vec![];
    }
    n.split('.').map(str::as_bytes).collect()
}

/// The published bundle's decision (cold stage included), as text.
pub fn decide(b: &Bundle, pages: &MemPages, q: &Q) -> String {
    let d = with_ctx(q, |ctx| match (&q.name, q.ip) {
        (_, Some(ip)) => {
            let d = b.lookup_ip(ip, ctx);
            if d.cold == picket_bundle::ColdCheck::Needed {
                let c = b.lookup_ip_cold(ip, pages);
                d.with_cold(c)
            } else {
                d
            }
        }
        (Some(n), None) => b.lookup_labels_full(&labels(n), ctx, pages),
        _ => unreachable!(),
    });
    outcome(&d.outcome)
}

/// The reference matcher's decision, as text.
pub fn decide_ref(m: &BundleMatcher, q: &Q) -> String {
    let o = with_ctx(q, |ctx| match (&q.name, q.ip) {
        (_, Some(ip)) => m.match_ip(ip, ctx).outcome,
        (Some(n), None) => m.match_name(&labels(n), ctx).outcome,
        _ => unreachable!(),
    });
    match o {
        // A block bundle publishes no exception: the edge finds nothing where core can name the
        // one that cancelled its feed's block.
        Outcome::Exception => outcome(&Outcome::None),
        o => outcome(&o),
    }
}

/// The decision in the parity tables' syntax (records sorted: their order isn't a decision).
pub fn outcome(o: &Outcome) -> String {
    use picket_rules::ip::netip_string;
    use picket_rules::rewrite::RewriteAnswer;
    match o {
        Outcome::None => "none".into(),
        Outcome::Allow => "allowed".into(),
        Outcome::InScope => "in-scope".into(),
        Outcome::Exception => "allow".into(),
        Outcome::Block => "block".into(),
        Outcome::HostMapping(ips) => {
            let mut v: Vec<String> = ips.iter().map(|ip| netip_string(*ip)).collect();
            v.sort();
            format!("hosts {}", v.join(","))
        }
        Outcome::Rewrite(RewriteAnswer::Cname(c)) => format!("rewrite cname {c}"),
        Outcome::Rewrite(RewriteAnswer::Rcode(r)) => format!("rewrite rcode {r}"),
        Outcome::Rewrite(RewriteAnswer::Records(recs)) => {
            let mut v: Vec<String> = recs
                .iter()
                .map(|(t, val)| format!("{t}={}", val.to_text()))
                .collect();
            v.sort();
            v.dedup();
            format!("rewrite records {}", v.join("|")).trim().to_string()
        }
    }
}

/// `n` block rules on names of their own, which take about 18 bytes each on an edge: random ones, as
/// similar names pack into far less.
pub fn block_rules(prefix: &str, n: usize) -> String {
    (0..n)
        .map(|i| format!("||{}^\n", random_name(prefix, i)))
        .collect()
}

/// The `i`th name of [`block_rules`].
pub fn random_name(prefix: &str, i: usize) -> String {
    let hash = picket_bundle::hash::KeyHash::of(0, format!("{prefix}{i}").as_bytes());
    format!("{prefix}{:032x}.example", hash.0)
}

/// The bytes the hot part of `bundle`'s version takes on an edge.
pub fn hot_bytes(c: &Core, head: &str) -> u64 {
    load(c, head).2.shards.iter().map(|s| s.ram).sum()
}
