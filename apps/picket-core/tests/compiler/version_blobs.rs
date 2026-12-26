//! Which blobs the retained bundle versions name (`bundle_version_blobs`), against the set worked out
//! from the versions' heads: a blob missing there would be deleted while an edge may need it, and
//! one too many would never go (#2239).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use picket_bundle::{Head, Manifest};
use picket_core::blobs::{self, kind};
use picket_core::clock::ManualTime;
use picket_core::compiler::build::BuildJob;
use picket_core::compiler::retention::BundleRetention;
use picket_core::compiler::{BuildCx, store};
use picket_core::retention::{RetentionCx, RetentionHook};
use picket_core::scheduler::{HeavyJob, Step};
use rand::rngs::StdRng;
use rand::seq::IndexedRandom;
use rand::{RngExt, SeedableRng};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::common::bundles::{build, build_row, manual_feed, put_entity, retire, save, settle, ui};
use crate::common::{self, Core};

type Set = BTreeSet<String>;

fn strings(c: &Connection, sql: &str) -> Vec<String> {
    let mut st = c.prepare(sql).unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Every blob a head names, by its own bytes and its bases' manifests.
fn blobs_of_head(dir: &Path, id: &str, json: &str) -> Set {
    let head = Head::from_bytes(json.as_bytes()).unwrap();
    let mut out: Set = [id.to_owned()].into();
    out.extend(head.segments.values().cloned());
    out.extend(head.overrides.iter().map(|o| o.blob.clone()));
    for r in head.shards.iter().chain(&head.cold_shards) {
        let manifest = std::fs::read(blobs::path(dir, &r.base).unwrap()).expect("a base's manifest");
        let manifest = Manifest::from_bytes(&manifest).unwrap();
        out.extend(manifest.files.values().map(|f| f.blake3.clone()));
        out.insert(r.base.clone());
        out.extend(r.deltas.iter().map(|d| d.blake3.clone()));
    }
    for r in &head.ip_shards {
        out.insert(r.base.clone());
        out.extend(r.deltas.iter().map(|d| d.blake3.clone()));
    }
    out
}

/// Compares the recorded blobs of every retained version with its head, and returns them all.
fn compare(db: &Connection, dir: &Path) -> Set {
    let versions: Vec<(String, String, String)> = db
        .prepare("SELECT bundle_id, head_id, heads_json FROM bundle_versions")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let mut all = Set::new();
    for (bundle, head, json) in versions {
        let rows = store::version_blobs(db, &bundle, &head).unwrap();
        let named: Set = rows.iter().cloned().collect();
        assert_eq!(rows.len(), named.len(), "{bundle} {head}: a blob is named once");
        for id in &named {
            let file = blobs::path(dir, id).unwrap();
            assert!(file.exists(), "{bundle} {head}: {id} has its file");
            let row = blobs::info(db, id).unwrap();
            assert!(row.is_some(), "{bundle} {head}: {id} has its row");
        }
        let want = blobs_of_head(dir, &head, &json);
        let missing: Vec<_> = want.difference(&named).collect();
        assert!(missing.is_empty(), "{bundle} {head} doesn't name {missing:?}");
        // The side index isn't in the head.
        let more: Vec<_> = named.difference(&want).collect();
        assert_eq!(more.len(), 1, "{bundle} {head} also names {more:?}");
        let index = std::fs::read(blobs::path(dir, more[0]).unwrap()).unwrap();
        assert!(index.starts_with(b"PKTSIDX\0"), "{bundle} {head}: {}", more[0]);
        let row = store::build_row(db, &bundle).unwrap();
        if let Some(row) = row.filter(|r| r.head_id.as_ref() == Some(&head)) {
            assert_eq!(row.state.override_index.as_ref(), Some(more[0]), "{bundle}");
        }
        all.extend(named);
    }
    let rows: Set = strings(db, "SELECT blake3 FROM bundle_version_blobs")
        .into_iter()
        .collect();
    assert_eq!(rows, all, "each row is of a retained version");
    all
}

/// Runs `f` on the writer, so that no build commits meanwhile.
async fn alone<T: Send + 'static>(c: &Core, f: impl FnOnce(&Connection, &Path) -> T + Send + 'static) -> T {
    let dir = c.state.data_dir.clone();
    let done = c.state.db.write(move |db| Ok::<_, anyhow::Error>(f(db, &dir)));
    done.await.unwrap()
}

pub(crate) async fn check(c: &Core) {
    alone(c, |db, dir| {
        compare(db, dir);
    })
    .await;
}

/// The versions (bundle and head), and those retention must keep if they were last used before
/// `cutoff`: the published and the pinned ones.
fn versions(db: &Connection, cutoff: &str) -> (Set, Set) {
    let all = "SELECT bundle_id || ' ' || head_id FROM bundle_versions v";
    let kept = format!(
        "{all} WHERE last_used_at >= '{cutoff}'
           OR EXISTS (SELECT 1 FROM bundle_builds b WHERE b.bundle_id = v.bundle_id AND b.head_id = v.head_id)
           OR EXISTS (SELECT 1 FROM edge_pins p WHERE p.kind = 'bundle' AND p.target = v.bundle_id AND p.id = v.head_id)"
    );
    let set = |sql: &str| strings(db, sql).into_iter().collect();
    (set(all), set(&kept))
}

/// Runs bundle retention, then checks that it dropped the versions out of use and no other, and
/// that the blobs it left are those the versions and builds name.
async fn retain(c: &Core) {
    let now = c.state.clock.now();
    let window = c.state.settings().retention.short_term.as_secs();
    let cutoff = now - jiff::SignedDuration::from_secs(i64::try_from(window).unwrap());
    let cutoff = picket_core::util::ts(&cutoff);
    let (before, kept) = alone(c, move |db, _| versions(db, &cutoff)).await;
    let hook = BundleRetention::of(&c.state);
    while hook.step(&RetentionCx::of(&c.state)).await.unwrap() == Step::More {}
    let grace = picket_core::util::ts(&(now - jiff::SignedDuration::from_hours(1)));
    alone(c, move |db, dir| {
        let (after, _) = versions(db, "");
        let left: Set = before.intersection(&after).cloned().collect();
        assert_eq!(left, kept, "the versions in use stay, the others go");
        let named = compare(db, dir);
        let marked: Set = strings(db, "SELECT blake3 FROM bundle_build_blobs")
            .into_iter()
            .collect();
        let old = format!("SELECT blake3 FROM blobs WHERE kind = 'bundle' AND created_at < '{grace}'");
        for id in strings(db, &old) {
            let in_use = named.contains(&id) || marked.contains(&id);
            assert!(in_use, "{id} is kept, and nothing names it");
        }
    })
    .await;
}

/// Checks that no finished build of `bundle` left marks.
async fn no_marks(c: &Core, bundle: &'static str) {
    common::idle(c).await;
    let sql = format!("SELECT blake3 FROM bundle_build_blobs WHERE bundle_id = '{bundle}'");
    let marks = alone(c, move |db, _| strings(db, &sql)).await;
    assert!(marks.is_empty(), "{bundle}: {marks:?}");
}

/// A core on the directory `dir`, or a new one, whose bundles are built only when the test asks.
struct Running {
    c: Core,
    _held: picket_core::feeds::dirty::DispatchGuard,
}

async fn start(
    time: &ManualTime,
    dir: Option<(tempfile::TempDir, picket_core::instance::InitOutcome)>,
) -> Running {
    let opts = picket_core::run::StartOptions {
        release_dir: "/nonexistent/picket-core/edge".into(),
        time: Some(time.clone()),
        ..Default::default()
    };
    let c = match dir {
        Some((dir, init)) => common::start_core_in(dir, init, opts).await,
        None => common::start_core_with(Some(json!({"web": {"tls": "off"}})), opts).await,
    };
    c.state.clock.pin(true);
    // One stamp for every head, so the same content gives the same head again.
    c.state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    let _held = c.state.feeds.dirty().suppress_dispatch();
    Running { c, _held }
}

/// Stops the core and starts it on a copy of its directory, recovered from `backup` if given.
async fn restart(r: Running, time: &ManualTime, backup: Option<&[u8]>) -> Running {
    r.c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(r.c.dir.path(), dir.path());
    if let Some(bytes) = backup {
        let files = tempfile::tempdir().unwrap();
        let file = files.path().join("b.tar.zst");
        std::fs::write(&file, bytes).unwrap();
        let (to, from) = (dir.path().to_str().unwrap(), file.to_str().unwrap());
        let out = common::run_bin(&["recover", "--data-dir", to, "--archive", from]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    start(time, Some((dir, r.c.init.clone()))).await
}

/// The feed of both bundles: names, some of them exceptions or rewrites, a pattern, and addresses.
fn text(rng: &mut StdRng) -> String {
    let mut out = String::new();
    for i in 0..40 {
        match rng.random_range(0..6) {
            0 | 1 => out.push_str(&format!("||n{i}.example^\n")),
            2 => out.push_str(&format!("@@||x.n{i}.example^\n")),
            3 if i % 5 == 0 => out.push_str(&format!("10.{i}.0.0/16\n")),
            4 if i % 7 == 0 => out.push_str(&format!("||n{i}.example^$dnsrewrite=192.0.2.{i}\n")),
            5 if i % 9 == 0 => out.push_str(&format!("/^ads{i}[0-9]+\\./\n")),
            _ => {}
        }
    }
    out.push_str("||always.example^\n");
    out
}

fn definition(bundle: &str, budget: u32) -> serde_json::Value {
    json!({"id": bundle, "name": bundle, "feeds": [{"feed": "vf"}], "max_shard_keys": 8,
           "pattern_budget_mib": budget})
}

async fn delete(c: &Core, bundle: &str) {
    let path = format!("/bundles/{bundle}");
    let r = ui(c, reqwest::Method::DELETE, &path).send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

/// Defines `bundle`. Another budget gives another head of the same blobs.
async fn define(c: &Core, bundle: &str, budget: u32) {
    put_entity(c, "bundles", bundle, definition(bundle, budget)).await;
    settle(c, bundle).await;
    common::idle(c).await;
}

/// Takes a random number of steps of a build of `bundle`; retention may run between two of them.
async fn part_of_a_build(c: &Core, bundle: &str, time: &ManualTime, rng: &mut StdRng, to_the_end: bool) {
    let mut job = BuildJob::new(BuildCx::of(&c.state), bundle);
    let stop = rng.random_range(1..25);
    let mut steps = 0;
    while job.phase_name() != "done" && (to_the_end || steps < stop) {
        job.step().await.unwrap();
        steps += 1;
        if rng.random_bool(0.2) {
            // Past the hour that new blobs are kept for anyway.
            time.advance(Duration::from_secs(2 * 3600));
            retain(c).await;
        }
    }
}

/// Real builds of two bundles that share a feed, in a random order with everything that ends or
/// brings back a version. After each step the recorded blobs are those the heads name.
async fn random_core(seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let rng = &mut rng;
    let time = ManualTime::new();
    let mut r = start(&time, None).await;
    let mut backup: Option<Vec<u8>> = None;
    manual_feed(&r.c, "vf", json!({})).await;
    save(&r.c, "vf", &text(rng)).await;
    for b in ["va", "vb"] {
        define(&r.c, b, 224).await;
    }
    check(&r.c).await;
    let (mut again, mut pinned) = (0, 0);
    for step in 0..36 {
        // The clock's steps end a session.
        r.c.session = common::new_session(&r.c.state);
        let c = &r.c;
        let b = *["va", "vb"].choose(rng).unwrap();
        // The first steps are one of each kind.
        let op = if step < 11 { step } else { rng.random_range(0..14) };
        match op {
            0 | 11 => {
                save(c, "vf", &text(rng)).await;
                build(c, b).await.unwrap();
                no_marks(c, b).await;
            }
            1 | 13 => {
                save(c, "vf", &text(rng)).await;
                part_of_a_build(c, b, &time, rng, op == 13).await;
            }
            // Another head, then the one before it again, which is still stored.
            2 => {
                let first = build(c, b).await.unwrap();
                define(c, b, 200).await;
                assert_ne!(build_row(c, b).await.unwrap().1.unwrap(), first);
                check(c).await;
                define(c, b, 224).await;
                again += u32::from(build_row(c, b).await.unwrap().1.unwrap() == first);
            }
            // A version goes before older ones; the hour's grace is over.
            3 => {
                let drop = rng.random_range(0..4);
                c.state
                    .db
                    .write(move |db| {
                        db.execute(
                            "UPDATE bundle_versions SET last_used_at = '2000-01-01T00:00:00.000000Z'
                             WHERE number % 4 = ?1",
                            [drop],
                        )?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await
                    .unwrap();
                time.advance(Duration::from_secs(2 * 3600));
                retain(c).await;
            }
            4 => {
                time.advance(Duration::from_secs(rng.random_range(10..80) * 3600));
                retain(c).await;
            }
            // An edge is served a version that is no longer published: it stays while it is pinned,
            // however old, and may go then. Retention's own check says so.
            5 => {
                let pick = rng.random_range(1..1000);
                alone(c, move |db, _| {
                    db.execute("DELETE FROM edge_pins WHERE edge_id = 'pinning'", [])
                        .unwrap();
                    db.execute(
                        "INSERT INTO edge_pins(edge_id, kind, target, id, served_seq, pinned_at)
                         SELECT 'pinning', 'bundle', bundle_id, head_id, 1, published_at FROM bundle_versions v
                         WHERE NOT EXISTS (SELECT 1 FROM bundle_builds b WHERE b.head_id = v.head_id)
                         ORDER BY number * ?1 % 1009 LIMIT 1",
                        [pick],
                    )
                    .unwrap();
                    db.execute("UPDATE bundle_versions SET last_used_at = '2000-01-01T00:00:00.000000Z'", [])
                        .unwrap();
                })
                .await;
                time.advance(Duration::from_secs(2 * 3600));
                retain(c).await;
                let sql = "SELECT v.head_id FROM bundle_versions v JOIN edge_pins p ON p.id = v.head_id
                           WHERE p.edge_id = 'pinning'";
                pinned += alone(c, |db, _| strings(db, sql)).await.len();
            }
            6 => {
                delete(c, b).await;
                common::idle(c).await;
                check(c).await;
                define(c, b, 224).await;
            }
            7 => {
                retire(c, b).await;
                build(c, b).await.unwrap();
            }
            // The bundle is deleted and created again while it builds.
            8 | 12 => {
                save(c, "vf", &text(rng)).await;
                let mut job = BuildJob::new(BuildCx::of(&c.state), b);
                for _ in 0..rng.random_range(3..25) {
                    if job.phase_name() != "commit" {
                        job.step().await.unwrap();
                    }
                }
                delete(c, b).await;
                put_entity(c, "bundles", b, definition(b, 224)).await;
                time.advance(Duration::from_secs(2 * 3600));
                retain(c).await;
                while job.phase_name() != "done" {
                    job.step().await.unwrap();
                }
                drop(job);
                check(c).await;
                settle(c, b).await.unwrap();
                no_marks(c, b).await;
            }
            _ => {
                if let Some(bytes) = backup.take() {
                    r = restart(r, &time, Some(&bytes)).await;
                } else {
                    let answer = ui(c, reqwest::Method::GET, "/instance/backup")
                        .send()
                        .await
                        .unwrap();
                    assert!(answer.status().is_success());
                    backup = Some(answer.bytes().await.unwrap().to_vec());
                    r = restart(r, &time, None).await;
                }
            }
        }
        check(&r.c).await;
    }
    assert!(again > 0, "an older head was published again");
    assert!(pinned > 0, "an old version stayed for its pin");
    time.advance(Duration::from_secs(100 * 3600));
    retain(&r.c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_blobs_of_every_version_are_those_its_head_names() {
    random_core(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_blobs_of_every_version_are_those_its_head_names_in_another_order() {
    random_core(2).await;
}

/// A retention that fails while it collects has removed no file of a version it keeps, and the next
/// one ends its work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_collection_that_fails_loses_no_file_of_a_version() {
    let time = ManualTime::new();
    let r = start(&time, None).await;
    let c = &r.c;
    let mut rng = StdRng::seed_from_u64(4);
    manual_feed(c, "vf", json!({})).await;
    save(c, "vf", &text(&mut rng)).await;
    define(c, "va", 224).await;
    save(c, "vf", &text(&mut rng)).await;
    build(c, "va").await.unwrap();
    let fail = |sql: &'static str| alone(c, move |db, _| db.execute_batch(sql).unwrap());
    let hook = BundleRetention::of(&c.state);
    let cx = || RetentionCx::of(&c.state);
    time.advance(Duration::from_secs(80 * 3600));
    // First the versions can't go, then their blobs.
    for table in ["bundle_versions", "blobs"] {
        let sql = match table {
            "blobs" => "CREATE TRIGGER fails AFTER DELETE ON blobs BEGIN SELECT RAISE(ABORT, 'x'); END",
            _ => "CREATE TRIGGER fails AFTER DELETE ON bundle_versions BEGIN SELECT RAISE(ABORT, 'x'); END",
        };
        fail(sql).await;
        assert!(hook.step(&cx()).await.is_err(), "{table}");
        fail("DROP TRIGGER fails").await;
        check(c).await;
        // Versions that went stay gone when their blobs can't: files go only after that commit.
        let sql = "SELECT head_id FROM bundle_versions WHERE bundle_id = 'va'";
        let left = alone(c, |db, _| strings(db, sql)).await.len();
        assert_eq!(left, if table == "blobs" { 1 } else { 2 }, "{table}");
    }
    retain(c).await;
}

/// What the tables have to say, kept the simple way: each version's blobs in full.
#[derive(Clone, Default)]
struct Model {
    versions: BTreeMap<(String, String), Set>,
    /// Each bundle's published head.
    current: BTreeMap<String, String>,
    /// The blobs a build in progress names.
    building: BTreeMap<String, Set>,
    /// The blobs a feed's run names.
    runs: Set,
}

impl Model {
    fn in_use(&self) -> Set {
        let mut out = self.runs.clone();
        out.extend(self.versions.values().flatten().cloned());
        out.extend(self.building.values().flatten().cloned());
        out
    }

    fn compare(&self, c: &Connection, step: usize) {
        let mut all = Set::new();
        for ((of, head), want) in &self.versions {
            let named = store::version_blobs(c, of, head).unwrap();
            assert_eq!(
                &named.iter().cloned().collect::<Set>(),
                want,
                "step {step}: {head}"
            );
            assert_eq!(named.len(), want.len(), "step {step}: {head}");
            all.extend(named);
        }
        let rows = strings(c, "SELECT blake3 FROM bundle_version_blobs");
        assert_eq!(rows.into_iter().collect::<Set>(), all, "step {step}");
    }
}

const OLD: &str = "2026-01-01T00:00:00.000000Z";
const NEW: &str = "2026-01-02T00:00:00.000000Z";
const GRACE: &str = "2026-01-01T12:00:00.000000Z";

/// Publishes `head` with `named`, as a commit does.
fn publish(tx: &rusqlite::Transaction<'_>, bundle: &str, head: &str, named: &Set, incarnation: i64) {
    let known: Option<i64> = tx
        .query_row(
            "SELECT number FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
            [bundle, head],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    if known.is_none() {
        tx.execute(
            "INSERT INTO bundle_versions(bundle_id, head_id, heads_json, feed_runs_json, definition_hash,
                definition_json, published_at, compiler, incarnation)
             VALUES (?1, ?2, '', '{}', '', '', ?3, 1, ?4)",
            params![bundle, head, NEW, incarnation],
        )
        .unwrap();
        store::name_blobs(tx, bundle, tx.last_insert_rowid(), named, &BTreeMap::new(), NEW).unwrap();
    }
    store::claim_row(tx, bundle, incarnation).unwrap();
    tx.execute(
        "INSERT INTO bundle_builds(bundle_id, incarnation, head_id) VALUES (?1, ?2, ?3)
         ON CONFLICT(bundle_id) DO UPDATE SET head_id = ?3",
        params![bundle, incarnation, head],
    )
    .unwrap();
    store::clear_work(tx, bundle).unwrap();
}

/// A build of some blobs of the published version, some others and its own head; not every one ends
/// in a version.
fn a_build(
    tx: &rusqlite::Transaction<'_>,
    model: &mut Model,
    rng: &mut StdRng,
    b: &str,
    head: &str,
    inc: i64,
) {
    let mut named: Set = (0..12)
        .filter(|_| rng.random_bool(0.4))
        .map(|i| format!("shared{i}"))
        .collect();
    if let Some(cur) = model.current.get(b) {
        let before = &model.versions[&(b.to_owned(), cur.clone())];
        named.extend(before.iter().filter(|_| rng.random_bool(0.8)).cloned());
    }
    named.insert(head.to_owned());
    store::clear_work(tx, b).unwrap();
    // Every blob is old enough to be collected.
    let written: Vec<(String, u64)> = named
        .iter()
        .filter(|id| *id == head || rng.random_bool(0.5))
        .map(|id| (id.clone(), 1))
        .collect();
    store::pending_blobs(tx, b, &written, OLD).unwrap();
    for id in &named {
        blobs::register_named(tx, id, kind::BUNDLE, 1, OLD).unwrap();
    }
    store::protect_blobs(tx, b, &named).unwrap();
    model.building.insert(b.into(), named.clone());
    if rng.random_bool(0.7) {
        // Retention between the last step and the commit.
        let unnamed = blobs::unreferenced(tx, &[kind::BUNDLE], Some(GRACE), 1000).unwrap();
        assert!(unnamed.iter().all(|id| !model.in_use().contains(id)), "{head}");
        publish(tx, b, head, &named, inc);
        model.building.remove(b);
        model.versions.insert((b.into(), head.into()), named);
        model.current.insert(b.into(), head.into());
    }
}

/// Drops versions in any order, then the blobs nothing names.
fn retention(tx: &rusqlite::Transaction<'_>, model: &mut Model, rng: &mut StdRng) {
    let gone: Vec<(String, String)> = model
        .versions
        .keys()
        .filter(|(of, head)| model.current.get(of) != Some(head) && rng.random_bool(0.4))
        .cloned()
        .collect();
    store::drop_versions(tx, &gone).unwrap();
    for g in &gone {
        model.versions.remove(g);
    }
    let old = format!("SELECT blake3 FROM blobs WHERE created_at < '{GRACE}'");
    let old: Set = strings(tx, &old).into_iter().collect();
    let kinds = [kind::BUNDLE, kind::DOWNLOAD];
    let unnamed = blobs::unreferenced(tx, &kinds, Some(GRACE), 1000).unwrap();
    let want: Set = old.difference(&model.in_use()).cloned().collect();
    assert_eq!(unnamed.iter().cloned().collect::<Set>(), want);
    for id in &unnamed {
        tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [id]).unwrap();
    }
}

/// Deletes the bundle, retired or not yet, or creates it again.
fn delete_or_create(
    tx: &rusqlite::Transaction<'_>,
    model: &mut Model,
    rng: &mut StdRng,
    b: &str,
    exists: bool,
) {
    if !exists {
        tx.execute(
            "INSERT INTO bundles(id, name, purpose, max_shard_keys) VALUES (?1, ?1, 'block', 1)",
            [b],
        )
        .unwrap();
        return;
    }
    tx.execute("DELETE FROM bundles WHERE id = ?1", [b]).unwrap();
    if rng.random_bool(0.5) {
        tx.execute("DELETE FROM bundle_builds WHERE bundle_id = ?1", [b])
            .unwrap();
        model.current.remove(b);
    }
    store::clear_work(tx, b).unwrap();
    model.building.remove(b);
}

/// Thousands of steps on the tables alone, with sets of blobs no real build would give: they come
/// back, two bundles share them, and other tables name them too.
#[test]
fn random_versions_name_the_blobs_of_a_simple_model() {
    let dir = tempfile::tempdir().unwrap();
    let opts = picket_core::db::DbOptions::core(dir.path());
    picket_core::db::schema::create_fresh(&opts, &picket_core::db::schema::CORE).unwrap();
    let mut c = Connection::open(&opts.path).unwrap();
    c.execute_batch("PRAGMA synchronous = OFF").unwrap();
    let mut rng = StdRng::seed_from_u64(3);
    let mut model = Model::default();
    let mut saved: Option<(std::path::PathBuf, Model)> = None;
    let mut heads = 0;
    let mut came_back = 0;
    for step in 0..6000 {
        let b = *["a", "b"].choose(&mut rng).unwrap();
        let tx = c.transaction().unwrap();
        let incarnation = store::incarnation(&tx, b).unwrap();
        match rng.random_range(0..16) {
            0..=5 => {
                let Some(inc) = incarnation else { continue };
                heads += 1;
                a_build(&tx, &mut model, &mut rng, b, &format!("{b}-head{heads}"), inc);
            }
            // An older version again, which is still stored.
            6 | 7 => {
                let Some(inc) = incarnation else { continue };
                let stored: Vec<_> = model.versions.iter().filter(|((of, _), _)| of == b).collect();
                let Some(((_, head), named)) = stored.choose(&mut rng) else {
                    continue;
                };
                publish(&tx, b, head, named, inc);
                came_back += u32::from(model.current.get(b) != Some(head));
                model.current.insert(b.into(), head.clone());
                model.building.remove(b);
            }
            8..=10 => retention(&tx, &mut model, &mut rng),
            // A feed's run names the same bytes, or no longer.
            11 => {
                let id = format!("shared{}", rng.random_range(0..12));
                if model.runs.remove(&id) {
                    tx.execute("DELETE FROM feed_runs WHERE blob = ?1", [&id])
                        .unwrap();
                } else {
                    blobs::register_named(&tx, &id, kind::DOWNLOAD, 1, OLD).unwrap();
                    tx.execute(
                        "INSERT INTO feed_runs(feed_id, downloaded_at, status, blob) VALUES ('f', ?1, 'accepted', ?2)",
                        [OLD, &id],
                    )
                    .unwrap();
                    model.runs.insert(id);
                }
            }
            12 => delete_or_create(&tx, &mut model, &mut rng, b, incarnation.is_some()),
            // A build stops: a restart empties its work.
            13 => {
                for of in ["a", "b"] {
                    store::clear_work(&tx, of).unwrap();
                }
                model.building.clear();
            }
            // A backup, or its recovery.
            _ => {
                tx.commit().unwrap();
                if let Some((file, then)) = saved.take_if(|_| rng.random_bool(0.3)) {
                    c = Connection::open(&file).unwrap();
                    c.execute_batch("PRAGMA synchronous = OFF").unwrap();
                    model = then;
                } else if saved.is_none() {
                    let file = dir.path().join(format!("backup{step}.db"));
                    c.execute("VACUUM INTO ?1", [file.to_str().unwrap()]).unwrap();
                    saved = Some((file, model.clone()));
                }
                continue;
            }
        }
        tx.commit().unwrap();
        model.compare(&c, step);
    }
    assert!(heads > 500 && came_back > 100, "{heads} heads, {came_back} again");
}
