//! The crash matrix on core's own publishers (docs/decisions/0003-feed-storage.md, Tests): a
//! feed run (`feeds::ingest`'s final transaction), a fold (`feeds::maintain`'s publication), a
//! rebuild (`feeds::rebuild`'s), and a feed's deletion with the removal of its store by
//! retention. Each runs in a core whose feed stores are on the fault-injecting file system,
//! and is interrupted at every call that creates, writes, syncs, renames or removes: once as an
//! error the job sees, once as a power cut. (`store::crash` interrupts the same protocol below
//! core's jobs, the merge of a store's deltas among them.)
//!
//! What is checked at every such point:
//!
//! * readers see the feed as it was before the job or as it is after it, never anything
//!   between, and the rows say the same;
//! * a job that failed on an error left no file of its own, under `feeds/` or `staging/`, and
//!   runs again to the state after;
//! * a start on what a power cut leaves finds no store damaged, every file the rows name, and
//!   no other file under `feeds/` once it is up and has done what a start sets off (the run
//!   of a saved file no run has read, the rebuild of a store its row marks).
//!
//! The same matrix on a bundle build's publication (decision 0060): the routine build a feed run
//! sets off (a delta of keys and a new file of address runs), and the full build a damaged key
//! set sets off (a new base). A failed build leaves the key set as it was and no file of its
//! own; a start on what a power cut leaves finds no key set damaged, every file the rows name
//! and no other, and the bundle ends where an undisturbed build leaves it.
//!
//! Below the matrix: a failed step of the stores' maintenance inside the hourly retention, the
//! scrub at a file it cannot read, a rebuild whose reads fail one by one, the store of a feed
//! deleted before it published, and a key set damaged while core runs, found by a read and by
//! the key scrub, that its full build makes whole without a restart.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use picket_core::clock::ManualTime;
use picket_core::compiler::BuildEvent;
use picket_core::compiler::keyset::{HeadRow, KeySet, SpillLimits};
use picket_core::feeds::testkit;
use picket_core::retention::RetentionHook;
use picket_core::scheduler::Step;
use picket_core::store::control;
use picket_core::store::fs::{Fault, Fs, MemFs, Op};
use picket_rules::compile::Part;
use reqwest::Method;
use serde_json::json;

use crate::common::bundles::{save, wait};
use crate::common::feeds::{create_feed, ui};
use crate::common::{self, Core, FileSave};

/// Where the stores are on the test file system, whatever the data directory.
const ROOT: &str = "/d";
const FEED: &str = "cm";
const COUNTED: [Op; 8] = [
    Op::Create,
    Op::Write,
    Op::Sync,
    Op::Rename,
    Op::SyncDir,
    Op::Unlink,
    Op::CreateDir,
    Op::RemoveDir,
];

/// A core and the disk its feed stores are on.
struct Sut {
    c: Core,
    mem: MemFs,
}

async fn core_on(
    dir: tempfile::TempDir,
    init: picket_core::instance::InitOutcome,
    mem: &MemFs,
    time: Option<ManualTime>,
) -> Core {
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        feed_stores: Some((Arc::new(mem.clone()), PathBuf::from(ROOT))),
        time,
        ..Default::default()
    };
    // Another test's forked child may hold a copy of the directory's lock for a moment (as
    // `common::start_core_with` rides out).
    let mut retry = common::wait::Retry::new(
        std::time::Duration::from_secs(2),
        std::time::Duration::from_millis(20),
        std::time::Duration::from_millis(20),
    );
    let (state, info) = loop {
        match picket_core::run::start_with(dir.path(), stop.clone(), opts.clone()).await {
            Err(e) if e.code == picket_core::error::EXIT_IN_USE && retry.again().await => {}
            r => break r.unwrap(),
        }
    };
    let session = common::new_session(&state);
    Core {
        dir,
        init,
        state,
        info,
        stop,
        session,
    }
}

/// A core on a copy of `s`'s data directory and on what a power cut now leaves of its stores'
/// disk. `s` at rest has everything durable, so this is also a copy of a core at rest.
async fn on_image(s: &Sut) -> Sut {
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(s.c.dir.path(), dir.path());
    let mem = s.mem.crash_image();
    // A start empties the data directory's `staging/` before it looks at the stores. The
    // stores of this test are on a disk of their own, so theirs is emptied here.
    for f in staged(&mem) {
        mem.unlink(&f).unwrap();
    }
    mem.count_only(&COUNTED);
    let c = core_on(dir, s.c.init.clone(), &mem, None).await;
    // What a start sets off is done before anything is looked at: the run of a saved file no
    // run has read yet, the rebuild of a store its row marks.
    wait("the start's work", || async {
        !c.state.feeds.is_busy(FEED) && common::wait::is_idle(&c.state)
    })
    .await;
    Sut { c, mem }
}

/// Stops `s` and starts a core on what a power cut now leaves.
async fn restarted(s: Sut) -> Sut {
    s.c.stop.cancel();
    on_image(&s).await
}

fn names(prefix: &str, n: std::ops::Range<usize>) -> String {
    n.map(|i| format!("{prefix}{i}.example\n")).collect()
}

/// The feed after two saves: a base, and a delta large enough that a fold is due.
async fn baseline() -> Sut {
    baseline_at(None).await
}

/// A core whose clock is `time`, with the feed and no file of it yet.
async fn fresh(time: Option<ManualTime>) -> Sut {
    let mem = MemFs::new();
    mem.create_dir_all(Path::new(ROOT)).unwrap();
    mem.sync_dir(Path::new("/")).unwrap();
    mem.count_only(&COUNTED);
    let (dir, init, _, _) = common::init_dir();
    common::set_settings(dir.path(), json!({"web": {"tls": "off"}}));
    let c = core_on(dir, init, &mem, time).await;
    create_feed(
        &c,
        json!({"id": FEED, "name": "CM", "provider": "manual", "format": "plain"}),
    )
    .await;
    Sut { c, mem }
}

/// [`baseline`], in a core whose clock is `time`.
async fn baseline_at(time: Option<ManualTime>) -> Sut {
    let s = fresh(time).await;
    save(&s.c, FEED, &names("a", 0..300)).await;
    save(
        &s.c,
        FEED,
        &format!("{}{}", names("a", 0..150), names("b", 0..150)),
    )
    .await;
    assert_eq!(testkit::view(&s.c.state, FEED).unwrap().segs.len(), 2);
    s
}

/// What readers see and what the rows say.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    /// (key, the run that added it, the run that closed it) of every store the feed has or had.
    entries: Vec<(String, u64, Option<u64>)>,
    /// (the store's feed id, its head run), by directory.
    heads: Vec<(String, u64)>,
    /// The files the rows name, as [`on_disk`] lists them.
    files: Vec<String>,
}

impl Seen {
    /// A few numbers, for a failed check's message.
    fn brief(&self) -> String {
        let open = self.entries.iter().filter(|e| e.2.is_none()).count();
        format!(
            "{open} open and {} closed entries, heads {:?}, files {:?}",
            self.entries.len() - open,
            self.heads,
            self.files
        )
    }

    /// With every run named by its place among the runs named: a job that ran again after a
    /// try that failed has a later run id and leaves the same feed.
    fn ranked(&self) -> Ranked {
        let mut runs: Vec<u64> = self
            .entries
            .iter()
            .flat_map(|e| [Some(e.1), e.2])
            .flatten()
            .chain(self.heads.iter().map(|h| h.1))
            .collect();
        runs.sort_unstable();
        runs.dedup();
        let rank = |r: u64| runs.binary_search(&r).unwrap_or(usize::MAX);
        Ranked {
            entries: self
                .entries
                .iter()
                .map(|e| (e.0.clone(), rank(e.1), e.2.map(rank)))
                .collect(),
            heads: self.heads.iter().map(|h| (h.0.clone(), rank(h.1))).collect(),
            files: self.files.len(),
        }
    }
}

/// [`Seen`] with its runs by rank ([`Seen::ranked`]), and its files counted.
#[derive(Debug, PartialEq, Eq)]
struct Ranked {
    entries: Vec<(String, usize, Option<usize>)>,
    heads: Vec<(String, usize)>,
    files: usize,
}

async fn seen(s: &Sut) -> Seen {
    let mut entries: Vec<_> = testkit::rows(&s.c.state, FEED)
        .into_iter()
        .map(|r| (r.key, r.first_run, r.removed_run))
        .collect();
    entries.sort();
    let (heads, files) =
        s.c.state
            .db
            .read(|c| {
                let mut heads = Vec::new();
                let mut files = Vec::new();
                for row in control::stores(c)? {
                    for seg in control::segments(c, row.dir)? {
                        files.push(format!("{}/{}", row.dir, seg.file));
                    }
                    heads.push((row.feed_id, row.head_run));
                }
                files.sort();
                Ok::<_, anyhow::Error>((heads, files))
            })
            .await
            .unwrap();
    Seen {
        entries,
        heads,
        files,
    }
}

/// The files under `feeds/` on the stores' disk.
fn on_disk(mem: &MemFs) -> Vec<String> {
    let mut files: Vec<String> = mem
        .files()
        .iter()
        .filter_map(|p| p.strip_prefix(format!("{ROOT}/feeds")).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    files.sort();
    files
}

fn staged(mem: &MemFs) -> Vec<PathBuf> {
    mem.files()
        .into_iter()
        .filter(|p| p.starts_with(format!("{ROOT}/staging")))
        .collect()
}

async fn newest_run(c: &Core) -> (i64, String, String) {
    c.state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT id, status, coalesce(kind, 'download') FROM feed_runs WHERE feed_id = ?1
                 ORDER BY id DESC LIMIT 1",
                [FEED],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
        .unwrap()
}

async fn retention_pass(c: &Core) -> anyhow::Result<()> {
    let hook = picket_core::feeds::retention::FeedRetention::of(&c.state);
    let mut steps = 0;
    while hook
        .step(&picket_core::retention::RetentionCx::of(&c.state))
        .await?
        == Step::More
    {
        steps += 1;
        assert!(steps < 10_000, "the feeds' retention does not come to an end");
    }
    Ok(())
}

/// Steps the stores' maintenance (a merge, a fold, the removal of a deleted feed's store)
/// until none is due; false when a step failed. Each call starts anew, so it doesn't wait to try a store
/// again that failed in an earlier one.
async fn maintained(c: &Core) -> bool {
    use picket_core::feeds::maintain::{Stores, step_with};
    let stores = Stores::new(c.state.entries.clone(), c.state.keys.clone(), Arc::default());
    let cx = stores.cx(&c.state.db, &picket_core::retention::RetentionCx::of(&c.state));
    let mut steps = 0;
    loop {
        match step_with(&cx, 100).await {
            Ok(true) => {}
            Ok(false) => return true,
            Err(_) => return false,
        }
        steps += 1;
        assert!(steps < 10_000, "the stores' maintenance does not come to an end");
    }
}

/// Saves the feed's file and waits for the end of its run. A run that fails leaves no row,
/// so the wait is for the feed to be free.
async fn save_and_wait(c: &Core, text: &str) {
    let (_, file) = common::bundles::get(c, &format!("/feeds/{FEED}/file")).await;
    let base = file["version"].as_str().map(str::to_string);
    let r = ui(c, Method::PUT, &format!("/feeds/{FEED}/file"))
        .base_version(&base)
        .header("content-type", "text/plain")
        .body(text.to_string())
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    wait("the save's run to end", || async {
        !c.state.feeds.is_busy(FEED) && common::wait::is_idle(&c.state)
    })
    .await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    /// A save and its run.
    Run,
    /// The fold the baseline's delta makes due.
    Fold,
    /// The rebuild of the store, a block of whose base is damaged.
    Rebuild,
    /// The feed's deletion, and retention's removal of its store.
    Delete,
}

/// The third file: ten names leave, ten come. `again` is the same list in another file, for
/// the run after one that failed.
fn third(again: bool) -> String {
    format!(
        "{}{}{}{}",
        if again { "# once more\n" } else { "" },
        names("a", 10..150),
        names("b", 0..150),
        names("c", 0..10)
    )
}

/// Flips bytes inside a block of the feed's base, where neither the footer nor an index is.
fn damage_base(s: &Sut) {
    let view = testkit::view(&s.c.state, FEED).unwrap();
    let path = view.segs[0].path().to_path_buf();
    let mut bytes = s.mem.read(&path).unwrap();
    let at = bytes.len() / 3;
    for b in &mut bytes[at..at + 16] {
        *b ^= 0xff;
    }
    s.mem.overwrite(&path, &bytes);
}

/// Does `job` and waits for its end; true when it did what it was to do.
async fn perform(s: &Sut, job: Job, again: bool) -> bool {
    let c = &s.c;
    match job {
        Job::Run => {
            let before = newest_run(c).await.0;
            save_and_wait(c, &third(again)).await;
            let (id, status, _) = newest_run(c).await;
            id > before && status == "accepted"
        }
        Job::Fold => maintained(c).await && testkit::view(&c.state, FEED).unwrap().segs.len() == 1,
        Job::Rebuild => {
            let reg = c.state.entries.registry().clone();
            let dir = reg.live(FEED).unwrap().dir;
            let before = newest_run(c).await.0;
            if reg.mark_damaged(dir, "a test found its base damaged") {
                // A new mark wakes the rebuild watcher. Wait for setup to persist the mark,
                // or for a successful rebuild to clear it, before checking for an idle lane.
                wait("the rebuild to start", || async {
                    !reg.is_damaged(dir)
                        || c.state
                            .db
                            .read(move |db| control::store(db, dir))
                            .await
                            .unwrap()
                            .is_some_and(|row| row.damaged.is_some())
                })
                .await;
            } else {
                // An existing mark sends no notification. Request this retry explicitly.
                picket_core::feeds::rebuild::request(&c.state);
            }
            wait("the rebuild's end", || async {
                !c.state.feeds.is_busy(FEED) && common::wait::is_idle(&c.state)
            })
            .await;
            let (id, status, kind) = newest_run(c).await;
            !reg.is_damaged(dir) && id > before && kind == "rebuild" && status == "accepted"
        }
        Job::Delete => {
            let r = ui(c, Method::DELETE, &format!("/feeds/{FEED}"))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success() || r.status() == reqwest::StatusCode::NOT_FOUND);
            wait("the purge", || async {
                !c.state.feeds.is_busy(FEED) && common::wait::is_idle(&c.state)
            })
            .await;
            // The hourly pass removes the store of a deleted feed that no recorded run names
            // (`feeds::maintain`, which the pass steps).
            maintained(c).await && c.state.entries.registry().stores_of(FEED).is_empty()
        }
    }
}

/// The start state of `job`.
async fn prepared(base: &Sut, job: Job) -> Sut {
    let s = on_image(base).await;
    if job == Job::Rebuild {
        damage_base(&s);
    }
    s
}

async fn matrix(job: Job) {
    let base = baseline().await;
    let before = seen(&base).await;
    assert_eq!(on_disk(&base.mem), before.files);

    // Undisturbed: what the job leaves, and how many calls it makes.
    let s = prepared(&base, job).await;
    let start = s.mem.calls();
    assert!(perform(&s, job, false).await, "{job:?}");
    let calls = s.mem.calls() - start;
    let after = seen(&s).await;
    assert_ne!(before, after, "{job:?} changes something");
    // A rebuild reads the entries of a damaged block back from the kept downloads, under new
    // ids and its own run: what it leaves is compared by key.
    let keys = |seen: &Seen| -> Vec<String> {
        let mut k: Vec<String> = seen
            .entries
            .iter()
            .filter(|e| e.2.is_none())
            .map(|e| e.0.clone())
            .collect();
        k.sort();
        k
    };
    let same = |a: &Seen, b: &Seen| match job {
        Job::Rebuild => keys(a) == keys(b) && a.files.len() == b.files.len(),
        _ => a.ranked() == b.ranked(),
    };
    let s = restarted(s).await;
    assert!(same(&seen(&s).await, &after), "{job:?}, started again");
    assert_eq!(on_disk(&s.mem), after.files, "{job:?}, started again");
    drop(s);
    assert!(calls > 2, "{job:?}: {calls} calls");
    // A job that is done in two steps (the deletion, then the removal of the store) may be
    // cut between them: it is then done again from where it is.
    let again = matches!(job, Job::Rebuild | Job::Delete);

    for n in 0..calls {
        // An error the job sees.
        let note = format!("{job:?}, error at call {n}");
        let s = prepared(&base, job).await;
        s.mem.fail_at(n, Fault::Error);
        let done = perform(&s, job, false).await;
        s.mem.heal();
        if !done {
            // A damaged store is not read; whole ones read as before, with no file more.
            if !again {
                let now = seen(&s).await;
                assert!(same(&now, &before), "{note}: {}", now.brief());
                assert_eq!(on_disk(&s.mem), before.files, "{note}");
            }
            assert_eq!(staged(&s.mem), Vec::<PathBuf>::new(), "{note}");
            assert!(perform(&s, job, true).await, "{note}: the job again");
        }
        let now = seen(&s).await;
        assert!(same(&now, &after), "{note}: {}", now.brief());
        // A file whose removal failed stays until the next start; no other is left over.
        let s = restarted(s).await;
        assert!(same(&seen(&s).await, &now), "{note}, started again");
        assert_eq!(on_disk(&s.mem), now.files, "{note}, started again");
        drop(s);

        // A power cut: after the start, the feed is as before the job or as after it.
        let note = format!("{job:?}, power cut at call {n}");
        let s = prepared(&base, job).await;
        s.mem.fail_at(n, Fault::Crash);
        let _ = perform(&s, job, false).await;
        let s = restarted(s).await;
        let damaged = s.c.state.entries.registry().damaged();
        if job != Job::Rebuild {
            assert!(damaged.is_empty(), "{note}: {damaged:?}");
        }
        if again {
            // The damage is still there, or the rebuild was published; the feed is deleted
            // and its store still there, or gone. Either way the job from here ends where an
            // undisturbed one does.
            let _ = perform(&s, job, true).await;
        }
        let now = seen(&s).await;
        assert!(
            same(&now, &after) || (!again && same(&now, &before)),
            "{note}: {}",
            now.brief()
        );
        assert_eq!(on_disk(&s.mem), now.files, "{note}");
        assert_eq!(staged(&s.mem), Vec::<PathBuf>::new(), "{note}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feed_run_interrupted_anywhere_is_whole_or_absent() {
    matrix(Job::Run).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fold_interrupted_anywhere_is_whole_or_absent() {
    matrix(Job::Fold).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_interrupted_anywhere_ends_at_the_same_feed() {
    matrix(Job::Rebuild).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_interrupted_anywhere_leaves_no_file() {
    matrix(Job::Delete).await;
}

// ---------------------------------------------------------------------------------------------
// A bundle build's publication

/// The bundle of the build matrix.
const BUNDLE: &str = "ck";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Build {
    /// The build a feed run sets off: a delta of keys and a new file of address runs.
    Routine,
    /// The build a damaged key set sets off: every key again, as a new base.
    Fresh,
}

/// A file of the feed: names `a` and `b`, and networks.
fn listing(a: std::ops::Range<usize>, b: std::ops::Range<usize>, nets: &[&str]) -> String {
    let mut text = format!("{}{}", names("a", a), names("b", b));
    for n in nets {
        text.push_str(n);
        text.push('\n');
    }
    text
}

/// Requests a build of the bundle and waits for its end; true when the bundle is built at the
/// feed's newest run.
async fn build_now(c: &Core, force: bool) -> bool {
    c.state.feeds.dirty().flush();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        BUNDLE,
        picket_core::compiler::Request {
            reasons: ["test".to_string()].into(),
            force,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    built(c).await
}

/// Waits for the compiler to rest; true when the bundle is built at the feed's newest run.
async fn built(c: &Core) -> bool {
    wait("the build's end", || async {
        !c.state.compiler.busy(BUNDLE) && common::wait::is_idle(&c.state)
    })
    .await;
    let run = newest_run(c).await.0;
    matches!(
        common::bundles::build_row(c, BUNDLE).await,
        Some((status, Some(_), runs)) if status == "ok" && runs.get(FEED) == Some(&run)
    )
}

/// The feed with networks, and a bundle that takes it built after each of two saves: its key
/// set is a base, a delta and a file of address runs.
async fn bundle_baseline() -> Sut {
    let s = fresh(None).await;
    common::bundles::put_entity(
        &s.c,
        "bundles",
        BUNDLE,
        json!({"id": BUNDLE, "name": BUNDLE, "feeds": [{"feed": FEED}]}),
    )
    .await;
    // Large enough that a delta of a few dozen keys is no quarter of the base: it is not merged.
    save(&s.c, FEED, &listing(0..3000, 0..0, &["10.0.0.0/8"])).await;
    assert!(build_now(&s.c, false).await);
    save(
        &s.c,
        FEED,
        &listing(0..2990, 0..20, &["10.0.0.0/8", "192.0.2.0/24"]),
    )
    .await;
    assert!(build_now(&s.c, false).await);
    let kinds = file_kinds(&key_seen(&s).await.files);
    assert_eq!(kinds, "bdi", "a base, a delta, the runs");
    s
}

/// What readers of the bundle's key set see, and the files the rows of every key set name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeySeen {
    /// (key, part, value, tier) in key order.
    keys: Vec<(String, picket_rules::compile::Part, u64, Option<String>)>,
    /// The bundle's files, as the rows name them, in their order.
    files: Vec<String>,
    /// Every key set's files, as [`key_files_on_disk`] lists them.
    named: Vec<String>,
}

/// The letters of `files`' kinds (`b`ase, `d`elta, `i` address runs), in their order: a build
/// done again names its files with other numbers.
fn file_kinds(files: &[String]) -> String {
    files
        .iter()
        .filter_map(|f| f.strip_suffix(".kv")?.rsplit('-').next())
        .collect()
}

async fn key_seen(s: &Sut) -> KeySeen {
    let keys = s.c.state.keys.head_rows(BUNDLE).unwrap();
    let rows = s.c.state.db.read(picket_core::store::keys::rows).await.unwrap();
    let mut named = Vec::new();
    let mut files = Vec::new();
    for r in rows {
        for f in &r.files {
            named.push(format!("{}/{}", r.dir, f.file));
            if r.bundle == BUNDLE {
                files.push(f.file.clone());
            }
        }
    }
    named.sort();
    KeySeen { keys, files, named }
}

/// The files under `bundles/` on the stores' disk.
fn key_files_on_disk(mem: &MemFs) -> Vec<String> {
    let mut files: Vec<String> = mem
        .files()
        .iter()
        .filter_map(|p| p.strip_prefix(format!("{ROOT}/bundles")).ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    files.sort();
    files
}

/// Does `job`; true when it did what it was to do. `again`: after a try that failed.
async fn perform_build(s: &Sut, job: Build, again: bool) -> bool {
    let c = &s.c;
    match job {
        // The run is the start state's; its build is the job.
        Build::Routine => build_now(c, again).await,
        Build::Fresh => {
            let reg = c.state.keys.registry().clone();
            if reg.is_damaged(BUNDLE) {
                // An earlier try failed, or a start found the mark in the row: the build again.
                if !build_now(c, true).await {
                    return false;
                }
            } else {
                // Found by a read or the scrub: the mark asks for the full build itself.
                let mut events = c.state.compiler.events();
                reg.mark_damaged(BUNDLE, "a test found it damaged");
                common::wait::next_build(c, &mut events, BUNDLE).await;
                if !built(c).await {
                    return false;
                }
            }
            // From the row: after a power cut the files cannot be read.
            let files: Vec<String> = c
                .state
                .db
                .read(|c| picket_core::store::keys::row(c, BUNDLE))
                .await
                .unwrap()
                .map(|r| r.files.into_iter().map(|f| f.file).collect())
                .unwrap_or_default();
            !reg.is_damaged(BUNDLE) && file_kinds(&files) == "bi"
        }
    }
}

/// The start state of `job`.
async fn build_prepared(base: &Sut, job: Build) -> Sut {
    let s = on_image(base).await;
    if job == Build::Routine {
        // The run: ten names leave, ten come, a network goes. Its build waits in the dirty set.
        save_and_wait(&s.c, &listing(10..2990, 0..30, &["10.0.0.0/8"])).await;
    }
    s
}

async fn build_matrix(job: Build) {
    let base = bundle_baseline().await;
    let before = key_seen(&base).await;
    assert_eq!(key_files_on_disk(&base.mem), before.named);

    let s = build_prepared(&base, job).await;
    let start = s.mem.calls();
    assert!(perform_build(&s, job, false).await, "{job:?}");
    let calls = s.mem.calls() - start;
    let after = key_seen(&s).await;
    assert_eq!(key_files_on_disk(&s.mem), after.named, "{job:?}");
    let same = |a: &KeySeen, b: &KeySeen| a.keys == b.keys && file_kinds(&a.files) == file_kinds(&b.files);
    let s = restarted(s).await;
    assert!(same(&key_seen(&s).await, &after), "{job:?}, started again");
    assert_eq!(
        key_files_on_disk(&s.mem),
        key_seen(&s).await.named,
        "{job:?}, started again"
    );
    drop(s);
    assert!(calls > 4, "{job:?}: {calls} calls");

    for n in 0..calls {
        // An error the build sees: it publishes nothing and leaves no file; the next is whole.
        let note = format!("{job:?} build, error at call {n}");
        let s = build_prepared(&base, job).await;
        let at_start = key_seen(&s).await;
        s.mem.fail_at(n, Fault::Error);
        let done = perform_build(&s, job, false).await;
        s.mem.heal();
        if !done {
            let now = key_seen(&s).await;
            assert!(same(&now, &at_start), "{note}: {now:?}");
            assert_eq!(key_files_on_disk(&s.mem), at_start.named, "{note}");
            assert_eq!(staged(&s.mem), Vec::<PathBuf>::new(), "{note}");
            assert_eq!(s.c.state.keys.work_files(), 0, "{note}: a work file stayed");
            assert!(perform_build(&s, job, true).await, "{note}: the build again");
        }
        let now = key_seen(&s).await;
        assert!(same(&now, &after), "{note}: {now:?}");
        let s = restarted(s).await;
        let damaged = s.c.state.keys.registry().damaged();
        assert!(damaged.is_empty(), "{note}, started again: {damaged:?}");
        let again = key_seen(&s).await;
        assert!(same(&again, &now), "{note}, started again");
        assert_eq!(key_files_on_disk(&s.mem), again.named, "{note}, started again");
        drop(s);

        // A power cut: the start finds nothing damaged by it, and the build from there ends
        // where an undisturbed one does.
        let note = format!("{job:?} build, power cut at call {n}");
        let s = build_prepared(&base, job).await;
        let at_start = key_seen(&s).await;
        s.mem.fail_at(n, Fault::Crash);
        let _ = perform_build(&s, job, false).await;
        let s = restarted(s).await;
        let now = key_seen(&s).await;
        assert_eq!(key_files_on_disk(&s.mem), now.named, "{note}");
        assert_eq!(staged(&s.mem), Vec::<PathBuf>::new(), "{note}");
        // What the rows name is whole: the start found no damage (a full build's own mark,
        // recorded before the cut, is acted on by the start).
        let damaged = s.c.state.keys.registry().damaged();
        assert!(damaged.is_empty(), "{note}: {damaged:?}");
        assert!(same(&now, &after) || same(&now, &at_start), "{note}: {now:?}");
        if !same(&now, &after) {
            assert!(perform_build(&s, job, true).await, "{note}: the build again");
            assert!(same(&key_seen(&s).await, &after), "{note}: the build again");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_routine_bundle_build_interrupted_anywhere_is_whole_or_absent() {
    build_matrix(Build::Routine).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_build_of_a_damaged_key_set_interrupted_anywhere_is_whole_or_absent() {
    build_matrix(Build::Fresh).await;
}

/// Spilled build scratch under tight disk quota (ENOSPC) and with a live reader held across
/// fresh-base zero-copy placement: ENOSPC fails the build without marking the healthy key set
/// damaged or leaving staging files behind, the retry succeeds, and an open reader keeps its old
/// view intact until dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_spilled_build_keeps_old_readers_and_cleans_up_on_quota_exhaustion() {
    let base = bundle_baseline().await;
    let s = build_prepared(&base, Build::Routine).await;
    s.c.state.keys.set_spill_limits(SpillLimits {
        changed_bytes: 512,
        ops_bytes: 512,
        ..Default::default()
    });
    let before = key_seen(&s).await;

    // 1. Tight quota derived from MemFs's live+open-handle allocation accounting forces ENOSPC
    //    specifically on spilled build scratch writes.
    let used_now = s.mem.used_bytes();
    let qf_before = s.mem.quota_failures().len();
    s.mem.set_quota(Some(used_now + 64));
    assert!(
        !perform_build(&s, Build::Routine, false).await,
        "build under tight quota must fail"
    );
    s.mem.set_quota(None);
    assert!(
        s.mem.quota_failures()[qf_before..]
            .iter()
            .any(|p| p.to_string_lossy().contains("keyset-scratch")),
        "expected StorageFull quota failure on keyset-scratch writes, got {:?}",
        &s.mem.quota_failures()[qf_before..]
    );
    let build_err: Option<String> =
        s.c.state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT error FROM bundle_builds WHERE bundle_id = ?1",
                    [BUNDLE],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
    assert!(
        build_err
            .as_deref()
            .is_some_and(|e| e.contains("no space left") || e.contains("StorageFull")),
        "expected StorageFull error recorded on failed build, got {build_err:?}"
    );
    assert!(
        !s.c.state.keys.registry().is_damaged(BUNDLE),
        "ENOSPC on spilled build must not mark healthy key set damaged"
    );
    assert_eq!(
        staged(&s.mem),
        Vec::<PathBuf>::new(),
        "staging clean after ENOSPC"
    );
    assert_eq!(s.c.state.keys.work_files(), 0);
    assert_eq!(key_seen(&s).await.keys, before.keys);

    // Retry with quota lifted succeeds cleanly.
    assert!(perform_build(&s, Build::Routine, true).await);
    assert_eq!(staged(&s.mem), Vec::<PathBuf>::new());
    let after_routine = key_seen(&s).await;
    assert_ne!(after_routine.keys, before.keys);

    // 2. Hold an old reader view across a spilled Fresh build (zero-copy fresh-base placement).
    let old_view = s.c.state.keys.registry().view(BUNDLE);
    let old_files: Vec<PathBuf> = old_view.files().map(|f| f.path().to_path_buf()).collect();
    assert!(!old_files.is_empty());
    assert!(perform_build(&s, Build::Fresh, false).await);
    assert_eq!(staged(&s.mem), Vec::<PathBuf>::new());
    // Replaced file paths must remain present while the old reader is pinned.
    for old_f in &old_files {
        assert!(
            s.mem.read(old_f).is_some(),
            "replaced file must stay live while old reader is pinned: {}",
            old_f.display()
        );
    }
    // Old reader still reads every previous key from its pinned files.
    let mut old_count = 0usize;
    let mut w = old_view.walk("").unwrap();
    while w.pull().unwrap().is_some() {
        old_count += 1;
    }
    assert_eq!(old_count, after_routine.keys.len());
    drop(w);
    drop(old_view);
    let now = key_seen(&s).await;
    assert_eq!(now.keys, after_routine.keys);
    assert_eq!(key_files_on_disk(&s.mem), now.named);
    for old_f in old_files {
        assert!(
            s.mem.read(&old_f).is_none(),
            "replaced file must unlink once last reader drops: {}",
            old_f.display()
        );
    }
}

/// Lead review note 4 (decision 0060 §8): a key-set file that a start finds missing, short or
/// not the file its row's hash names is damage, never a failed start. The bundle builds in full
/// at once: its keys as they were, every shard a new base of a new version, the mark gone. Its
/// neighbour's key set is not touched.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_key_set_builds_in_full_and_holds_up_no_other_bundle() {
    let base = bundle_baseline().await;
    common::bundles::put_entity(
        &base.c,
        "bundles",
        "other",
        json!({"id": "other", "name": "other", "feeds": [{"feed": FEED}]}),
    )
    .await;
    common::bundles::build(&base.c, "other").await.unwrap();
    let before = key_seen(&base).await;
    let other = base.c.state.keys.head_rows("other").unwrap();
    let head = common::bundles::build_row(&base.c, BUNDLE)
        .await
        .unwrap()
        .1
        .unwrap();
    let dir = base
        .c
        .state
        .db
        .read(|c| Ok::<_, anyhow::Error>(picket_core::store::keys::row(c, BUNDLE)?.unwrap().dir))
        .await
        .unwrap();
    let path = |file: &str| PathBuf::from(format!("{ROOT}/bundles/{dir}/{file}"));
    let other_files = |seen: &KeySeen| -> Vec<String> {
        let mine: Vec<String> = seen.files.iter().map(|f| format!("{dir}/{f}")).collect();
        seen.named.iter().filter(|f| !mine.contains(f)).cloned().collect()
    };

    for (what, file) in [("missing", 1), ("short", 0), ("not its hash", 2)] {
        let s = on_image(&base).await;
        // Damaged while the core was stopped: the next start finds it.
        let victim = path(&before.files[file]);
        let bytes = s.mem.read(&victim).unwrap();
        match what {
            "missing" => {
                s.mem.unlink(&victim).unwrap();
                s.mem.sync_dir(victim.parent().unwrap()).unwrap();
            }
            "short" => s.mem.overwrite(&victim, &bytes[..bytes.len() - 7]),
            _ => {
                // The last byte of the hash the file carries.
                let mut b = bytes.clone();
                *b.last_mut().unwrap() ^= 0x5a;
                s.mem.overwrite(&victim, &b);
            }
        }
        let s = restarted(s).await;
        assert!(
            s.c.state.keys.registry().damaged().is_empty(),
            "{what}: the full build ended the mark"
        );
        let now = key_seen(&s).await;
        assert_eq!(now.keys, before.keys, "{what}: the keys as they were");
        assert_eq!(file_kinds(&now.files), "bi", "{what}: a new base and the runs");
        assert_eq!(
            other_files(&now),
            other_files(&before),
            "{what}: the other bundle's files"
        );
        assert_eq!(s.c.state.keys.head_rows("other").unwrap(), other, "{what}");
        assert_eq!(key_files_on_disk(&s.mem), now.named, "{what}");
        let damaged: Option<String> =
            s.c.state
                .db
                .read(|c| Ok::<_, anyhow::Error>(picket_core::store::keys::row(c, BUNDLE)?.unwrap().damaged))
                .await
                .unwrap();
        assert_eq!(damaged, None, "{what}: the row's mark went with the full build");
        // The edges get a new version whose shards are all bases.
        let new_head = common::bundles::build_row(&s.c, BUNDLE).await.unwrap().1.unwrap();
        assert_ne!(new_head, head, "{what}");
        let (_, _, h) = common::bundles::load(&s.c, &new_head);
        assert!(
            h.shards.iter().chain(&h.cold_shards).all(|s| s.deltas.is_empty())
                && h.ip_shards.iter().all(|s| s.deltas.is_empty()),
            "{what}: every shard a base"
        );
    }
}

/// The bundle of the tests of damage found at run time: the feed's names in its cold part.
const COLD: &str = "kc";

/// The feed with a network, and a bundle that takes it as cold, built: its key set is a base
/// that holds every name in the cold part, and a file of address runs.
async fn cold_baseline() -> Sut {
    let s = fresh(None).await;
    common::bundles::put_entity(
        &s.c,
        "bundles",
        COLD,
        json!({"id": COLD, "name": COLD, "feeds": [{"feed": FEED, "tier": "cold"}]}),
    )
    .await;
    save(&s.c, FEED, &listing(0..3000, 0..0, &["10.0.0.0/8"])).await;
    common::bundles::build(&s.c, COLD).await.unwrap();
    let keys = s.c.state.keys.head_rows(COLD).unwrap();
    assert!(
        keys.iter().all(|k| k.1 == Part::Cold),
        "every name in the cold part"
    );
    assert_eq!(file_kinds(&files_of(&s.c, COLD).await), "bi");
    s
}

/// The files `bundle`'s key-set row names, in their order.
async fn files_of(c: &Core, bundle: &'static str) -> Vec<String> {
    c.state
        .db
        .read(move |c| picket_core::store::keys::row(c, bundle))
        .await
        .unwrap()
        .map(|r| r.files.into_iter().map(|f| f.file).collect())
        .unwrap_or_default()
}

/// The path of the base of `bundle`'s key set on the stores' disk.
async fn base_of(c: &Core, bundle: &'static str) -> PathBuf {
    let row = c
        .state
        .db
        .read(move |c| picket_core::store::keys::row(c, bundle))
        .await
        .unwrap()
        .unwrap();
    let base = row.files.iter().find(|f| f.file.ends_with("-b.kv")).unwrap();
    PathBuf::from(format!("{ROOT}/bundles/{}/{}", row.dir, base.file))
}

/// Flips a byte in the middle of the part at `(offset, length)` of the key-set file at `path`,
/// in place: the file keeps its length and the hash its trailer carries, so an open does not
/// see it, and a read of the part does.
fn damage_part(mem: &MemFs, path: &Path, part: &str, key: &str) {
    let fs: picket_core::store::fs::FsRef = Arc::new(mem.clone());
    let f = picket_core::store::kv::KvFile::open(&fs, path, None).unwrap();
    let (off, len) = match part {
        "filter" => f.filter_part(),
        _ => f.block_part(key.as_bytes()).unwrap(),
    };
    drop(f);
    let mut bytes = mem.read(path).unwrap();
    let at = usize::try_from(off + len / 2).unwrap();
    bytes[at] ^= 0x5a;
    mem.overwrite(path, &bytes);
}

/// Records a hit of `key` in `bundle` now, as an edge's report of a block does.
async fn hit(c: &Core, bundle: &'static str, key: &str) {
    let seed = picket_bundle::hash::bundle_hash_seed(bundle);
    let hash = picket_bundle::hash::KeyHash::of(seed, key.as_bytes())
        .0
        .to_be_bytes()
        .to_vec();
    let (key, now) = (key.to_string(), c.state.clock.now_ts());
    c.state
        .db
        .write(move |db| {
            let seq = picket_core::store::control::next_hit(db)?;
            db.execute(
                "INSERT OR REPLACE INTO bundle_key_hits(bundle_id, hash128, last_hit_at, key, stored_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![bundle, hash, now, key, seq],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// A core on `base`'s image whose bundle `COLD` has a byte of `part` (the key filter, or the
/// block that holds `key`) of its base flipped, with a hit of `key` since its last build. An
/// open reads neither part, so the start installs the files as the view and finds nothing; the
/// damage is for a read or the scrub to find, as one that happens while core runs.
async fn cold_damaged(base: &Sut, part: &str, key: &str) -> Sut {
    let s = on_image(base).await;
    let path = base_of(&s.c, COLD).await;
    damage_part(&s.mem, &path, part, key);
    let s = restarted(s).await;
    assert!(
        s.c.state.keys.registry().damaged().is_empty(),
        "{part}: whole at the start"
    );
    hit(&s.c, COLD, key).await;
    s
}

/// After the damage of [`cold_damaged`] was found: the full build commits (no restart, though
/// the damaged files were the bundle's view until then: it reads nothing of them, not the cold
/// keys hit since the last build), ends the mark, and gives the keys as they were in a new base.
async fn rebuilt_in_full(
    s: &Sut,
    events: &mut tokio::sync::broadcast::Receiver<BuildEvent>,
    before: &[HeadRow],
    note: &str,
) {
    let e = common::wait::next_build(&s.c, events, COLD).await;
    assert!(matches!(e, BuildEvent::Built { .. }), "{note}: {e:?}");
    assert!(
        s.c.state.keys.registry().damaged().is_empty(),
        "{note}: the full build ended the mark"
    );
    assert_eq!(
        s.c.state.keys.head_rows(COLD).unwrap(),
        before,
        "{note}: the keys as they were"
    );
    assert_eq!(
        file_kinds(&files_of(&s.c, COLD).await),
        "bi",
        "{note}: a new base and the runs"
    );
    let damaged =
        s.c.state
            .db
            .read(|c| Ok::<_, anyhow::Error>(picket_core::store::keys::row(c, COLD)?.unwrap().damaged))
            .await
            .unwrap();
    assert_eq!(damaged, None, "{note}: the row's mark went with the full build");
}

/// Merge B review: damage a read meets in a key set (a byte of its key filter, or of the block
/// that holds a cold key hit since the last build) marks the bundle, and the full build that
/// asks for commits at once, without a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_set_a_read_finds_damaged_builds_in_full_at_once() {
    let base = cold_baseline().await;
    let before = base.c.state.keys.head_rows(COLD).unwrap();
    let key = before[0].0.clone();
    for part in ["filter", "block"] {
        let s = cold_damaged(&base, part, &key).await;
        let reg = s.c.state.keys.registry().clone();
        let mut events = s.c.state.compiler.events();
        let keys = s.c.state.keys.clone();
        let k = key.clone();
        let read = s.c.state.db.read(move |c| keys.head(c, COLD).get(&k)).await;
        assert!(read.is_err(), "{part}: the read fails");
        assert!(reg.is_damaged(COLD), "{part}: the read marked the bundle");
        rebuilt_in_full(&s, &mut events, &before, part).await;
    }
}

/// Merge B review: the key sets' scrub reads past a file it could not read for a reason of the
/// moment (it is due again an hour later, and the files behind it are not held up), and marks a
/// set with a damaged block, whose full build then commits at once.
#[tokio::test(flavor = "multi_thread")]
async fn the_key_scrub_retries_a_failed_read_and_marks_a_damaged_block() {
    const WEEK: i64 = 7 * 86_400;
    let base = cold_baseline().await;
    let before = base.c.state.keys.head_rows(COLD).unwrap();
    let key = before[before.len() / 2].0.clone();
    let s = cold_damaged(&base, "block", &key).await;
    let reg = s.c.state.keys.registry().clone();
    let now = || s.c.state.clock.now().as_second();
    let checked = |bundle: String, file: String| {
        let state = s.c.state.clone();
        async move {
            state
                .db
                .read(move |c| {
                    let row = picket_core::store::keys::row(c, &bundle)?.unwrap();
                    Ok::<_, anyhow::Error>(row.files.into_iter().find(|f| f.file == file).unwrap().checked_at)
                })
                .await
                .unwrap()
        }
    };

    // The first file the scrub reads, its first read failing: the runs, or another bundle's
    // file, with the base queued after them.
    let path = base_of(&s.c, COLD).await;
    let base_file = path.file_name().unwrap().to_string_lossy().into_owned();
    let b = base_file.clone();
    s.c.state
        .db
        .write(move |c| picket_core::store::keys::scrubbed(c, COLD, &b, 1))
        .await
        .unwrap();
    let due = now() - WEEK;
    let (bundle, _, first) =
        s.c.state
            .db
            .read(move |c| picket_core::store::keys::scrub_next(c, due + WEEK, due, &[]))
            .await
            .unwrap()
            .unwrap();
    // One read while the clock ran ahead is due too.
    let ahead =
        s.c.state
            .db
            .read(|c| picket_core::store::keys::scrub_next(c, -100, -100, &[]));
    assert!(ahead.await.unwrap().is_some());
    assert_ne!(first.file, base_file);
    s.mem.count_only(&[Op::Read]);
    s.mem.fail_at(0, Fault::Error);
    let at = now();
    assert!(
        picket_core::feeds::maintain::step(&picket_core::feeds::maintain::MaintainCx::of(&s.c.state))
            .await
            .unwrap()
    );
    s.mem.heal();
    assert!(reg.damaged().is_empty(), "a failed read is no damage");
    let again = checked(bundle.clone(), first.file.clone()).await.unwrap();
    assert!(
        (at - WEEK + 3600..=now() - WEEK + 3600).contains(&again),
        "due again in an hour: {again}"
    );

    // The scrub goes on to the other files, and reaches the damaged block.
    let mut events = s.c.state.compiler.events();
    let mut steps = 0;
    while !reg.is_damaged(COLD) {
        assert!(
            picket_core::feeds::maintain::step(&picket_core::feeds::maintain::MaintainCx::of(&s.c.state))
                .await
                .unwrap(),
            "the scrub ended before it found the damage"
        );
        steps += 1;
        assert!(steps < 10_000, "the scrub does not come to the damaged file");
    }
    assert_eq!(
        checked(bundle, first.file).await,
        Some(again),
        "not read again before its hour"
    );
    rebuilt_in_full(&s, &mut events, &before, "scrub").await;
}

/// #149: a step of the stores' maintenance that fails does not fail the feeds' retention. The
/// pass leaves the stores alone from there, and one after six hours does the fold.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_step_of_the_stores_does_not_fail_the_feeds_retention() {
    let time = ManualTime::new();
    let s = baseline_at(Some(time.clone())).await;
    let before = seen(&s).await;
    // The fold's first write fails.
    s.mem.count_only(&[Op::Write]);
    s.mem.fail_at(0, Fault::Error);
    retention_pass(&s.c).await.unwrap();
    assert_eq!(seen(&s).await, before);
    assert_eq!(on_disk(&s.mem), before.files);
    assert_eq!(staged(&s.mem), Vec::<PathBuf>::new());
    // Nothing fails now, and the stores rest: a pass right after does not fold either.
    retention_pass(&s.c).await.unwrap();
    assert_eq!(seen(&s).await, before);

    time.step_wall(jiff::SignedDuration::from_hours(6));
    retention_pass(&s.c).await.unwrap();
    assert_eq!(testkit::view(&s.c.state, FEED).unwrap().segs.len(), 1);
    assert_eq!(seen(&s).await.entries, before.entries);
}

/// A store whose fold fails each time doesn't hold up the others: here one too large for the space that is
/// left. It is tried again after a few hours.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_cannot_be_folded_does_not_stop_the_others() {
    const SMALL: &str = "small";
    let time = ManualTime::new();
    let s = fresh(Some(time.clone())).await;
    create_feed(
        &s.c,
        json!({"id": SMALL, "name": "Small", "provider": "manual", "format": "plain"}),
    )
    .await;
    for (feed, n) in [(FEED, 20_000), (SMALL, 300)] {
        save(&s.c, feed, &names("a", 0..n)).await;
        let half = format!("{}{}", names("a", 0..n / 2), names("b", 0..n / 2));
        save(&s.c, feed, &half).await;
    }
    let files = |feed: &str| testkit::view(&s.c.state, feed).unwrap().segs.len();
    assert_eq!((files(FEED), files(SMALL)), (2, 2), "both are due");
    s.mem.set_quota(Some(s.mem.used_bytes() + 60_000));
    retention_pass(&s.c).await.unwrap();
    time.step_wall(jiff::SignedDuration::from_mins(61));
    retention_pass(&s.c).await.unwrap();
    assert_eq!((files(FEED), files(SMALL)), (2, 1), "the small one had its turn");

    s.mem.set_quota(None);
    time.step_wall(jiff::SignedDuration::from_hours(6));
    retention_pass(&s.c).await.unwrap();
    assert_eq!(files(FEED), 1, "tried again");
}

/// A store whose fold failed waits behind those that didn't fail, also once it may be tried again: with
/// several such stores there is always one that may.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_that_failed_waits_behind_the_others() {
    const SMALL: &str = "small";
    let time = ManualTime::new();
    let s = fresh(Some(time.clone())).await;
    create_feed(
        &s.c,
        json!({"id": SMALL, "name": "Small", "provider": "manual", "format": "plain"}),
    )
    .await;
    let files = |feed: &str| testkit::view(&s.c.state, feed).unwrap().segs.len();
    let halved = async |feed: &str, n: usize| {
        save(&s.c, feed, &names("a", 0..n)).await;
        let half = format!("{}{}", names("a", 0..n / 2), names("b", 0..n / 2));
        save(&s.c, feed, &half).await;
    };
    halved(FEED, 20_000).await;
    halved(SMALL, 300).await;
    s.mem.set_quota(Some(s.mem.used_bytes() + 60_000));
    retention_pass(&s.c).await.unwrap();
    assert_eq!((files(FEED), files(SMALL)), (2, 2), "the large one failed");
    time.step_wall(jiff::SignedDuration::from_hours(7));
    retention_pass(&s.c).await.unwrap();
    assert_eq!((files(FEED), files(SMALL)), (2, 1), "the small one had its turn");
}

/// The directory of the feed's live store, as the rows hold it.
fn store_dir(c: &Core) -> i64 {
    i64::try_from(c.state.entries.registry().live(FEED).unwrap().dir).unwrap()
}

/// When the scrub last checked the feed's one file, by its row.
async fn checked_at(c: &Core) -> i64 {
    let dir = store_dir(c);
    c.state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT checked_at FROM feed_segments WHERE dir = ?1",
                [dir],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap()
}

/// The files of the other feeds a core starts with are not due a scrub now: the scrub reads the file
/// checked longest ago, and the test fails reads of the feed's own.
async fn only_the_feeds_file_comes_due(c: &Core) {
    let dir = store_dir(c);
    let now = c.state.clock.now().as_second();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE feed_segments SET checked_at = ?2 WHERE dir <> ?1",
                [dir, now],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// #149: the scrub does not stop at a file it could not read for a reason of the moment: the
/// file is due again an hour later. Bytes the device cannot read are the file's damage.
#[tokio::test(flavor = "multi_thread")]
async fn the_scrub_reads_a_file_again_after_a_failed_read_and_marks_one_the_device_cannot_read() {
    const WEEK: i64 = 7 * 86_400;
    let time = ManualTime::new();
    let s = baseline_at(Some(time.clone())).await;
    let now = || s.c.state.clock.now().as_second();
    let pass = || async { retention_pass(&s.c).await.unwrap() };
    let reg = s.c.state.entries.registry().clone();
    // The fold. Eight days on the entries the second save closed are past their window, and
    // another fold leaves the base the scrub then sees first, whole as written.
    pass().await;
    time.step_wall(jiff::SignedDuration::from_hours(8 * 24));
    pass().await;
    assert_eq!(testkit::view(&s.c.state, FEED).unwrap().segs.len(), 1);
    assert_eq!(checked_at(&s.c).await, now());

    // A week later it is due, and its first read fails.
    time.step_wall(jiff::SignedDuration::from_hours(8 * 24));
    only_the_feeds_file_comes_due(&s.c).await;
    s.mem.count_only(&[Op::Read]);
    s.mem.fail_at(0, Fault::Error);
    pass().await;
    assert!(reg.damaged().is_empty());
    assert_eq!(
        checked_at(&s.c).await,
        now() - WEEK + 3600,
        "due again in an hour"
    );
    pass().await;
    assert_eq!(checked_at(&s.c).await, now() - WEEK + 3600, "not before");
    time.step_wall(jiff::SignedDuration::from_mins(61));
    pass().await;
    assert_eq!(checked_at(&s.c).await, now(), "read through");

    // Another week later the device cannot read it: the feed is rebuilt.
    time.step_wall(jiff::SignedDuration::from_hours(8 * 24));
    only_the_feeds_file_comes_due(&s.c).await;
    let before = newest_run(&s.c).await.0;
    let keys = common::feeds::open_entry_keys(&s.c, FEED);
    s.mem.fail_at(0, Fault::Device);
    pass().await;
    wait("the rebuild", || async {
        let (id, status, kind) = newest_run(&s.c).await;
        id > before && kind == "rebuild" && status == "accepted" && !s.c.state.feeds.is_busy(FEED)
    })
    .await;
    assert!(reg.damaged().is_empty());
    assert_eq!(common::feeds::open_entry_keys(&s.c, FEED), keys);
}

/// #149: a feed deleted before its first run published has a store row and no file. Its
/// deletion closes the row like any other, and the store goes with the next pass: it does not
/// stay until a restart.
#[tokio::test(flavor = "multi_thread")]
async fn the_store_of_a_feed_deleted_before_it_published_goes() {
    let s = fresh(None).await;
    // The system feeds publish their first segments in the background. Let them finish
    // before taking the snapshot and imposing a quota on the whole store disk.
    common::settled(&s.c).await;
    let files = on_disk(&s.mem);
    let stores = || async {
        s.c.state
            .db
            .read(|c| {
                Ok::<_, anyhow::Error>(
                    control::stores(c)?
                        .into_iter()
                        .filter(|r| r.feed_id.starts_with(FEED))
                        .count(),
                )
            })
            .await
            .unwrap()
    };
    // The first save's run fails: the disk is full.
    s.mem.set_quota(Some(0));
    save_and_wait(&s.c, &names("a", 0..50)).await;
    s.mem.set_quota(None);
    assert_eq!(stores().await, 1, "the run's setup made the store's row");
    assert!(
        s.c.state.entries.registry().stores_of(FEED).is_empty(),
        "nothing was published"
    );

    assert!(perform(&s, Job::Delete, false).await);
    assert_eq!(stores().await, 0);
    assert_eq!(
        on_disk(&s.mem),
        files,
        "the other feeds' files, and none of this one"
    );
}

/// #149: a read that fails for a reason of the moment while a rebuild reads the store's files
/// fails the rebuild. It publishes nothing and deletes nothing, and the rebuild after it
/// gives every entry back as it was: a whole file is not taken for a lost one.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_that_could_not_read_for_the_moment_loses_nothing() {
    let base = baseline().await;
    let open = |seen: &Seen| -> Vec<(String, u64)> {
        seen.entries
            .iter()
            .filter(|e| e.2.is_none())
            .map(|e| (e.0.clone(), e.1))
            .collect()
    };
    let before = seen(&base).await;
    // How many reads a rebuild of the whole store makes.
    let s = on_image(&base).await;
    s.mem.count_only(&[Op::Read]);
    let start = s.mem.calls();
    assert!(perform(&s, Job::Rebuild, false).await);
    let reads = s.mem.calls() - start;
    assert_eq!(
        open(&seen(&s).await),
        open(&before),
        "a rebuild of whole files keeps every entry"
    );
    drop(s);
    assert!(reads > 4, "{reads} reads");

    for n in 0..reads {
        let s = on_image(&base).await;
        s.mem.count_only(&[Op::Read]);
        s.mem.fail_at(n, Fault::Error);
        let done = perform(&s, Job::Rebuild, false).await;
        s.mem.heal();
        assert!(!done, "read {n}: the rebuild went on past a read that failed");
        let now = seen(&s).await;
        assert_eq!(now.files, before.files, "read {n}");
        assert_eq!(on_disk(&s.mem), before.files, "read {n}");
        assert!(
            perform(&s, Job::Rebuild, true).await,
            "read {n}: the rebuild again"
        );
        assert_eq!(open(&seen(&s).await), open(&before), "read {n}");
    }
}

/// #135 item 81: a damaged closed store, kept only for the versions bundles still read, is never
/// rebuilt and its row never says it is damaged. The scrub passes over it to the other stores
/// due, in the pass that finds the damage and in every later one.
#[tokio::test(flavor = "multi_thread")]
async fn the_scrub_keeps_moving_past_a_damaged_closed_store() {
    const HEALTHY: &str = "healthy";
    const KEEP_BUNDLE: &str = "keep";

    let time = ManualTime::new();
    let s = fresh(Some(time.clone())).await;
    create_feed(
        &s.c,
        json!({"id": HEALTHY, "name": "Healthy", "provider": "manual", "format": "plain"}),
    )
    .await;
    common::bundles::put_entity(
        &s.c,
        "bundles",
        KEEP_BUNDLE,
        json!({"id": KEEP_BUNDLE, "name": "keep", "feeds": [{"feed": FEED}]}),
    )
    .await;
    save(&s.c, FEED, &names("a", 0..2000)).await;
    save(&s.c, HEALTHY, &names("h", 0..500)).await;
    // The bundle's built version keeps `FEED`'s store once the feed is deleted.
    common::bundles::build(&s.c, KEEP_BUNDLE).await.unwrap();

    let closed_dir = s.c.state.entries.registry().live(FEED).unwrap().dir;
    let healthy_dir = s.c.state.entries.registry().live(HEALTHY).unwrap().dir;
    retention_pass(&s.c).await.unwrap();
    let checked = |dir: u64| {
        let state = s.c.state.clone();
        async move {
            state
                .db
                .read(move |db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT checked_at FROM feed_segments WHERE dir = ?1",
                        [i64::try_from(dir).unwrap()],
                        |r| r.get::<_, i64>(0),
                    )?)
                })
                .await
                .unwrap()
        }
    };

    common::bundles::put_entity(
        &s.c,
        "bundles",
        KEEP_BUNDLE,
        json!({"id": KEEP_BUNDLE, "name": "keep", "feeds": [{"feed": HEALTHY}]}),
    )
    .await;
    let r = ui(&s.c, Method::DELETE, &format!("/feeds/{FEED}"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "delete feed: {}", r.status());
    wait("the purge", || async {
        !s.c.state.feeds.is_busy(FEED) && common::wait::is_idle(&s.c.state)
    })
    .await;
    let closed = s.c.state.entries.registry().view(closed_dir).unwrap();
    assert!(closed.closed_run.is_some(), "the closed store is kept");
    let path = closed.segs[0].path().to_path_buf();
    drop(closed);
    let mut bytes = s.mem.read(&path).unwrap();
    let at = bytes.len() / 3;
    for b in &mut bytes[at..at + 16] {
        *b ^= 0xff;
    }
    s.mem.overwrite(&path, &bytes);

    // Whichever is read first in the pass that finds the damage, the damaged store's segment is
    // the one checked longest ago in the next pass.
    for pass in 0..2 {
        time.step_wall(jiff::SignedDuration::from_hours(8 * 24));
        let now = s.c.state.clock.now().as_second();
        retention_pass(&s.c).await.unwrap();
        assert!(s.c.state.entries.registry().is_damaged(closed_dir), "pass {pass}");
        assert_eq!(
            checked(healthy_dir).await,
            now,
            "pass {pass}: the healthy store is scrubbed"
        );
    }
}
