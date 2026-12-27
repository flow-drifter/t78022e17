//! The crash matrix (decision 0003, Tests): a feed run, a merge, a fold, and a merge whose
//! publication is dropped because a fold replaced what it read, each interrupted at every call
//! that creates, writes, syncs, renames or unlinks, once as an error the job sees and once as a
//! power cut. Each publishes through [`super::publish::publish`], as the jobs of core do.
//!
//! What the protocol promises, and what is checked at every such point:
//!
//! * readers see the state before the job or the state after it, never anything between, and
//!   the control rows say the same;
//! * a job that failed has left no file of its own, and runs again to the same result;
//! * after a power cut, the start-up load finds every file the rows name whole (nothing is
//!   damaged by a crash), and removes every file they do not name.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use picket_rules::name::reverse_dotted;
use picket_rules::{Kind, RuleType};
use rusqlite::Connection;

use super::control::{self, Head, SegKind, SegRow, Temp};
use super::feed::Registry;
use super::fs::{Fault, FsRef, MemFs, Op};
use super::maintain;
use super::publish::{Decision, publish};
use super::record::Sect;
use super::record::tests::run as at_run;
use super::run::{DeltaWriter, Join, Listing, Mode, Plan, Stage, Staged};
use super::view::{Merge, Rewrite};

struct World {
    fs: FsRef,
    mem: MemFs,
    reg: Arc<Registry>,
    c: Connection,
}

/// What readers see and what the rows say.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    /// (key, the run that added it, the run that closed it), in file order.
    entries: Vec<(String, u64, Option<u64>)>,
    head_run: u64,
    floor_run: u64,
    files: Vec<String>,
}

fn entries(reg: &Registry) -> Vec<(String, u64, Option<u64>)> {
    let Some(view) = reg.live("f") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sect in Sect::ALL {
        let mut m = Merge::new(&view.segs, sect);
        while let Some(r) = m.pull().unwrap() {
            out.push((r.key, r.first_run.id, r.removed.map(|x| x.id)));
        }
    }
    out
}

/// The names of the files under `feeds/`.
fn store_files(mem: &MemFs) -> Vec<String> {
    let mut files: Vec<String> = mem
        .files()
        .iter()
        .filter_map(|p| p.strip_prefix("/d/feeds").ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    files.sort();
    files
}

/// The files the rows of the feed's store name, as [`store_files`] lists them.
fn named_files(c: &Connection) -> Vec<String> {
    let row = control::live_store(c, "f").unwrap().unwrap();
    let mut files: Vec<String> = control::segments(c, row.dir)
        .unwrap()
        .into_iter()
        .map(|s| format!("{}/{}", row.dir, s.file))
        .collect();
    files.sort();
    files
}

impl World {
    fn new() -> World {
        let mem = MemFs::new();
        mem.count_only(&[
            Op::Create,
            Op::Write,
            Op::Sync,
            Op::Rename,
            Op::SyncDir,
            Op::Unlink,
            Op::CreateDir,
            Op::RemoveDir,
        ]);
        let fs: FsRef = Arc::new(mem.clone());
        let reg = Registry::new(fs.clone(), Path::new("/d"));
        let c = control::tests::db();
        // A first start: the directories, no store yet.
        fs.create_dir_all(Path::new("/d")).unwrap();
        fs.sync_dir(Path::new("/")).unwrap();
        assert!(control::load(&reg, &c).unwrap().is_empty());
        World { fs, mem, reg, c }
    }

    /// A feed with a base and two deltas: runs 4, 5 and 6.
    fn baseline() -> World {
        let mut w = World::new();
        run(&mut w, 4, 0..300).unwrap();
        run(&mut w, 5, 20..320).unwrap();
        run(&mut w, 6, 30..325).unwrap();
        assert_eq!(w.reg.live("f").unwrap().segs.len(), 3);
        w
    }

    fn seen(&self) -> Seen {
        let row = control::live_store(&self.c, "f").unwrap().unwrap();
        Seen {
            entries: entries(&self.reg),
            head_run: row.head_run,
            floor_run: row.floor_run,
            files: named_files(&self.c),
        }
    }
}

fn listing(hosts: std::ops::Range<u64>, now: i64) -> Vec<Staged> {
    hosts
        .map(|h| {
            let key = reverse_dotted(&format!("h{h:04}.example"));
            Staged {
                rule_type: RuleType::Dns,
                kind: Kind::Name,
                raw: key.clone(),
                key,
                flags: 3,
                value_json: "{}".to_string(),
                line_no: Some(h),
                first_seen: now,
                addr: None,
                redirect: false,
                seq: 0,
                observed: None,
            }
        })
        .collect()
}

/// A feed run as the ingest publishes it: stage, join, reserve ids, write the delta, place it,
/// one transaction, the view.
fn run(w: &mut World, id: u64, hosts: std::ops::Range<u64>) -> Result<()> {
    let staging = w.reg.staging();
    let row = control::ensure_store(&w.c, "f")?;
    let view = match w.reg.view(row.dir) {
        Some(v) => v,
        None => w.reg.install(row.view(Vec::new())),
    };
    let mut stage = Stage::new(&w.fs, &staging);
    for l in listing(hosts, at_run(id).at) {
        stage.push(&l)?;
    }
    let mut collapse = stage.finish()?;
    let set = loop {
        if let Some(s) = collapse.step(64)? {
            break s;
        }
    };
    let plan = Plan {
        run: at_run(id),
        modes: [Mode::Replace; 3],
        listing: Listing::Full { replace_all: false },
        replayed_replacement: None,
        replayed_listing: None,
        policy_drops: Box::new(|_| false),
        stored_line: None,
        wrong_after: i64::MAX,
    };
    let mut join = Join::start(&w.fs, &staging, view.clone(), Some(&set), plan)?;
    let joined = loop {
        if let Some(j) = join.step(64)? {
            break j;
        }
    };
    let ch = joined.changes.clone();
    let mut segs = view.segs.clone();
    let mut published = None;
    if ch.records > 0 {
        let first_id = control::reserve_ids(&w.c, joined.new_entries())?;
        let kind = if segs.is_empty() {
            SegKind::Base
        } else {
            SegKind::Delta
        };
        let file = kind.file_name(control::alloc_seq(&w.c)?);
        let tmp = Temp::new(&w.reg, "delta");
        let mut delta = DeltaWriter::start(&w.fs, joined, first_id, tmp.path(), &staging)?;
        let meta = loop {
            if let Some(m) = delta.step(64)? {
                break m;
            }
        };
        let placed = control::place(&w.reg, tmp, row.dir, &file)?;
        let seg_row = SegRow::of(file.clone(), kind, id, &meta);
        segs.push(w.reg.open_segment(row.dir, &file, seg_row.expect())?);
        published = Some((placed, seg_row));
    }
    let head = Head {
        run: id,
        changed: ch.added.iter().any(|&n| n > 0) || ch.removed.iter().any(|&n| n > 0),
        open: ch.open,
        by_kind: ch.by_kind,
        listed: ch.listed,
        dropped_min: ch.dropped_min,
    };
    let (placed, seg_row) = match published {
        Some((p, r)) => (vec![p], Some(r)),
        None => (Vec::new(), None),
    };
    let reg = w.reg.clone();
    publish(&mut w.c, placed, |tx, swaps| {
        let row = control::publish_run(tx, row.dir, view.head_run, seg_row.as_ref(), &head)?;
        swaps.then(move || {
            reg.install(row.view(segs));
        });
        Ok(Decision::Publish(()))
    })?;
    Ok(())
}

/// A merge of the deltas (`fold` none) or a fold with a floor, as the maintenance job
/// publishes it.
fn rewrite(w: &mut World, fold: Option<u64>) -> Result<()> {
    rewrite_then(w, fold, |_| Ok(()))
}

/// [`rewrite`], with `between` done after its file is placed and before its publication.
fn rewrite_then(w: &mut World, fold: Option<u64>, between: fn(&mut World) -> Result<()>) -> Result<()> {
    let view = w.reg.live("f").context("no store")?;
    let (old, kind) = match fold {
        Some(_) => (view.segs.clone(), SegKind::Base),
        None => (view.segs.get(1..).unwrap_or_default().to_vec(), SegKind::Merged),
    };
    let tmp = Temp::new(&w.reg, "rewrite");
    let mut rw = Rewrite::start(&w.fs, old.clone(), tmp.path(), &w.reg.staging())?;
    let mut keep = maintain::kept_above(fold.unwrap_or(0));
    let meta = loop {
        if let Some(m) = rw.step(64, &mut keep)? {
            break m;
        }
    };
    let file = kind.file_name(control::alloc_seq(&w.c)?);
    let placed = control::place(&w.reg, tmp, view.dir, &file)?;
    let row = SegRow::of(file.clone(), kind, view.head_run, &meta);
    let seg = w.reg.open_segment(view.dir, &file, row.expect())?;
    let names: Vec<String> = old
        .iter()
        .filter_map(|s| s.path().file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    between(w)?;
    let reg = w.reg.clone();
    let dir = view.dir;
    let p = publish(&mut w.c, vec![placed], |tx, swaps| {
        if !control::replace_segments(tx, dir, &names, Some(&row), fold)? {
            // A run replaced what the job read: its file goes, nothing is swapped.
            return Ok(Decision::Drop(()));
        }
        let cur = reg.view(dir).context("no view")?;
        let next =
            maintain::replaced(&cur, &old, Some(seg), fold).context("the view and its rows disagree")?;
        swaps.then(move || {
            reg.install(next);
        });
        Ok(Decision::Publish(()))
    })?;
    // A dropped job is no failure: what came between stands.
    let _ = p.published;
    Ok(())
}

/// A start on what a power cut now would leave: nothing damaged, nothing unnamed, and readers
/// see `want`.
fn restart(w: &World, want: &Seen, note: &str) {
    let image = w.mem.crash_image();
    let reg = Registry::new(Arc::new(image.clone()), Path::new("/d"));
    let damaged = control::load(&reg, &w.c).unwrap();
    assert!(damaged.is_empty(), "{note}: {damaged:?}");
    assert_eq!(entries(&reg), want.entries, "{note}");
    assert_eq!(store_files(&image), want.files, "{note}");
}

fn matrix(what: &str, job: fn(&mut World) -> Result<()>) {
    let mut w = World::baseline();
    let before = w.seen();
    let start = w.mem.calls();
    job(&mut w).unwrap();
    let calls = w.mem.calls() - start;
    let after = w.seen();
    assert_ne!(before, after, "{what} changes something");
    assert_eq!(store_files(&w.mem), after.files, "{what}: no file left over");
    assert!(calls > 10, "{what}: {calls} calls");
    restart(&w, &after, what);

    for n in 0..calls {
        // An error the job sees: it fails without a trace and runs again, or it did not need
        // the call (a temporary file it could not remove).
        let note = format!("{what}, error at call {n}");
        let mut w = World::baseline();
        w.mem.fail_at(n, Fault::Error);
        let result = job(&mut w);
        w.mem.heal();
        if result.is_err() {
            assert_eq!(w.seen(), before, "{note}");
            assert_eq!(store_files(&w.mem), before.files, "{note}");
            let left: Vec<_> = w
                .mem
                .files()
                .into_iter()
                .filter(|p| p.starts_with("/d/staging"))
                .collect();
            assert!(left.is_empty(), "{note}: {left:?}");
            restart(&w, &before, &note);
            job(&mut w).unwrap();
        }
        let now = w.seen();
        assert_eq!(
            (&now.entries, now.head_run, now.floor_run),
            (&after.entries, after.head_run, after.floor_run),
            "{note}"
        );
        restart(&w, &now, &note);

        // A power cut: the rows say which of the two states it is, and the files agree.
        let note = format!("{what}, power cut at call {n}");
        let mut w = World::baseline();
        w.mem.fail_at(n, Fault::Crash);
        let result = job(&mut w);
        let row = control::live_store(&w.c, "f").unwrap().unwrap();
        let files = named_files(&w.c);
        let want = if files == after.files { &after } else { &before };
        assert_eq!(
            (row.head_run, row.floor_run, &files),
            (want.head_run, want.floor_run, &want.files),
            "{note}"
        );
        if result.is_ok() {
            assert_eq!(want, &after, "{note}");
        }
        restart(&w, want, &note);
    }
}

#[test]
fn a_run_interrupted_anywhere_is_whole_or_absent() {
    matrix("run", |w| run(w, 7, 10..340));
}

#[test]
fn a_merge_interrupted_anywhere_is_whole_or_absent() {
    matrix("merge", |w| rewrite(w, None));
}

#[test]
fn a_fold_interrupted_anywhere_is_whole_or_absent() {
    matrix("fold", |w| rewrite(w, Some(5)));
}

#[test]
fn a_dropped_merge_interrupted_anywhere_leaves_the_fold_that_came_between() {
    // The merge reads the deltas, a fold replaces them, and the merge's publication finds its
    // segments gone: it commits nothing of its own, swaps nothing, and its file goes.
    matrix("dropped merge", |w| {
        rewrite_then(w, None, |w| rewrite(w, Some(5)))
    });
}

#[test]
fn a_full_disk_fails_the_run_and_leaves_the_feed_as_it_was() {
    let mut w = World::baseline();
    let before = w.seen();
    let used: u64 = w
        .mem
        .files()
        .iter()
        .filter_map(|p| w.fs.file_len(p).ok().flatten())
        .sum();
    w.mem.set_quota(Some(used + 2000));
    assert!(run(&mut w, 7, 0..5000).is_err());
    assert_eq!(w.seen(), before);
    assert_eq!(store_files(&w.mem), before.files);
    w.mem.set_quota(None);
    run(&mut w, 7, 0..5000).unwrap();
    assert_eq!(w.seen().head_run, 7);
}
