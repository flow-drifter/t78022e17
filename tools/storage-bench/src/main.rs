//! The storage benchmark of issue #149 (see README.md): one workload driver, several storage
//! layouts behind the same [`store::Store`] trait, and a comparison that first checks every
//! layout gave the same answers.

mod compile;
mod control;
mod core;
mod driver;
mod files;
mod kvseg;
mod measure;
mod model;
mod prod;
mod progress;
mod report;
mod scratch;
mod segstore;
mod sql_compact;
mod sql_current;
mod store;
mod workload;

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};

pub const LAYOUTS: [&str; 7] = [
    "sql-current",
    "sql-compact",
    "sql-gen",
    "snapshots",
    "segments",
    "segments-z",
    "core",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoreMode {
    Fresh,
    Existing,
    Recover,
}

impl StoreMode {
    /// How the store's directory is opened ([`scratch::prepare`]): only a fresh store resets it.
    pub fn scratch(self) -> scratch::Open {
        match self {
            StoreMode::Fresh => scratch::Open::Fresh,
            StoreMode::Existing | StoreMode::Recover => scratch::Open::Existing,
        }
    }
}

/// Opens a layout's store under `dir`. Every layout locks `dir` and checks it is the
/// benchmark's before anything in it is read or removed ([`scratch::prepare`]), and holds the
/// lock while the store is open.
pub fn open_store(layout: &str, dir: &std::path::Path, mode: StoreMode) -> Result<Box<dyn store::Store>> {
    if !LAYOUTS.contains(&layout) {
        bail!("unknown layout {layout:?} (one of {LAYOUTS:?})");
    }
    if layout == "core" {
        return Ok(Box::new(core::CoreStore::open(dir, mode)?));
    }
    let lock = scratch::prepare(dir, mode.scratch())?;
    Ok(match layout {
        "sql-current" => Box::new(sql_current::SqlCurrent::open(dir, lock)?),
        "sql-compact" => Box::new(sql_compact::SqlCompact::open(dir, false, lock)?),
        "sql-gen" => Box::new(sql_compact::SqlCompact::open(dir, true, lock)?),
        "snapshots" => Box::new(files::FileStore::open(dir, files::Mode::Snapshots, false, lock)?),
        "segments" => Box::new(files::FileStore::open(dir, files::Mode::Segments, false, lock)?),
        "segments-z" => Box::new(files::FileStore::open(dir, files::Mode::Segments, true, lock)?),
        other => bail!("unknown layout {other:?} (one of {LAYOUTS:?})"),
    })
}

pub struct Args {
    pub cmd: String,
    pub opts: HashMap<String, String>,
    pub flags: std::collections::HashSet<String>,
    pub rest: Vec<String>,
}

const BOOL_FLAGS: [&str; 2] = ["no-probe", "allow-partial"];

impl Args {
    fn parse() -> Args {
        let mut it = std::env::args().skip(1);
        let cmd = it.next().unwrap_or_default();
        let mut opts = HashMap::new();
        let mut flags = std::collections::HashSet::new();
        let mut rest = Vec::new();
        while let Some(a) = it.next() {
            if let Some(k) = a.strip_prefix("--") {
                match k.split_once('=') {
                    Some((k, v)) => {
                        opts.insert(k.to_string(), v.to_string());
                    }
                    None if BOOL_FLAGS.contains(&k) => {
                        flags.insert(k.to_string());
                    }
                    None => {
                        let v = it.next().unwrap_or_default();
                        opts.insert(k.to_string(), v);
                    }
                }
            } else {
                rest.push(a);
            }
        }
        Args {
            cmd,
            opts,
            flags,
            rest,
        }
    }

    pub fn get(&self, k: &str) -> Result<&str> {
        self.opts
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| anyhow!("--{k} is required"))
    }

    pub fn path(&self, k: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.get(k)?))
    }

    pub fn opt(&self, k: &str) -> Option<&str> {
        self.opts.get(k).map(String::as_str)
    }

    pub fn flag(&self, k: &str) -> bool {
        self.flags.contains(k)
            || self
                .opts
                .get(k)
                .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
    }
}

const USAGE: &str = "storage-bench <command>
  hagezi     --cache DIR --out DIR              the HaGeZi workload from the fetched cache
  gen        --feeds N [--seed S] [--largest N] --out DIR
                                                a generated scaling workload (largest feed: 2000000 lines)
  run        --layout L --workload DIR --dir STORE --out FILE
             [--stop-after PHASE] [--phase-timeout-secs N] [--timeout-secs N]
             [--progress-secs N] [--no-probe] [--allow-partial]
  prod-build --workload DIR --dir STORE --out FILE
             [--bundles B1,B2] [--stop-after PHASE] [--phase-timeout-secs N]
             [--timeout-secs N] [--progress-secs N] [--no-probe] [--allow-partial]
                                                Core's own compiler on a Core instance in STORE/core
  crash      --layout L --workload DIR --dir STORE --out FILE
  step       --layout L --workload DIR --dir STORE --what ingest|build|recover --rev N   (used by crash)
  compare    FILE...                            check the layouts agree, print the tables
layouts: sql-current sql-compact sql-gen snapshots segments segments-z core
STORE is the benchmark's scratch directory: created when missing, claimed when empty, and reset
only when it holds the .storage-bench marker the benchmark left there; locked while in use.";

fn main() -> Result<()> {
    let args = Args::parse();
    match args.cmd.as_str() {
        "hagezi" => {
            let w = workload::hagezi(&args.path("cache")?, &args.path("out")?)?;
            println!(
                "{}: {} feeds, {} source bytes",
                w.name,
                w.feeds.len(),
                w.source_bytes
            );
        }
        "gen" => {
            let feeds: usize = args.get("feeds")?.parse()?;
            let seed: u64 = args.opt("seed").unwrap_or("149").parse()?;
            let largest: u64 = match args.opt("largest") {
                Some(n) => n.parse()?,
                None => workload::LARGEST,
            };
            let w = workload::generate(&args.path("out")?, feeds, seed, largest)?;
            let lines: u64 = w.feeds.iter().map(|f| f.lines).sum();
            println!(
                "{}: {} feeds, {lines} lines, {} source bytes",
                w.name,
                w.feeds.len(),
                w.source_bytes
            );
        }
        "run" => driver::run(&args)?,
        "prod-build" => prod::run(&args)?,
        "crash" => driver::crash(&args)?,
        "step" => driver::step(&args)?,
        "compare" => report::compare(&args.rest)?,
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::model::BuildMode;
    use crate::workload::rev_path;

    /// #64: every layout locks its directory before it reads or removes anything there, refuses
    /// a directory that is not the benchmark's or that another process holds, and keeps the
    /// lock while its store is open.
    #[test]
    fn every_layout_locks_and_owns_its_directory() {
        use picket_core::instance;
        let base = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-layout-locks"));
        for layout in LAYOUTS {
            let dir = base.join(layout);
            // Held by another opening (a live Core, another benchmark): refused, nothing removed.
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(scratch::MARKER), b"").unwrap();
            std::fs::write(dir.join("core.db"), b"live").unwrap();
            let held = instance::lock_data_dir(&dir).unwrap();
            assert!(open_store(layout, &dir, StoreMode::Fresh).is_err(), "{layout}");
            assert_eq!(std::fs::read(dir.join("core.db")).unwrap(), b"live", "{layout}");
            drop(held);
            // Not the benchmark's: refused, nothing removed.
            std::fs::remove_file(dir.join(scratch::MARKER)).unwrap();
            assert!(open_store(layout, &dir, StoreMode::Fresh).is_err(), "{layout}");
            assert_eq!(std::fs::read(dir.join("core.db")).unwrap(), b"live", "{layout}");
            std::fs::remove_dir_all(&dir).unwrap();
            // A fresh store holds the lock until it is dropped; then it opens as it is.
            let store = open_store(layout, &dir, StoreMode::Fresh).unwrap();
            assert!(instance::lock_data_dir(&dir).is_err(), "{layout}");
            drop(store);
            drop(open_store(layout, &dir, StoreMode::Existing).unwrap());
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// #64: the SQL layouts' builds check the deadlines between their chunks and before they
    /// publish, so a build past its deadline stops with a timeout and leaves the published head
    /// as it was, fresh or incremental.
    #[test]
    fn sql_builds_past_their_deadline_publish_nothing() {
        let _serial = progress::test_serial_lock();
        let base = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-sql-deadline"));
        let wdir = base.join("workload");
        let w = workload::generate(&wdir, 4, 149, 1000).unwrap();
        let bundle = &w.bundles[0];
        let ingest = |store: &mut dyn store::Store, rev: usize| {
            for f in &w.feeds {
                if let Some(p) = rev_path(&wdir, f, rev) {
                    store.ingest(&f.spec, &p).unwrap();
                }
            }
        };
        let expired = |store: &mut dyn store::Store, mode: BuildMode| {
            let _scope = progress::enter("build", Some(Instant::now()), None, None);
            let err = store
                .build(bundle, mode)
                .err()
                .expect("the deadline stops the build");
            assert!(progress::is_timeout(&err), "{err:#}");
        };
        for layout in ["sql-current", "sql-compact", "sql-gen"] {
            let mut store = open_store(layout, &base.join(layout), StoreMode::Fresh).unwrap();
            ingest(store.as_mut(), 0);
            expired(store.as_mut(), BuildMode::Fresh);
            assert_eq!(store.head(&bundle.id).unwrap(), None, "{layout}");
            let first = store.build(bundle, BuildMode::Fresh).unwrap().head_id;
            assert_eq!(store.head(&bundle.id).unwrap().as_deref(), Some(first.as_str()));
            ingest(store.as_mut(), 1);
            expired(store.as_mut(), BuildMode::Incremental);
            assert_eq!(
                store.head(&bundle.id).unwrap().as_deref(),
                Some(first.as_str()),
                "{layout}"
            );
            let second = store.build(bundle, BuildMode::Incremental).unwrap().head_id;
            assert_ne!(second, first, "{layout}: revision 1 changed the bundle");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// #64: the last deadline check of a SQL build is inside its publication transaction, after
    /// the key changes and the new version: a deadline that expires there leaves the published
    /// head and keys as they were, and the build that follows gives what a build that never
    /// expired gives.
    #[test]
    fn a_deadline_expiring_inside_the_publication_publishes_nothing() {
        let _serial = progress::test_serial_lock();
        let base = std::env::temp_dir().join(picket_core::store::sort::temp_name("bench-sql-publication"));
        let wdir = base.join("workload");
        let w = workload::generate(&wdir, 4, 149, 1000).unwrap();
        let bundle = &w.bundles[0];
        let prepared = |dir: &std::path::Path, layout: &str| {
            let mut store = open_store(layout, dir, StoreMode::Fresh).unwrap();
            for rev in [0, 1] {
                for f in &w.feeds {
                    if let Some(p) = rev_path(&wdir, f, rev) {
                        store.ingest(&f.spec, &p).unwrap();
                    }
                }
                if rev == 0 {
                    store.build(bundle, BuildMode::Fresh).unwrap();
                }
            }
            store
        };
        for layout in ["sql-current", "sql-compact", "sql-gen"] {
            // A store that is never interrupted: how many checks its build makes, what it gives.
            let mut control = prepared(&base.join(format!("{layout}-control")), layout);
            let checks = {
                let _scope = progress::enter("build", None, None, None);
                control.build(bundle, BuildMode::Incremental).unwrap();
                progress::test_checks()
            };
            let want = control.head(&bundle.id).unwrap();
            // The same build, its last check expired: inside the publication transaction.
            let mut store = prepared(&base.join(layout), layout);
            let before = store.head(&bundle.id).unwrap();
            assert_ne!(before, want, "{layout}: revision 1 changes the bundle");
            {
                let _scope = progress::enter("build", None, None, None);
                progress::test_fail_at(checks);
                let err = store.build(bundle, BuildMode::Incremental).err();
                progress::test_fail_at(0);
                let err = err.expect("the deadline stops the publication");
                assert!(progress::is_timeout(&err), "{layout}: {err:#}");
            }
            assert_eq!(
                store.head(&bundle.id).unwrap(),
                before,
                "{layout}: nothing published"
            );
            store.build(bundle, BuildMode::Incremental).unwrap();
            assert_eq!(
                store.head(&bundle.id).unwrap(),
                want,
                "{layout}: the keys were left as they were"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
