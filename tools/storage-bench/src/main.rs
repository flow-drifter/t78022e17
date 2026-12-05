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

/// Opens a layout's store under `dir`.
pub fn open_store(layout: &str, dir: &std::path::Path, mode: StoreMode) -> Result<Box<dyn store::Store>> {
    if layout == "core" {
        return Ok(Box::new(core::CoreStore::open(dir, mode)?));
    }
    if !LAYOUTS.contains(&layout) {
        bail!("unknown layout {layout:?} (one of {LAYOUTS:?})");
    }
    if mode == StoreMode::Fresh {
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        std::fs::create_dir_all(dir)?;
    }
    Ok(match layout {
        "sql-current" => Box::new(sql_current::SqlCurrent::open(dir)?),
        "sql-compact" => Box::new(sql_compact::SqlCompact::open(dir, false)?),
        "sql-gen" => Box::new(sql_compact::SqlCompact::open(dir, true)?),
        "snapshots" => Box::new(files::FileStore::open(dir, files::Mode::Snapshots, false)?),
        "segments" => Box::new(files::FileStore::open(dir, files::Mode::Segments, false)?),
        "segments-z" => Box::new(files::FileStore::open(dir, files::Mode::Segments, true)?),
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
  crash      --layout L --workload DIR --dir STORE --out FILE
  step       --layout L --workload DIR --dir STORE --what ingest|build|recover --rev N   (used by crash)
  compare    FILE...                            check the layouts agree, print the tables
layouts: sql-current sql-compact sql-gen snapshots segments segments-z core";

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
