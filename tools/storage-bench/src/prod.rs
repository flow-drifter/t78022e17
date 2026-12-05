//! Production compiler benchmark driver (`storage-bench prod-build`): drives the real
//! `picket_core::run::open_headless`, `IngestJob`, and `BuildJob` step-by-step against any
//! generated or HaGeZi workload, recording per-subphase timings, `StoreStats` deltas, memory/disk,
//! and full canonical key/tier/run + `answers_digest` parity verification between incremental and
//! full builds.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use picket_bundle::Head;
use picket_bundle::head::RICH;
use picket_bundle::rich::RichSegment;
use picket_bundle::value::Value as BundleValue;
use picket_core::blobs;
use picket_core::compiler::build::BuildJob;
use picket_core::config::Actor;
use picket_core::config::model::EntityKind;
use picket_core::config::store::Op;
use picket_core::feeds::JobGuard;
use picket_core::feeds::ingest::{DownloadInput, IngestJob, Work};
use picket_core::instance::{self, DataDirLock, InitOptions};
use picket_core::run::{StartOptions, open_headless_locked};
use picket_core::scheduler::{HeavyJob, Step};
use picket_core::state::SharedState;
use picket_core::store::stats::StoreStats;
use picket_rules::compile::Part;
use rusqlite::OptionalExtension;
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::Args;
use crate::measure::{self, Phase, PhaseControl, TxnLog};
use crate::model::{BundleSpec, FeedFormat, run_time_us};
use crate::workload::{Workload, rev_path};

/// Zero-byte sentinel file created inside a `prod-build` scratch directory so we never wipe a
/// live Core instance or an unrelated non-empty directory.
pub const PROD_SENTINEL: &str = ".picket-storage-bench";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CanonicalDigest {
    pub head_id: String,
    pub answers_digest: String,
    pub keys_count: u64,
    pub keys_digest: String,
    pub runs_count: u64,
    pub runs_digest: String,
}

/// Validates and prepares `root` for a fresh `prod-build` run.
///
/// Rejects empty paths, acquires Core's directory lock (`instance::lock_data_dir`) BEFORE
/// inspecting or removing any files so a concurrent `prod-build` or live Core process can never
/// have its data wiped, refuses any non-empty directory that does not carry [`PROD_SENTINEL`],
/// initializes the instance under that lock, and returns the held [`DataDirLock`] so the caller
/// can hand it directly into [`open_headless_locked`] without a lock gap.
pub fn prepare_prod_dir(root: &Path) -> Result<DataDirLock> {
    if root.as_os_str().is_empty() {
        bail!("--dir must not be empty");
    }
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(root).with_context(|| format!("create {}", root.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
        Ok(md) => {
            if !md.is_dir() {
                bail!("{} exists and is not a directory", root.display());
            }
        }
    }

    // Acquire Core's exclusive directory lock BEFORE inspecting or deleting any files.
    let lock = instance::lock_data_dir(root).map_err(|e| anyhow!("lock {}: {e}", root.display()))?;
    let entries = std::fs::read_dir(root)
        .with_context(|| format!("read {}", root.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    if !entries.is_empty() {
        let sentinel = entries.iter().find(|e| e.file_name() == PROD_SENTINEL);
        let sentinel_ok = sentinel
            .map(|e| std::fs::symlink_metadata(e.path()))
            .transpose()?
            .is_some_and(|m| m.is_file() && m.len() == 0);
        if !sentinel_ok {
            if entries
                .iter()
                .any(|e| e.file_name() == instance::MARKER || e.file_name() == instance::INIT_FILE)
            {
                bail!(
                    "refusing to overwrite live Core instance at {}; choose a dedicated scratch directory",
                    root.display()
                );
            }
            bail!(
                "refusing to wipe non-empty directory {} without {PROD_SENTINEL} sentinel",
                root.display()
            );
        }
        for entry in entries {
            let p = entry.path();
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(&p).with_context(|| format!("remove dir {}", p.display()))?;
            } else {
                std::fs::remove_file(&p).with_context(|| format!("remove file {}", p.display()))?;
            }
        }
    }
    // Hold the SAME directory lock continuously through validation, cleanup, Core initialization,
    // and sentinel creation so no concurrent `picket-core init` can race between steps.
    let init_res = instance::init_locked(
        &InitOptions {
            data_dir: root.to_path_buf(),
            web_port: None,
            web_addresses: None,
            edge_port: None,
            lanca_zones: None,
        },
        &lock,
    );
    if let Err(err) = init_res {
        // Still holding `lock` on a directory we already verified we owned and wiped: restore the
        // sentinel only if partial init artifacts were created and no live instance marker exists.
        if std::fs::symlink_metadata(root.join(instance::MARKER)).is_err()
            && std::fs::read_dir(root)
                .ok()
                .and_then(|mut it| it.next())
                .is_some()
        {
            let _ = std::fs::File::create(root.join(PROD_SENTINEL));
        }
        return Err(anyhow!("instance::init failed: {err}"));
    }
    std::fs::File::create_new(root.join(PROD_SENTINEL))
        .with_context(|| format!("write {PROD_SENTINEL} in {}", root.display()))?;
    Ok(lock)
}

/// Planned phase list for `prod-build`, truncated at `stop_after` when provided.
pub fn planned_phases(revs: usize, stop_after: Option<&str>) -> Result<Vec<String>> {
    let mut planned = vec!["import".to_string(), "build-fresh".to_string()];
    for rev in 1..=revs {
        planned.push(format!("update-{rev}"));
        planned.push(format!("build-{rev}"));
    }
    planned.push("build-full".to_string());
    if let Some(stop) = stop_after {
        let Some(pos) = planned.iter().position(|p| p == stop) else {
            bail!("unknown --stop-after phase {stop:?} (expected one of {planned:?})");
        };
        planned.truncate(pos + 1);
    }
    Ok(planned)
}

fn select_bundles(w: &Workload, filter: Option<&str>) -> Result<Vec<BundleSpec>> {
    let Some(raw) = filter else {
        return Ok(w.bundles.clone());
    };
    let mut selected = Vec::new();
    for name in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(spec) = w.bundles.iter().find(|b| b.id == name) else {
            let known: Vec<&str> = w.bundles.iter().map(|b| b.id.as_str()).collect();
            bail!("unknown bundle {name:?} in --bundles (available: {known:?})");
        };
        if !selected.iter().any(|b: &BundleSpec| b.id == spec.id) {
            selected.push(spec.clone());
        }
    }
    if selected.is_empty() {
        bail!("--bundles must name at least one bundle");
    }
    Ok(selected)
}

fn hash_and_gzip_source(
    src: &Path,
    dst: &Path,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
) -> Result<(String, u64)> {
    use std::io::Write;
    let mut input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    let out = std::io::BufWriter::with_capacity(
        64 * 1024,
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .with_context(|| format!("create {}", dst.display()))?,
    );
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    let res = (|| -> Result<()> {
        loop {
            crate::progress::check_deadlines(phase_deadline, run_deadline)?;
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            enc.write_all(&buf[..n])?;
            size += u64::try_from(n)?;
        }
        let out = enc.finish()?;
        let f = out
            .into_inner()
            .map_err(|e| anyhow!("gzip flush: {}", e.into_error()))?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(dst);
        return Err(e);
    }
    Ok((hasher.finalize().to_hex().to_string(), size))
}

fn canonical_rich_set(rich: &RichSegment, cache: &mut HashMap<u32, String>, idx: u32) -> Result<String> {
    if let Some(s) = cache.get(&idx) {
        return Ok(s.clone());
    }
    if !rich.has_set(idx) {
        bail!("unknown rich set index {idx}");
    }
    let mut rules: Vec<String> = Vec::new();
    for &rid in rich.set(idx) {
        let r = rich
            .rule(rid)
            .ok_or_else(|| anyhow!("rich set {idx} references unknown rule id {rid}"))?;
        rules.push(serde_json::to_string(r)?);
    }
    // Sort serialized rule entries so the digest is independent of internal `RichBuilder` rule ID
    // numbering while preserving each rule's explicit rewrite order fields.
    rules.sort();
    let encoded = serde_json::to_string(&rules)?;
    cache.insert(idx, encoded.clone());
    Ok(encoded)
}

/// Computes the full canonical digest of `bundle`'s committed head: every `(key, part, flags,
/// resolved rich set, tier)` from `KeySetView::walk("")`, every `(shard, first, last, flags,
/// resolved rich set)` from `KeySetView::all_runs()`, plus the head's `answers_digest`.
fn canonical_digest(
    state: &SharedState,
    bundle: &str,
    head_id: &str,
    run_deadline: Option<Instant>,
) -> Result<CanonicalDigest> {
    crate::progress::check_deadlines(None, run_deadline)?;
    let head_path = blobs::path(&state.data_dir, head_id)?;
    let head_bytes =
        std::fs::read(&head_path).with_context(|| format!("read head blob {head_id} for {bundle}"))?;
    let head = Head::from_bytes(&head_bytes).map_err(|e| anyhow!("parse head {head_id}: {e}"))?;
    let rich_id = head
        .segment(RICH)
        .ok_or_else(|| anyhow!("head {head_id} missing rich.json"))?;
    let rich_bytes = std::fs::read(blobs::path(&state.data_dir, rich_id)?)
        .with_context(|| format!("read rich blob {rich_id}"))?;
    let rich = RichSegment::from_bytes(&rich_bytes).map_err(|e| anyhow!("parse rich.json {rich_id}: {e}"))?;
    let mut rich_cache: HashMap<u32, String> = HashMap::new();

    let view = state.keys.registry().view(bundle);
    let mut kw = view
        .walk("")
        .map_err(|e| anyhow!("walk keyset for {bundle}: {e}"))?;
    let mut kh = blake3::Hasher::new();
    let mut keys_count = 0u64;
    while let Some((key, rec)) = kw.pull().map_err(|e| anyhow!("pull keyset for {bundle}: {e}"))? {
        keys_count += 1;
        if keys_count.is_multiple_of(8192) {
            crate::progress::check_deadlines(None, run_deadline)?;
        }
        kh.update(&(key.len() as u32).to_le_bytes());
        kh.update(key.as_bytes());
        let part_byte = match rec.part {
            Part::Hot => 0u8,
            Part::Cold => 1u8,
        };
        kh.update(&[part_byte]);
        let val = BundleValue::from_stored(rec.value);
        kh.update(&val.flags().bits().to_le_bytes());
        if let Some(ridx) = val.rich_idx() {
            let rs = canonical_rich_set(&rich, &mut rich_cache, ridx)?;
            kh.update(&[1]);
            kh.update(&(rs.len() as u32).to_le_bytes());
            kh.update(rs.as_bytes());
        } else {
            kh.update(&[0]);
        }
        match &rec.tier {
            Some(t) => {
                kh.update(&[1]);
                kh.update(&(t.len() as u32).to_le_bytes());
                kh.update(t.as_bytes());
            }
            None => {
                kh.update(&[0]);
            }
        }
    }

    let mut rw = view
        .all_runs()
        .map_err(|e| anyhow!("walk ip runs for {bundle}: {e}"))?;
    let mut rh = blake3::Hasher::new();
    let mut runs_count = 0u64;
    while let Some((shard, run)) = rw.pull().map_err(|e| anyhow!("pull ip run for {bundle}: {e}"))? {
        runs_count += 1;
        if runs_count.is_multiple_of(4096) {
            crate::progress::check_deadlines(None, run_deadline)?;
        }
        rh.update(&shard.code().to_le_bytes());
        rh.update(&run.first.to_be_bytes());
        rh.update(&run.last.to_be_bytes());
        rh.update(&run.value.flags().bits().to_le_bytes());
        if let Some(ridx) = run.value.rich_idx() {
            let rs = canonical_rich_set(&rich, &mut rich_cache, ridx)?;
            rh.update(&[1]);
            rh.update(&(rs.len() as u32).to_le_bytes());
            rh.update(rs.as_bytes());
        } else {
            rh.update(&[0]);
        }
    }

    Ok(CanonicalDigest {
        head_id: head_id.to_string(),
        answers_digest: head.answers_digest,
        keys_count,
        keys_digest: kh.finalize().to_hex().to_string(),
        runs_count,
        runs_digest: rh.finalize().to_hex().to_string(),
    })
}

async fn setup_entities(state: &SharedState, w: &Workload, bundles: &[BundleSpec]) -> Result<()> {
    for f in &w.feeds {
        let fmt = match f.spec.format {
            FeedFormat::Adblock => "adblock",
            FeedFormat::Hosts => "hosts",
            FeedFormat::Plain => "plain",
        };
        let mode = if f.spec.aggregate {
            json!({ "mode": "aggregate", "expire_after": "30d" })
        } else {
            json!({ "mode": "replace" })
        };
        let body = json!({
            "id": f.spec.id,
            "name": f.spec.id,
            "format": fmt,
            "modes": {
                "dns": mode,
                "ip": mode,
                "browser": { "mode": "drop" },
            },
            "update_gates": {
                "min_entries": null,
                "max_entries": null,
                "max_change_ratio": 1.0,
                "min_change_allowance": 1000000,
                "max_parse_error_ratio": 1.0,
                "reject_drop_ratio": null,
                "reject_drop_min_entries": 100000000,
            }
        });
        state
            .config
            .apply(EntityKind::Feed, Op::Create(body), Actor::cli(), None)
            .await
            .map_err(|e| anyhow!("create feed {}: {e}", f.spec.id))?;
    }
    for b in bundles {
        let feeds: Vec<Value> = b.feeds.iter().map(|f| json!({ "feed": f })).collect();
        let body = json!({
            "id": b.id,
            "name": b.id,
            "purpose": "block",
            "feeds": feeds,
            "max_shard_keys": b.max_shard_keys,
        });
        state
            .config
            .apply(EntityKind::Bundle, Op::Create(body), Actor::cli(), None)
            .await
            .map_err(|e| anyhow!("create bundle {}: {e}", b.id))?;
    }
    Ok(())
}

async fn ingest_one(
    state: &SharedState,
    feed_id: &str,
    path: &Path,
    rev: usize,
    run_seq: i64,
    phase_deadline: Option<Instant>,
    run_deadline: Option<Instant>,
) -> Result<Value> {
    let data_dir = state.data_dir.clone();
    let src = path.to_path_buf();
    let tmp_name = format!("prod-dl-{feed_id}-r{rev}-{run_seq}.gz");
    let (b3, size) = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
        let staging = data_dir.join("staging");
        std::fs::create_dir_all(&staging)?;
        let tmp = staging.join(tmp_name);
        let (b3, size) = hash_and_gzip_source(&src, &tmp, phase_deadline, run_deadline)?;
        if !blobs::has_text(&data_dir, &b3) {
            blobs::place_text(&data_dir, &b3, &tmp)?;
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok((b3, size))
    })
    .await
    .map_err(|e| anyhow!("gzip task join: {e}"))??;
    let b3_reg = b3.clone();
    let feed_gen = feed_id.to_string();
    let source_gen: Option<i64> = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            blobs::register(&tx, &b3_reg, blobs::kind::DOWNLOAD, size)?;
            let sgen: Option<i64> = tx
                .query_row(
                    "SELECT source_gen FROM feed_state WHERE feed_id = ?1",
                    [&feed_gen],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            tx.commit()?;
            Ok::<_, anyhow::Error>(sgen)
        })
        .await?;

    let ts = jiff::Timestamp::from_microsecond(run_time_us(run_seq))?;
    let input = DownloadInput {
        blob: b3,
        version: format!("r{rev}"),
        updated_at: ts,
        downloaded_at: ts,
        state: Value::Null,
        source_gen,
        trigger_cron: false,
    };
    let mut job = IngestJob::new(
        state.clone(),
        feed_id,
        Work::Download(input),
        JobGuard::new(state.clone(), feed_id),
    );
    let t = Instant::now();
    let mut steps = 0u64;
    while job.step().await? == Step::More {
        steps += 1;
        crate::progress::add_units(1);
        crate::progress::checkpoint()?;
    }
    let elapsed_ms = t.elapsed().as_millis() as u64;
    let feed = feed_id.to_string();
    let run_status: Option<(i64, String)> = state
        .db
        .read(move |c| {
            let mut st = c.prepare_cached(
                "SELECT id, status FROM feed_runs WHERE feed_id = ?1 ORDER BY id DESC LIMIT 1",
            )?;
            let row = st.query_row([&feed], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            Ok::<_, anyhow::Error>(row)
        })
        .await?;
    let (run_id, status) = run_status.ok_or_else(|| anyhow!("ingest {feed_id}: no feed_runs row"))?;
    if status != "applied" && status != "accepted" {
        bail!("ingest {feed_id} r{rev} ended with status {status:?} (run {run_id})");
    }
    Ok(json!({
        "feed": feed_id,
        "rev": rev,
        "run_id": run_id,
        "status": status,
        "steps": steps,
        "elapsed_ms": elapsed_ms,
    }))
}

struct BuildOutcome {
    info: Value,
    head_id: String,
    mode: &'static str,
    delta_keys: u64,
}

async fn build_one(state: &SharedState, bundle_id: &str) -> Result<BuildOutcome> {
    let s0 = StoreStats::snapshot();
    let t_total = Instant::now();
    let mut job = BuildJob::new(state.clone(), bundle_id);
    let mut mode: Option<&'static str> = None;
    let mut subphases_us: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut subphase_steps: BTreeMap<&'static str, u64> = BTreeMap::new();
    loop {
        let ph = job.phase_name();
        let t = Instant::now();
        let step = job.step().await?;
        let us = t.elapsed().as_micros() as u64;
        *subphases_us.entry(ph).or_insert(0) += us;
        *subphase_steps.entry(ph).or_insert(0) += 1;
        if mode.is_none() {
            mode = job.mode_name();
        }
        crate::progress::add_units(1);
        if step == Step::Done {
            break;
        }
        crate::progress::checkpoint()?;
    }
    let elapsed_ms = t_total.elapsed().as_millis() as u64;
    let stats_delta = StoreStats::snapshot().since(s0);
    let b = bundle_id.to_string();
    let row = state
        .db
        .read(move |c| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(c, &b)?))
        .await?
        .ok_or_else(|| anyhow!("build {bundle_id}: missing bundle_builds row"))?;
    if row.status != "ok" {
        bail!("build {bundle_id} failed with status {:?}", row.status);
    }
    let head_id = row
        .head_id
        .ok_or_else(|| anyhow!("build {bundle_id}: missing head_id"))?;
    let mode_str = mode.unwrap_or("unknown");
    let stat_u64 = |k: &str| row.stats.as_ref().and_then(|v| v[k].as_u64()).unwrap_or(0);
    let delta_keys = stat_u64("keys_added")
        .saturating_add(stat_u64("keys_deleted"))
        .saturating_add(stat_u64("keys_changed"))
        .saturating_add(stat_u64("moves"));
    let subphases_ms: BTreeMap<&'static str, u64> =
        subphases_us.into_iter().map(|(k, us)| (k, us / 1000)).collect();
    let info = json!({
        "bundle": bundle_id,
        "mode": mode_str,
        "elapsed_ms": elapsed_ms,
        "head_id": head_id,
        "subphases_ms": subphases_ms,
        "subphase_steps": subphase_steps,
        "build_stats": row.stats,
        "store_stats": stats_delta,
    });
    Ok(BuildOutcome {
        info,
        head_id,
        mode: mode_str,
        delta_keys,
    })
}

fn check_full_parity(
    bundle: &str,
    inc: &CanonicalDigest,
    full: &CanonicalDigest,
    full_mode: &str,
    full_delta_keys: u64,
) -> (bool, Value) {
    let digest_eq = inc.keys_count == full.keys_count
        && inc.keys_digest == full.keys_digest
        && inc.runs_count == full.runs_count
        && inc.runs_digest == full.runs_digest
        && inc.answers_digest == full.answers_digest;
    let mode_ok = full_mode == "full";
    let delta_ok = full_delta_keys == 0;
    let matches = digest_eq && mode_ok && delta_ok;
    let payload = json!({
        "bundle": bundle,
        "mode": full_mode,
        "delta_keys": full_delta_keys,
        "matches": matches,
        "incremental": inc,
        "full": full,
    });
    (matches, payload)
}

/// Contention probe routed through Core's own serialized `Db` writer channel so it measures real
/// write-queue latency without opening an unsupported second SQLite writer connection against
/// Core's `BEGIN DEFERRED` transactions.
struct DbProbe {
    stop: Arc<AtomicBool>,
    samples: Arc<Mutex<Vec<u64>>>,
    failed: Arc<AtomicU64>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl DbProbe {
    fn start(rt: &tokio::runtime::Runtime, state: SharedState, every: Duration) -> DbProbe {
        let stop = Arc::new(AtomicBool::new(false));
        let samples = Arc::new(Mutex::new(Vec::new()));
        let failed = Arc::new(AtomicU64::new(0));
        let (s, v, f) = (stop.clone(), samples.clone(), failed.clone());
        let handle = rt.spawn(async move {
            let mut n = 0i64;
            while !s.load(Ordering::Relaxed) {
                tokio::time::sleep(every).await;
                if s.load(Ordering::Relaxed) {
                    break;
                }
                n += 1;
                let t = Instant::now();
                let val = n;
                match state
                    .db
                    .write(move |c| {
                        c.execute("INSERT INTO probe(n) VALUES (?1)", [val])
                            .map_err(anyhow::Error::from)
                    })
                    .await
                {
                    Ok(_) => v.lock().unwrap().push(t.elapsed().as_micros() as u64),
                    Err(_) => {
                        f.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        DbProbe {
            stop,
            samples,
            failed,
            handle: Some(handle),
        }
    }

    fn finish(mut self, rt: &tokio::runtime::Runtime) -> (measure::Dist, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = rt.block_on(h);
        }
        let mut v = std::mem::take(&mut *self.samples.lock().unwrap());
        (measure::dist(&mut v), self.failed.load(Ordering::Relaxed))
    }
}

impl Drop for DbProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

struct ProdOpts {
    wdir: PathBuf,
    root: PathBuf,
    out: PathBuf,
    workload: Workload,
    selected_bundles: Vec<BundleSpec>,
    full_planned: Vec<String>,
    planned: Vec<String>,
    stopped_early: bool,
    phase_timeout: Option<Duration>,
    run_deadline: Option<Instant>,
    progress_every: Option<Duration>,
    probe_enabled: bool,
    allow_partial: bool,
}

fn parse_prod_opts(args: &Args) -> Result<ProdOpts> {
    let wdir = args.path("workload")?;
    let root = args.path("dir")?;
    let out = args.path("out")?;
    let workload = Workload::load(&wdir)?;
    let selected_bundles = select_bundles(&workload, args.opt("bundles"))?;
    let stop = args.opt("stop-after").map(str::to_string);
    let full_planned = planned_phases(workload.revisions.len(), None)?;
    let planned = planned_phases(workload.revisions.len(), stop.as_deref())?;
    let stopped_early = planned.len() < full_planned.len();
    let phase_timeout = crate::progress::validate_timeout(
        args.opt("phase-timeout-secs")
            .map(|v| v.parse::<u64>().context("--phase-timeout-secs"))
            .transpose()?
            .map(Duration::from_secs),
        "--phase-timeout-secs",
    )?;
    let run_deadline = args
        .opt("timeout-secs")
        .map(|v| v.parse::<u64>().context("--timeout-secs"))
        .transpose()?
        .map(|s| crate::progress::checked_deadline(Duration::from_secs(s), "--timeout-secs"))
        .transpose()?;
    let progress_every = args
        .opt("progress-secs")
        .map(|v| v.parse::<u64>().context("--progress-secs"))
        .transpose()?
        .filter(|&s| s > 0)
        .map(Duration::from_secs);
    Ok(ProdOpts {
        wdir,
        root,
        out,
        workload,
        selected_bundles,
        full_planned,
        planned,
        stopped_early,
        phase_timeout,
        run_deadline,
        progress_every,
        probe_enabled: !args.flag("no-probe"),
        allow_partial: args.flag("allow-partial"),
    })
}

type BuildRecord = (String, String, &'static str, u64);

struct ProdRunner<'a> {
    opts: &'a ProdOpts,
    rt: &'a tokio::runtime::Runtime,
    state: &'a SharedState,
    txns: TxnLog,
    run_seq: i64,
    latest_heads: BTreeMap<String, String>,
    full_parity: Option<Value>,
    parity_failed: bool,
}

impl<'a> ProdRunner<'a> {
    fn make_ctrl(&self) -> PhaseControl {
        PhaseControl {
            probe: false,
            phase_deadline: self
                .opts
                .phase_timeout
                .and_then(|d| Instant::now().checked_add(d)),
            run_deadline: self.opts.run_deadline,
            progress_every: self.opts.progress_every,
            quiet: true,
        }
    }

    fn finish_probe(&self, db_probe: Option<DbProbe>, phase: &mut Phase) {
        if let Some(p) = db_probe {
            let (dist, failed) = p.finish(self.rt);
            phase.probe = dist;
            phase.probe_failed = failed;
        }
        if let Some(obj) = phase.detail.as_object_mut() {
            obj.insert("probe_enabled".to_string(), json!(self.opts.probe_enabled));
        }
    }

    fn run_ingest_phase(&mut self, ph_name: &str) -> Result<measure::ControlledOut<()>> {
        let rev: usize = if ph_name == "import" {
            0
        } else {
            ph_name
                .strip_prefix("update-")
                .ok_or_else(|| anyhow!("bad update phase {ph_name}"))?
                .parse()?
        };
        let feeds: Vec<_> = self
            .opts
            .workload
            .feeds
            .iter()
            .filter_map(|f| rev_path(&self.opts.wdir, f, rev).map(|p| (f.spec.id.clone(), p)))
            .collect();
        let ctrl = self.make_ctrl();
        let db_probe = self
            .opts
            .probe_enabled
            .then(|| DbProbe::start(self.rt, self.state.clone(), Duration::from_millis(20)));
        let run_seq = &mut self.run_seq;
        let state = self.state;
        let rt = self.rt;
        let phase_deadline = ctrl.phase_deadline;
        let run_deadline = ctrl.run_deadline;
        // Accumulate committed feed ingests outside the fallible closure so a mid-phase timeout
        // still retains already-committed runs in the report.
        let mut items = Vec::new();
        let mut res = measure::phase_controlled(&self.opts.root, None, &self.txns, ph_name, ctrl, || {
            rt.block_on(async {
                for (fid, path) in &feeds {
                    *run_seq += 1;
                    crate::progress::set_stage(format!("feed={fid}"), "steps");
                    crate::progress::checkpoint()?;
                    items.push(
                        ingest_one(state, fid, path, rev, *run_seq, phase_deadline, run_deadline).await?,
                    );
                }
                Ok(((), json!({ "feeds": feeds.len() })))
            })
        })?;
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.entry("feeds".to_string())
                .or_insert_with(|| json!(feeds.len()));
            obj.insert("ingests".to_string(), json!(items));
        }
        self.finish_probe(db_probe, &mut res.phase);
        self.check_post_teardown_deadline(&mut res);
        measure::print_phase(&res.phase);
        Ok(res)
    }

    fn target_bundles_for_phase(&self, ph_name: &str) -> Result<Vec<BundleSpec>> {
        if ph_name == "build-fresh" {
            return Ok(self.opts.selected_bundles.clone());
        }
        if ph_name == "build-full" {
            return Ok(self.opts.selected_bundles.iter().take(1).cloned().collect());
        }
        let rev: usize = ph_name
            .strip_prefix("build-")
            .ok_or_else(|| anyhow!("bad build phase {ph_name}"))?
            .parse()?;
        Ok(self
            .opts
            .selected_bundles
            .iter()
            .filter(|b| {
                self.opts
                    .workload
                    .feeds
                    .iter()
                    .any(|f| b.feeds.contains(&f.spec.id) && rev_path(&self.opts.wdir, f, rev).is_some())
            })
            .cloned()
            .collect())
    }

    fn prepare_full_parity(&self, target_bundles: &[BundleSpec]) -> Result<Option<CanonicalDigest>> {
        crate::progress::check_deadlines(None, self.opts.run_deadline)?;
        let Some(b) = target_bundles.first() else {
            return Ok(None);
        };
        let pre_full_digest = match self.latest_heads.get(&b.id) {
            Some(prev_head) => Some(canonical_digest(
                self.state,
                &b.id,
                prev_head,
                self.opts.run_deadline,
            )?),
            None => None,
        };
        crate::progress::check_deadlines(None, self.opts.run_deadline)?;
        // Force `Mode::Full` by clearing the stored definition hash on `bundle_builds`.
        let bid = b.id.clone();
        self.rt.block_on(self.state.db.write(move |c| {
            c.execute(
                "UPDATE bundle_builds SET definition_hash = '' WHERE bundle_id = ?1",
                [&bid],
            )?;
            Ok::<_, anyhow::Error>(())
        }))?;
        Ok(pre_full_digest)
    }

    fn record_build_outcomes(
        &mut self,
        is_full: bool,
        pre_full_digest: Option<&CanonicalDigest>,
        outcomes: Vec<BuildRecord>,
    ) -> Result<()> {
        for (bid, head_id, _, _) in &outcomes {
            self.latest_heads.insert(bid.clone(), head_id.clone());
        }
        for (bid, head_id, mode, delta_keys) in outcomes {
            if is_full && let Some(inc) = pre_full_digest {
                let dig = canonical_digest(self.state, &bid, &head_id, self.opts.run_deadline)?;
                let (matches, payload) = check_full_parity(&bid, inc, &dig, mode, delta_keys);
                if !matches {
                    self.parity_failed = true;
                    eprintln!(
                        "  [PARITY MISMATCH] bundle={bid} mode={mode} delta_keys={delta_keys}: incremental != full (inc={inc:?}, full={dig:?})"
                    );
                }
                self.full_parity = Some(payload);
            }
        }
        Ok(())
    }

    fn make_timed_out_phase(&self, ph_name: &str, err: &anyhow::Error) -> measure::ControlledOut<()> {
        let disk_after = measure::disk(&self.opts.root);
        let phase = Phase {
            name: ph_name.to_string(),
            status: "timed_out".to_string(),
            elapsed_ms: 0,
            written_bytes: 0,
            wchar_bytes: 0,
            peak_rss_bytes: measure::rss(),
            disk_after_total: measure::total(&disk_after),
            disk_after: disk_after.clone(),
            disk_peak_total: measure::total(&disk_after),
            disk_peak: disk_after,
            txn: measure::Dist::default(),
            probe: measure::Dist::default(),
            probe_failed: 0,
            detail: json!({
                "timeout_reason": format!("{err:#}"),
                "probe_enabled": self.opts.probe_enabled,
            }),
        };
        measure::print_phase(&phase);
        measure::ControlledOut {
            value: None,
            phase,
            timed_out: true,
        }
    }

    fn mark_parity_timeout(&self, res: &mut measure::ControlledOut<()>, err: &anyhow::Error) {
        res.timed_out = true;
        res.phase.status = "timed_out".to_string();
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.insert("parity_timeout".to_string(), json!(format!("{err:#}")));
            obj.entry("timeout_reason".to_string())
                .or_insert_with(|| json!(format!("{err:#}")));
        }
    }

    fn check_post_teardown_deadline(&self, res: &mut measure::ControlledOut<()>) {
        if res.timed_out {
            return;
        }
        if let Err(err) = crate::progress::check_deadlines(None, self.opts.run_deadline) {
            res.timed_out = true;
            res.phase.status = "timed_out".to_string();
            if let Some(obj) = res.phase.detail.as_object_mut() {
                obj.insert("overrun".to_string(), json!(true));
                obj.entry("timeout_reason".to_string())
                    .or_insert_with(|| json!(format!("{err:#}")));
            }
        }
    }

    fn run_build_phase(&mut self, ph_name: &str) -> Result<measure::ControlledOut<()>> {
        let is_full = ph_name == "build-full";
        let target_bundles = self.target_bundles_for_phase(ph_name)?;
        // Compute the incremental canonical digest OUTSIDE the timed `phase_controlled` window
        // AND BEFORE starting the phase deadline so untimed parity cannot shrink `phase_timeout`.
        let pre_full_digest = if is_full {
            match self.prepare_full_parity(&target_bundles) {
                Ok(d) => d,
                Err(err) if crate::progress::is_timeout(&err) => {
                    return Ok(self.make_timed_out_phase(ph_name, &err));
                }
                Err(err) => return Err(err),
            }
        } else {
            None
        };
        let ctrl = self.make_ctrl();
        let db_probe = self
            .opts
            .probe_enabled
            .then(|| DbProbe::start(self.rt, self.state.clone(), Duration::from_millis(20)));
        let state = self.state;
        let rt = self.rt;
        // Accumulate committed bundle heads and measurements outside the fallible closure so a
        // mid-phase timeout preserves every bundle that already committed.
        let mut per_bundle = Vec::new();
        let mut outcomes = Vec::new();
        let mut res = measure::phase_controlled(&self.opts.root, None, &self.txns, ph_name, ctrl, || {
            rt.block_on(async {
                for b in &target_bundles {
                    crate::progress::set_stage(format!("bundle={}", b.id), "steps");
                    crate::progress::checkpoint()?;
                    let out = build_one(state, &b.id).await?;
                    per_bundle.push(out.info);
                    outcomes.push((b.id.clone(), out.head_id, out.mode, out.delta_keys));
                }
                Ok(((), json!({ "bundles": target_bundles.len() })))
            })
        })?;
        if let Some(obj) = res.phase.detail.as_object_mut() {
            obj.entry("bundles".to_string())
                .or_insert_with(|| json!(target_bundles.len()));
            obj.insert("per_bundle".to_string(), json!(per_bundle));
        }
        self.finish_probe(db_probe, &mut res.phase);
        self.check_post_teardown_deadline(&mut res);
        if !outcomes.is_empty() {
            let parity_res = self.record_build_outcomes(is_full, pre_full_digest.as_ref(), outcomes);
            match parity_res {
                Ok(()) => {
                    if is_full
                        && let Err(err) = crate::progress::check_deadlines(None, self.opts.run_deadline)
                    {
                        self.mark_parity_timeout(&mut res, &err);
                    }
                }
                Err(err) if crate::progress::is_timeout(&err) => {
                    self.mark_parity_timeout(&mut res, &err);
                }
                Err(err) => return Err(err),
            }
        }
        measure::print_phase(&res.phase);
        Ok(res)
    }

    fn execute_all(&mut self) -> Result<(Vec<Phase>, Vec<String>, Option<String>)> {
        let mut phases = Vec::new();
        let mut completed_phases = Vec::new();
        let mut timed_out_phase = None;
        for ph_name in &self.opts.planned {
            let (phase, timed_out) = if ph_name == "import" || ph_name.starts_with("update-") {
                let res = self.run_ingest_phase(ph_name)?;
                (res.phase, res.timed_out)
            } else if ph_name == "build-fresh" || ph_name.starts_with("build-") {
                let res = self.run_build_phase(ph_name)?;
                (res.phase, res.timed_out)
            } else {
                continue;
            };
            phases.push(phase);
            if timed_out {
                timed_out_phase = Some(ph_name.clone());
                break;
            }
            completed_phases.push(ph_name.clone());
        }
        Ok((phases, completed_phases, timed_out_phase))
    }
}

pub fn run(args: &Args) -> Result<()> {
    // 1. Validate workload, bundle selection, and flags BEFORE touching `--dir`.
    let opts = parse_prod_opts(args)?;

    // 2. Safely prepare the Core data directory.
    let dir_lock = prepare_prod_dir(&opts.root)?;

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let shutdown = CancellationToken::new();
    let state = rt
        .block_on(open_headless_locked(
            &opts.root,
            shutdown.clone(),
            StartOptions {
                disk_watch: false,
                clock_synced: Some(true),
                ..StartOptions::default()
            },
            dir_lock,
        ))
        .map_err(|e| anyhow!("open_headless_locked: {e}"))?;
    if opts.probe_enabled {
        rt.block_on(state.db.write(|c| {
            c.execute_batch("CREATE TABLE IF NOT EXISTS probe (n INTEGER) STRICT;")?;
            Ok::<_, anyhow::Error>(())
        }))?;
    }
    state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    rt.block_on(setup_entities(&state, &opts.workload, &opts.selected_bundles))?;

    let total = Instant::now();
    eprintln!(
        "prod-build on {} ({} bundles, {})",
        opts.workload.name,
        opts.selected_bundles.len(),
        opts.root.display()
    );

    let mut runner = ProdRunner {
        opts: &opts,
        rt: &rt,
        state: &state,
        txns: TxnLog::default(),
        run_seq: 0,
        latest_heads: BTreeMap::new(),
        full_parity: None,
        parity_failed: false,
    };
    let (phases, completed_phases, timed_out_phase) = runner.execute_all()?;
    let aborted = timed_out_phase.is_some();
    let omitted_phases: Vec<String> = opts
        .full_planned
        .iter()
        .filter(|p| !completed_phases.contains(p) && timed_out_phase.as_deref() != Some(p.as_str()))
        .cloned()
        .collect();
    let status = if aborted {
        "timed_out"
    } else if opts.stopped_early {
        "stopped_early"
    } else {
        "completed"
    };
    let report = json!({
        "kind": "prod-build",
        "workload": opts.workload.name,
        "workload_description": opts.workload.description,
        "source_bytes": opts.workload.source_bytes,
        "bundles": opts.selected_bundles.iter().map(|b| &b.id).collect::<Vec<_>>(),
        "status": status,
        "completed_phases": completed_phases,
        "timed_out_phase": timed_out_phase,
        "omitted_phases": omitted_phases,
        "probe_enabled": opts.probe_enabled,
        "host": measure::host(&opts.root),
        "total_ms": total.elapsed().as_millis() as u64,
        "phases": phases,
        "heads": runner.latest_heads,
        "full_parity": runner.full_parity,
    });
    if let Some(d) = opts.out.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&opts.out, serde_json::to_vec_pretty(&report)?)?;
    eprintln!(
        "prod-build: {status} in {:.1}s → {}",
        total.elapsed().as_secs_f64(),
        opts.out.display()
    );
    let parity_failed = runner.parity_failed;
    shutdown.cancel();
    drop(state);
    drop(rt);

    if parity_failed {
        bail!("prod-build canonical parity check failed (incremental != full)");
    }
    if aborted && !opts.allow_partial {
        bail!(
            "prod-build timed out in phase {}",
            timed_out_phase.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_prod_dir_protects_live_core_and_non_sentinel_dirs() {
        // 1. Non-empty directory without sentinel is refused and left intact.
        let non_empty = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-non-empty"));
        std::fs::create_dir_all(&non_empty).unwrap();
        let keep = non_empty.join("important.txt");
        std::fs::write(&keep, b"do-not-delete").unwrap();
        let err = prepare_prod_dir(&non_empty).unwrap_err();
        assert!(err.to_string().contains(PROD_SENTINEL), "{err}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"do-not-delete");

        // 2. Live Core instance marker without sentinel is explicitly refused.
        std::fs::write(non_empty.join(instance::MARKER), b"{}").unwrap();
        let err = prepare_prod_dir(&non_empty).unwrap_err();
        assert!(err.to_string().contains("live Core instance"), "{err}");
        assert_eq!(std::fs::read(&keep).unwrap(), b"do-not-delete");
        std::fs::remove_dir_all(&non_empty).unwrap();

        // 3. Non-existent directory succeeds, creates sentinel, and can be safely re-prepared.
        let fresh = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-fresh"));
        let lock = prepare_prod_dir(&fresh).unwrap();
        assert!(
            std::fs::symlink_metadata(fresh.join(PROD_SENTINEL))
                .unwrap()
                .is_file()
        );
        assert!(
            std::fs::symlink_metadata(fresh.join(instance::MARKER))
                .unwrap()
                .is_file()
        );
        drop(lock);
        let lock = prepare_prod_dir(&fresh).unwrap();
        assert!(
            std::fs::symlink_metadata(fresh.join(PROD_SENTINEL))
                .unwrap()
                .is_file()
        );
        drop(lock);
        std::fs::remove_dir_all(&fresh).unwrap();
    }

    #[test]
    fn planned_phases_truncates_at_stop_after() {
        let full = planned_phases(3, None).unwrap();
        assert_eq!(
            full,
            vec![
                "import",
                "build-fresh",
                "update-1",
                "build-1",
                "update-2",
                "build-2",
                "update-3",
                "build-3",
                "build-full"
            ]
        );
        let stopped = planned_phases(3, Some("build-1")).unwrap();
        assert_eq!(stopped, vec!["import", "build-fresh", "update-1", "build-1"]);
        assert!(planned_phases(3, Some("no-such-phase")).is_err());
    }

    #[test]
    fn prod_build_smoke_verifies_full_parity() {
        let _serial = crate::progress::test_serial_lock();
        let base = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-smoke"));
        let wl = base.join("workload");
        let dir = base.join("store");
        let out = base.join("report.json");
        crate::workload::generate(&wl, 4, 149, 1000).unwrap();

        let mut opts = HashMap::new();
        opts.insert("workload".into(), wl.display().to_string());
        opts.insert("dir".into(), dir.display().to_string());
        opts.insert("out".into(), out.display().to_string());
        opts.insert("bundles".into(), "all".into());
        let args = Args {
            cmd: "prod-build".into(),
            opts,
            flags: std::collections::HashSet::new(),
            rest: Vec::new(),
        };
        run(&args).unwrap();

        let report: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(report["status"], "completed");
        assert_eq!(report["full_parity"]["matches"], true);
        assert_eq!(report["full_parity"]["mode"], "full");
        assert_eq!(report["full_parity"]["delta_keys"], 0);
        for ph in report["phases"].as_array().unwrap() {
            assert_eq!(ph["probe_failed"], 0, "probe should never hit SQLITE_BUSY: {ph}");
            assert_eq!(
                ph["detail"]["probe_enabled"], true,
                "probe_enabled must reflect DbProbe: {ph}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_prod_dir_rejects_empty_path_and_active_lock() {
        // 1. Empty path must fail without touching or writing sentinel in cwd.
        let err = prepare_prod_dir(Path::new("")).unwrap_err();
        assert!(err.to_string().contains("must not be empty"), "{err}");
        assert!(
            std::fs::symlink_metadata(PROD_SENTINEL).is_err(),
            "empty --dir must never write sentinel into current working directory"
        );

        // 2. Active lock on a sentinel-marked directory prevents wiping any file.
        let active = std::env::temp_dir().join(picket_core::store::sort::temp_name("prod-active-lock"));
        let _held_lock = prepare_prod_dir(&active).unwrap();
        let sentinel_data = active.join("keep-while-running.dat");
        std::fs::write(&sentinel_data, b"live-instance-state").unwrap();
        let err = prepare_prod_dir(&active).unwrap_err();
        assert!(err.to_string().contains("lock"), "expected lock failure: {err}");
        assert_eq!(
            std::fs::read(&sentinel_data).unwrap(),
            b"live-instance-state",
            "active locked benchmark dir must not lose any files"
        );
        assert!(
            std::fs::symlink_metadata(active.join("core.db")).is_ok(),
            "core.db must survive refused concurrent prepare_prod_dir"
        );
        drop(_held_lock);
        let _ = std::fs::remove_dir_all(&active);
    }

    #[test]
    fn canonical_rich_set_is_intern_order_independent_and_rejects_unknown_idx() {
        use picket_bundle::rich::RichBuilder;
        use picket_rules::Flags;
        use picket_rules::rule::RichRule;

        let r_a = RichRule {
            flags: Flags::B_EXACT | Flags::B_SUBS,
            ..RichRule::default()
        };
        let r_b = RichRule {
            flags: Flags::IMP_A_EXACT,
            ..RichRule::default()
        };

        let mut b1 = RichBuilder::new();
        b1.rule(&r_a);
        b1.rule(&r_b);
        let s1 = b1.set(&[r_a.clone(), r_b.clone()]);
        let seg1 = RichSegment::from_bytes(&b1.to_bytes().unwrap()).unwrap();

        let mut b2 = RichBuilder::new();
        // Opposite interning order assigns opposite rule IDs.
        b2.rule(&r_b);
        b2.rule(&r_a);
        let s2 = b2.set(&[r_b, r_a]);
        let seg2 = RichSegment::from_bytes(&b2.to_bytes().unwrap()).unwrap();

        let mut c1 = HashMap::new();
        let mut c2 = HashMap::new();
        assert_eq!(
            canonical_rich_set(&seg1, &mut c1, s1).unwrap(),
            canonical_rich_set(&seg2, &mut c2, s2).unwrap(),
            "canonical rich set digest must not depend on internal rule ID numbering"
        );
        assert!(
            canonical_rich_set(&seg1, &mut c1, 9999).is_err(),
            "unknown rich set index must error instead of resolving to []"
        );
    }

    #[test]
    fn check_full_parity_detects_digest_mode_and_delta_mismatches() {
        let base = CanonicalDigest {
            head_id: "h1".into(),
            answers_digest: "d1".into(),
            keys_count: 10,
            keys_digest: "k1".into(),
            runs_count: 2,
            runs_digest: "r1".into(),
        };
        assert!(check_full_parity("all", &base, &base, "full", 0).0);
        assert!(!check_full_parity("all", &base, &base, "incremental", 0).0);
        assert!(!check_full_parity("all", &base, &base, "full", 1).0);
        let mut diff = base.clone();
        diff.keys_digest = "k2".into();
        assert!(!check_full_parity("all", &base, &diff, "full", 0).0);
    }
}
