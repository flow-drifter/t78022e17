//! The workload driver: the same sequence of measured phases against any layout, the queries
//! with their latencies, and the interruption test.
//!
//! Phases of `run`: `import` (every feed's first revision), `build-fresh` (every bundle),
//! `settle` (maintenance at idle: the steady state after an import), then per later revision
//! `update-N` (the feeds that changed) and `build-N` (incremental builds of the bundles they are
//! in), the queries (not a disk phase), `build-full` (a full rebuild of the first bundle),
//! `retain` (keep two versions per bundle) and `maintain` (the final steady state).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use picket_core::store::stats::StoreStats;
use picket_rules::formats::DomainsAs;
use picket_rules::name::reverse_dotted;
use serde_json::{Value, json};

use crate::measure::{self, Dist, Phase, PhaseControl, TxnLog, dist};
use crate::model::{BuildMode, BundleSpec, parse_source};
use crate::store::{Browse, Store};
use crate::workload::{Workload, rev_path};
use crate::{Args, StoreMode};

struct RunOpts {
    probe: bool,
    phase_timeout: Option<Duration>,
    run_deadline: Option<Instant>,
    progress_every: Option<Duration>,
    allow_partial: bool,
}

impl Default for RunOpts {
    fn default() -> Self {
        Self {
            probe: true,
            phase_timeout: None,
            run_deadline: None,
            progress_every: None,
            allow_partial: false,
        }
    }
}

impl RunOpts {
    fn control(&self) -> PhaseControl {
        PhaseControl {
            probe: self.probe,
            phase_deadline: self.phase_timeout.and_then(|d| Instant::now().checked_add(d)),
            run_deadline: self.run_deadline,
            progress_every: self.progress_every,
            quiet: false,
        }
    }
}

struct Ctx {
    root: PathBuf,
    wdir: PathBuf,
    w: Workload,
    store: Box<dyn Store>,
    probe: PathBuf,
    txns: TxnLog,
    opts: RunOpts,
    phases: Vec<Phase>,
    completed_phases: Vec<String>,
    timed_out_phase: Option<String>,
    heads: BTreeMap<String, Vec<String>>,
    ingests: Vec<Value>,
    builds: Vec<Value>,
}

impl Ctx {
    fn open(layout: &str, root: &Path, wdir: &Path, mode: StoreMode, opts: RunOpts) -> Result<Ctx> {
        let w = Workload::load(wdir)?;
        let store = crate::open_store(layout, root, mode)?;
        Ok(Ctx {
            root: root.to_path_buf(),
            wdir: wdir.to_path_buf(),
            probe: store.probe_db(),
            txns: store.txns(),
            opts,
            w,
            store,
            phases: Vec::new(),
            completed_phases: Vec::new(),
            timed_out_phase: None,
            heads: BTreeMap::new(),
            ingests: Vec::new(),
            builds: Vec::new(),
        })
    }

    fn record_phase(&mut self, name: &str, phase: Phase, timed_out: bool) {
        if timed_out {
            self.timed_out_phase = Some(name.to_string());
        } else {
            self.completed_phases.push(name.to_string());
        }
        self.phases.push(phase);
    }

    /// Ingests revision `rev` of every feed that has one. Returns `Ok(true)` if completed,
    /// `Ok(false)` if timed out.
    fn ingest_rev(&mut self, rev: usize, name: &str) -> Result<bool> {
        let feeds: Vec<_> = self
            .w
            .feeds
            .iter()
            .filter_map(|f| rev_path(&self.wdir, f, rev).map(|p| (f.spec.clone(), p)))
            .collect();
        let ctrl = self.opts.control();
        let store = &mut self.store;
        // Accumulate committed feed outputs outside the fallible closure so a timeout on a later
        // feed still retains durable ingests in the partial report.
        let mut outs = Vec::new();
        let res = measure::phase_controlled(&self.root, Some(&self.probe), &self.txns, name, ctrl, || {
            let mut slowest = (0u128, String::new());
            let (mut staged, mut added, mut removed) = (0u64, 0u64, 0u64);
            for (spec, path) in &feeds {
                crate::progress::set_stage(format!("feed={}", spec.id), "feeds");
                crate::progress::checkpoint()?;
                let t = Instant::now();
                let o = store
                    .ingest(spec, path)
                    .with_context(|| format!("ingest {}", spec.id))?;
                let ms = t.elapsed().as_millis();
                if ms > slowest.0 {
                    slowest = (ms, spec.id.clone());
                }
                staged += o.staged;
                added += o.added;
                removed += o.removed;
                crate::progress::add_units(1);
                outs.push(json!({ "feed": spec.id, "elapsed_ms": ms as u64, "out": o }));
            }
            let detail = json!({
                "feeds": feeds.len(), "staged": staged, "added": added, "removed": removed,
                "slowest_feed": slowest.1, "slowest_ms": slowest.0 as u64,
            });
            Ok(((), detail))
        })?;
        self.ingests.extend(outs);
        self.record_phase(name, res.phase, res.timed_out);
        Ok(!res.timed_out)
    }

    /// Builds the bundles a revision touched (all of them for `rev` 0).
    fn build_rev(&mut self, rev: usize, mode: BuildMode, name: &str) -> Result<bool> {
        let bundles: Vec<BundleSpec> = self
            .w
            .bundles
            .iter()
            .filter(|b| {
                rev == 0
                    || self
                        .w
                        .feeds
                        .iter()
                        .any(|f| b.feeds.contains(&f.spec.id) && rev_path(&self.wdir, f, rev).is_some())
            })
            .cloned()
            .collect();
        self.build(&bundles, mode, name)
    }

    fn build(&mut self, bundles: &[BundleSpec], mode: BuildMode, name: &str) -> Result<bool> {
        let ctrl = self.opts.control();
        let store = &mut self.store;
        // Retain published bundle heads even if a subsequent bundle hits a deadline.
        let mut outs = Vec::new();
        let res = measure::phase_controlled(&self.root, Some(&self.probe), &self.txns, name, ctrl, || {
            let mut per_bundle = Vec::new();
            let (mut keys, mut changed, mut recomputed) = (0u64, 0u64, 0u64);
            crate::compile::take_special_us();
            for b in bundles {
                crate::progress::set_stage(format!("bundle={}", b.id), "keys");
                crate::progress::checkpoint()?;
                let s0 = StoreStats::snapshot();
                let t = Instant::now();
                let o = store.build(b, mode).with_context(|| format!("build {}", b.id))?;
                let elapsed_ms = t.elapsed().as_millis() as u64;
                let s_delta = StoreStats::snapshot().since(s0);
                keys += o.keys;
                changed += o.changed;
                recomputed += o.recomputed;
                per_bundle.push(json!({
                    "bundle": b.id,
                    "elapsed_ms": elapsed_ms,
                    "keys": o.keys,
                    "changed": o.changed,
                    "recomputed": o.recomputed,
                    "pruned": o.pruned,
                    "store_stats": s_delta,
                }));
                outs.push((b.id.clone(), elapsed_ms, o));
            }
            let special_ms = crate::compile::take_special_us() / 1000;
            let detail = json!({
                "bundles": bundles.len(), "keys": keys, "changed": changed, "recomputed": recomputed,
                "special_ms": special_ms, "per_bundle": per_bundle,
            });
            Ok(((), detail))
        })?;
        for (b, elapsed_ms, o) in outs {
            self.heads.entry(b.clone()).or_default().push(o.head_id.clone());
            self.builds
                .push(json!({ "bundle": b, "phase": name, "elapsed_ms": elapsed_ms, "out": o }));
        }
        self.record_phase(name, res.phase, res.timed_out);
        Ok(!res.timed_out)
    }

    fn simple(&mut self, name: &str, f: impl FnOnce(&mut dyn Store) -> Result<Value>) -> Result<bool> {
        let ctrl = self.opts.control();
        let store = &mut self.store;
        let res = measure::phase_controlled(&self.root, Some(&self.probe), &self.txns, name, ctrl, || {
            crate::progress::set_stage(name, "items");
            crate::progress::checkpoint()?;
            Ok(((), f(store.as_mut())?))
        })?;
        self.record_phase(name, res.phase, res.timed_out);
        Ok(!res.timed_out)
    }

    fn digests(&mut self) -> Result<Value> {
        let _scope = crate::progress::enter("digests", None, self.opts.run_deadline, None);
        let mut out = serde_json::Map::new();
        for f in &self.w.feeds {
            crate::progress::checkpoint()?;
            out.insert(
                f.spec.id.clone(),
                serde_json::to_value(self.store.feed_digest(&f.spec.id)?)?,
            );
        }
        crate::progress::checkpoint()?;
        Ok(Value::Object(out))
    }
}

/// The names and addresses the explanation queries ask about, and the feeds browsed: sampled from
/// the first revision of the two largest feeds and a spread of the others.
struct Queries {
    names: Vec<String>,
    ips: Vec<IpAddr>,
    feeds: Vec<String>,
    terms: Vec<String>,
}

fn sample_queries(w: &Workload, wdir: &Path) -> Result<Queries> {
    let mut order: Vec<usize> = (0..w.feeds.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(w.feeds[*i].lines));
    let mut pick: Vec<usize> = order.iter().take(2).copied().collect();
    let rest = &order[pick.len()..];
    for k in 0..6usize {
        if let Some(i) = rest.get(k * rest.len().max(1) / 6)
            && !pick.contains(i)
        {
            pick.push(*i);
        }
    }
    // Every IP list is sampled too (they are small).
    let mut q = Queries {
        names: Vec::new(),
        ips: Vec::new(),
        feeds: Vec::new(),
        terms: vec!["com".to_string(), "zzqq-none".to_string()],
    };
    for (i, f) in w.feeds.iter().enumerate() {
        let sampled = pick.contains(&i);
        if !sampled && f.lines > 60_000 {
            continue;
        }
        let Some(path) = rev_path(wdir, f, 0) else {
            continue;
        };
        let step = (f.lines / if sampled { 30 } else { 4 }).max(1) as u32;
        let mut ips_here = 0;
        parse_source(&path, f.spec.format.rules(), DomainsAs::Exact, 0, |s| {
            if s.rule_type == 1 {
                if ips_here < 3
                    && s.seq % 7 == 0
                    && let Some((first, _)) = s.ip_bounds()
                {
                    let v6 = Ipv6Addr::from(first);
                    q.ips.push(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4));
                    ips_here += 1;
                }
            } else if sampled && s.rule_type == 0 && s.kind == 0 && s.seq % step == 0 {
                let name = reverse_dotted(&s.key);
                q.names.push(format!("www.{name}"));
                q.names.push(name);
            }
        })?;
    }
    q.names.truncate(240);
    q.ips.truncate(40);
    for k in 0..5 {
        q.names.push(format!("absent-{k}.storage-bench.invalid"));
    }
    q.ips.push("203.0.113.77".parse()?);
    if let Some(n) = q.names.get(7) {
        q.terms.push(
            n.trim_start_matches("www.")
                .split('.')
                .next()
                .unwrap_or("x")
                .to_string(),
        );
    }
    // Browsed feeds: the largest, a middle one, the smallest.
    for i in [order[0], order[order.len() / 2], order[order.len() - 1]] {
        let id = w.feeds[i].spec.id.clone();
        if !q.feeds.contains(&id) {
            q.feeds.push(id);
        }
    }
    Ok(q)
}

struct HashWriter {
    h: blake3::Hasher,
    n: u64,
}

impl Write for HashWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.h.update(b);
        self.n += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn timed<T>(samples: &mut Vec<u64>, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let t = Instant::now();
    let v = f()?;
    samples.push(t.elapsed().as_micros() as u64);
    Ok(v)
}

/// Runs the queries; returns their latencies and a digest of every answer.
fn queries(ctx: &mut Ctx) -> Result<(BTreeMap<String, Dist>, Value)> {
    let q = sample_queries(&ctx.w, &ctx.wdir)?;
    let mut lat: BTreeMap<String, Dist> = BTreeMap::new();
    let mut h = blake3::Hasher::new();
    let mut h_non_search = blake3::Hasher::new();
    let mut h_search_complete = blake3::Hasher::new();
    let mut search_counts: Vec<usize> = Vec::new();
    let mut detail = serde_json::Map::new();
    let bundles: Vec<BundleSpec> = ctx.w.bundles.iter().take(2).cloned().collect();
    // Explanations: at the newest version, then at the first (history), each pass twice.
    for (label, pick_first) in [("head", false), ("history", true)] {
        for pass in ["first", "again"] {
            crate::progress::set_stage(format!("explain_{label}_{pass}"), "queries");
            let (mut names, mut ips) = (Vec::new(), Vec::new());
            let (mut rows, mut unavailable) = (0u64, 0u64);
            for b in &bundles {
                let Some(heads) = ctx.heads.get(&b.id) else {
                    continue;
                };
                let head = if pick_first { heads.first() } else { heads.last() };
                let Some(head) = head.cloned() else { continue };
                for n in &q.names {
                    crate::progress::checkpoint()?;
                    let a = timed(&mut names, || ctx.store.attribute_name(b, &head, n))?;
                    crate::progress::add_units(1);
                    rows += a.rows.len() as u64;
                    unavailable += u64::from(!a.available);
                    let enc = serde_json::to_string(&a)?;
                    h.update(enc.as_bytes());
                    h_non_search.update(enc.as_bytes());
                }
                for ip in &q.ips {
                    crate::progress::checkpoint()?;
                    let a = timed(&mut ips, || ctx.store.attribute_ip(b, &head, *ip))?;
                    crate::progress::add_units(1);
                    rows += a.rows.len() as u64;
                    let enc = serde_json::to_string(&a)?;
                    h.update(enc.as_bytes());
                    h_non_search.update(enc.as_bytes());
                }
            }
            lat.insert(format!("explain_name_{label}_{pass}"), dist(&mut names));
            lat.insert(format!("explain_ip_{label}_{pass}"), dist(&mut ips));
            detail.insert(format!("explain_{label}_rows"), json!(rows));
            detail.insert(format!("explain_{label}_unavailable"), json!(unavailable));
        }
    }
    // Browsing: ten pages of a hundred, then searches, then a full export.
    let (mut pages, mut searches, mut exports) = (Vec::new(), Vec::new(), Vec::new());
    let mut export_detail = Vec::new();
    for f in &q.feeds {
        crate::progress::set_stage(format!("browse={f}"), "ops");
        let mut after = 0u64;
        for _ in 0..10 {
            crate::progress::checkpoint()?;
            let rows = timed(&mut pages, || ctx.store.browse(f, Browse::After(after), 100))?;
            crate::progress::add_units(1);
            let enc = serde_json::to_string(&rows)?;
            h.update(enc.as_bytes());
            h_non_search.update(enc.as_bytes());
            match rows.last() {
                Some(r) => after = r.id,
                None => break,
            }
        }
        for term in &q.terms {
            crate::progress::checkpoint()?;
            let rows = timed(&mut searches, || ctx.store.browse(f, Browse::Search(term), 100))?;
            crate::progress::add_units(1);
            let needle = term.to_ascii_lowercase();
            let mut seen_ids = std::collections::HashSet::with_capacity(rows.len());
            if rows.len() > 100 {
                bail!(
                    "search for {term:?} in {f} returned {} rows (limit 100)",
                    rows.len()
                );
            }
            for r in &rows {
                if !crate::files::contains_ci(&r.raw, &needle) {
                    bail!("search for {term:?} in {f} returned non-matching entry {}", r.id);
                }
                if !seen_ids.insert(r.id) {
                    bail!("search for {term:?} in {f} returned duplicate entry {}", r.id);
                }
            }
            h.update(serde_json::to_string(&rows)?.as_bytes());
            search_counts.push(rows.len());
            if rows.len() < 100 {
                let mut sorted = rows.clone();
                sorted.sort_by_key(|r| r.id);
                h_search_complete.update(serde_json::to_string(&sorted)?.as_bytes());
            }
        }
        let mut hw = HashWriter {
            h: blake3::Hasher::new(),
            n: 0,
        };
        crate::progress::checkpoint()?;
        let n = timed(&mut exports, || ctx.store.export(f, &mut hw))?;
        crate::progress::add_units(1);
        let id = hw.h.finalize().to_hex().to_string();
        h.update(id.as_bytes());
        h_non_search.update(id.as_bytes());
        export_detail.push(json!({ "feed": f, "entries": n, "bytes": hw.n, "blake3": id, "ms": exports.last().copied().unwrap_or(0) / 1000 }));
    }
    lat.insert("browse_page".into(), dist(&mut pages));
    lat.insert("search".into(), dist(&mut searches));
    lat.insert("export".into(), dist(&mut exports));
    detail.insert("exports".into(), json!(export_detail));
    detail.insert("names".into(), json!(q.names.len()));
    detail.insert("ips".into(), json!(q.ips.len()));
    detail.insert("answers_blake3".into(), json!(h.finalize().to_hex().to_string()));
    detail.insert(
        "non_search_answers_blake3".into(),
        json!(h_non_search.finalize().to_hex().to_string()),
    );
    detail.insert(
        "search_order".into(),
        json!(if ctx.store.search_in_key_order() {
            "key"
        } else {
            "id"
        }),
    );
    detail.insert("search_counts".into(), json!(search_counts));
    detail.insert(
        "search_complete_blake3".into(),
        json!(h_search_complete.finalize().to_hex().to_string()),
    );
    Ok((lat, Value::Object(detail)))
}

fn planned_phases(revs: usize, stop_after: Option<&str>) -> Result<Vec<String>> {
    let mut planned = vec![
        "import".to_string(),
        "build-fresh".to_string(),
        "settle".to_string(),
    ];
    for rev in 1..=revs {
        planned.push(format!("update-{rev}"));
        planned.push(format!("build-{rev}"));
    }
    planned.push("queries".to_string());
    planned.push("build-full".to_string());
    planned.push("retain".to_string());
    planned.push("maintain".to_string());
    if let Some(stop) = stop_after {
        let Some(pos) = planned.iter().position(|p| p == stop) else {
            bail!("unknown --stop-after phase {stop:?} (expected one of {planned:?})");
        };
        planned.truncate(pos + 1);
    }
    Ok(planned)
}

fn write_result(
    ctx: &mut Ctx,
    layout: &str,
    out: &Path,
    status: &str,
    omitted_phases: &[String],
    extra: Value,
) -> Result<()> {
    let stats = ctx.store.stats()?;
    let v = json!({
        "layout": layout,
        "workload": ctx.w.name,
        "workload_description": ctx.w.description,
        "source_bytes": ctx.w.source_bytes,
        "revisions": ctx.w.revisions,
        "status": status,
        "completed_phases": ctx.completed_phases,
        "timed_out_phase": ctx.timed_out_phase,
        "omitted_phases": omitted_phases,
        "host": measure::host(&ctx.root),
        "phases": ctx.phases,
        "heads": ctx.heads,
        "ingests": ctx.ingests,
        "builds": ctx.builds,
        "stats": stats,
        "extra": extra,
    });
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(out, serde_json::to_vec_pretty(&v)?)?;
    Ok(())
}

fn run_queries_phase(ctx: &mut Ctx, extra: &mut serde_json::Map<String, Value>) -> Result<bool> {
    let feeds_final = match ctx.digests() {
        Ok(d) => d,
        Err(err) if crate::progress::is_timeout(&err) => {
            extra.insert("queries_timeout".into(), json!(format!("{err:#}")));
            ctx.timed_out_phase = Some("queries".to_string());
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    extra.insert("feeds_final".into(), feeds_final);
    let ctrl = ctx.opts.control();
    let _scope = crate::progress::enter(
        "queries",
        ctrl.phase_deadline,
        ctrl.run_deadline,
        ctrl.progress_every,
    );
    let r = queries(ctx);
    drop(_scope);
    match r {
        Ok((lat, detail)) => {
            if let Err(err) = crate::progress::check_deadlines(ctrl.phase_deadline, ctrl.run_deadline) {
                extra.insert("queries_timeout".into(), json!(format!("{err:#}")));
                ctx.timed_out_phase = Some("queries".to_string());
                Ok(false)
            } else {
                extra.insert("latency".into(), serde_json::to_value(&lat)?);
                extra.insert("queries".into(), detail);
                ctx.completed_phases.push("queries".to_string());
                Ok(true)
            }
        }
        Err(err) if crate::progress::is_timeout(&err) => {
            extra.insert("queries_timeout".into(), json!(format!("{err:#}")));
            ctx.timed_out_phase = Some("queries".to_string());
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

fn mark_post_digest_timeout(
    ctx: &mut Ctx,
    phase_name: &str,
    extra: &mut serde_json::Map<String, Value>,
    extra_key: &str,
    err: &anyhow::Error,
) {
    let reason = format!("{err:#}");
    extra.insert(extra_key.into(), json!(&reason));
    if ctx.completed_phases.last().map(String::as_str) == Some(phase_name) {
        ctx.completed_phases.pop();
    }
    if let Some(ph) = ctx.phases.last_mut().filter(|p| p.name == phase_name) {
        ph.status = "timed_out".to_string();
        if let Some(obj) = ph.detail.as_object_mut() {
            obj.insert("timeout_reason".to_string(), json!(&reason));
        }
    }
    ctx.timed_out_phase = Some(phase_name.to_string());
}

fn run_maintain_phase(
    ctx: &mut Ctx,
    phase_name: &str,
    digest_key: &str,
    timeout_key: &str,
    extra: &mut serde_json::Map<String, Value>,
) -> Result<bool> {
    let ok = ctx.simple(phase_name, |s| s.maintain())?;
    if !ok {
        return Ok(false);
    }
    let digests = match ctx.digests() {
        Ok(d) => d,
        Err(err) if crate::progress::is_timeout(&err) => {
            mark_post_digest_timeout(ctx, phase_name, extra, timeout_key, &err);
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    extra.insert(digest_key.into(), digests);
    if let Err(err) = crate::progress::check_deadlines(None, ctx.opts.run_deadline) {
        mark_post_digest_timeout(ctx, phase_name, extra, timeout_key, &err);
        return Ok(false);
    }
    Ok(true)
}

fn run_phase(ctx: &mut Ctx, ph_name: &str, extra: &mut serde_json::Map<String, Value>) -> Result<bool> {
    match ph_name {
        "import" => ctx.ingest_rev(0, "import"),
        "build-fresh" => ctx.build_rev(0, BuildMode::Fresh, "build-fresh"),
        "settle" => run_maintain_phase(ctx, "settle", "feeds_after_import", "post_settle_timeout", extra),
        "queries" => run_queries_phase(ctx, extra),
        "build-full" => {
            let first: Vec<BundleSpec> = ctx.w.bundles.iter().take(1).cloned().collect();
            ctx.build(&first, BuildMode::Full, "build-full")
        }
        "retain" => {
            let bundles = ctx.w.bundles.clone();
            ctx.simple("retain", |s| s.retain(&bundles, 2))
        }
        "maintain" => run_maintain_phase(
            ctx,
            "maintain",
            "feeds_after_retention",
            "post_maintain_timeout",
            extra,
        ),
        other => {
            if let Some(n) = other.strip_prefix("update-") {
                let rev: usize = n.parse()?;
                ctx.ingest_rev(rev, other)
            } else if let Some(n) = other.strip_prefix("build-") {
                let rev: usize = n.parse()?;
                ctx.build_rev(rev, BuildMode::Incremental, other)
            } else {
                bail!("unexpected phase {other:?}")
            }
        }
    }
}

pub fn run(args: &Args) -> Result<()> {
    let layout = args.get("layout")?.to_string();
    let wdir = args.path("workload")?;
    let root = args.path("dir")?;
    if root.as_os_str().is_empty() {
        bail!("--dir must not be empty");
    }
    let out = args.path("out")?;
    let stop = args.opt("stop-after").map(str::to_string);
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
    let opts = RunOpts {
        probe: !args.flag("no-probe"),
        phase_timeout,
        run_deadline,
        progress_every,
        allow_partial: args.flag("allow-partial"),
    };
    // Validate workload and `--stop-after` BEFORE opening/wiping `--dir`.
    let w_check = Workload::load(&wdir)?;
    let full_planned = planned_phases(w_check.revisions.len(), None)?;
    let planned = planned_phases(w_check.revisions.len(), stop.as_deref())?;
    let stopped_early = planned.len() < full_planned.len();
    let mut ctx = Ctx::open(&layout, &root, &wdir, StoreMode::Fresh, opts)?;
    eprintln!("{layout} on {} ({})", ctx.w.name, root.display());
    let total = Instant::now();
    let mut extra = serde_json::Map::new();
    extra.insert(
        "loadavg_at_start".into(),
        json!(
            std::fs::read_to_string("/proc/loadavg")
                .unwrap_or_default()
                .trim()
        ),
    );
    extra.insert(
        "started_unix".into(),
        json!(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        ),
    );
    extra.insert("sql_chunk_rows".into(), json!(crate::control::chunk_rows()));
    extra.insert("probe_enabled".into(), json!(ctx.opts.probe));

    let mut aborted = false;
    for ph_name in &planned {
        if !run_phase(&mut ctx, ph_name, &mut extra)? {
            aborted = true;
            break;
        }
    }

    let omitted_phases: Vec<String> = full_planned
        .iter()
        .filter(|p| !ctx.completed_phases.contains(p) && ctx.timed_out_phase.as_deref() != Some(p.as_str()))
        .cloned()
        .collect();
    let status = if aborted {
        "timed_out"
    } else if stopped_early {
        "stopped_early"
    } else {
        "completed"
    };
    extra.insert("total_ms".into(), json!(total.elapsed().as_millis() as u64));
    write_result(
        &mut ctx,
        &layout,
        &out,
        status,
        &omitted_phases,
        Value::Object(extra),
    )?;
    eprintln!(
        "{layout}: {status} in {:.1}s → {}",
        total.elapsed().as_secs_f64(),
        out.display()
    );
    if aborted && !ctx.opts.allow_partial {
        bail!(
            "{layout} timed out in phase {}",
            ctx.timed_out_phase.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}

/// The state a recovery must give back: every feed's content digest and every bundle's head.
fn state(ctx: &mut Ctx) -> Result<Value> {
    let mut feeds = serde_json::Map::new();
    for f in &ctx.w.feeds {
        let d = ctx.store.feed_digest(&f.spec.id)?;
        feeds.insert(
            f.spec.id.clone(),
            json!({ "open": d.open, "content": d.content, "raw": d.raw }),
        );
    }
    let mut heads = serde_json::Map::new();
    for b in &ctx.w.bundles {
        heads.insert(b.id.clone(), json!(ctx.store.head(&b.id)?));
    }
    Ok(json!({ "feeds": feeds, "heads": heads }))
}

/// One step on an existing store, in its own process (the interruption test's children).
pub fn step(args: &Args) -> Result<()> {
    let layout = args.get("layout")?.to_string();
    let wdir = args.path("workload")?;
    let root = args.path("dir")?;
    let rev: usize = args.opt("rev").unwrap_or("1").parse()?;
    let what = args.get("what")?;
    let mode = if what == "recover" {
        StoreMode::Recover
    } else {
        StoreMode::Existing
    };
    let mut ctx = Ctx::open(&layout, &root, &wdir, mode, RunOpts::default())?;
    let t = Instant::now();
    let mut out = serde_json::Map::new();
    match what {
        "ingest" => {
            ctx.ingest_rev(rev, "ingest")?;
        }
        "build" => {
            ctx.build_rev(rev, BuildMode::Incremental, "build")?;
        }
        "recover" => {
            let r = ctx.store.recover()?;
            out.insert("recover".into(), r);
        }
        "state" => {}
        other => bail!("unknown step {other:?}"),
    }
    out.insert("ms".into(), json!(t.elapsed().as_millis() as u64));
    out.insert("state".into(), state(&mut ctx)?);
    out.insert("disk".into(), json!(measure::total(&measure::disk(&root))));
    println!("{}", Value::Object(out));
    Ok(())
}

fn child(args: &[&str], crash_at: Option<&str>) -> Result<(bool, Option<Value>)> {
    let exe = std::env::current_exe()?;
    let mut c = Command::new(exe);
    c.args(args);
    match crash_at {
        Some(p) => c.env("BENCH_CRASH_AT", p),
        None => c.env_remove("BENCH_CRASH_AT"),
    };
    let o = c.output()?;
    let stdout = String::from_utf8_lossy(&o.stdout);
    let v = stdout
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l).ok());
    if !o.status.success() && crash_at.is_none() {
        bail!("child {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
    }
    Ok((o.status.success(), v))
}

/// The interruption test: import and build, then abort the process at each crash point of the
/// next update and build, recover, and check the store is back at the last published state.
pub fn crash(args: &Args) -> Result<()> {
    let layout = args.get("layout")?;
    let wdir = args.get("workload")?;
    let root = args.get("dir")?;
    let out = args.path("out")?;
    let tmp_out = format!("{root}.import.json");
    child(
        &[
            "run",
            "--layout",
            layout,
            "--workload",
            wdir,
            "--dir",
            root,
            "--out",
            &tmp_out,
            "--stop-after",
            "settle",
        ],
        None,
    )?;
    let _ = std::fs::remove_file(&tmp_out);
    let step = |what: &str, crash: Option<&str>| -> Result<(bool, Option<Value>)> {
        child(
            &[
                "step",
                "--layout",
                layout,
                "--workload",
                wdir,
                "--dir",
                root,
                "--what",
                what,
                "--rev",
                "1",
            ],
            crash,
        )
    };
    let get = |v: Option<Value>| v.ok_or_else(|| anyhow!("a step printed no state"));
    let mut base = get(step("state", None)?.1)?;
    let mut points = Vec::new();
    for (what, list) in [
        ("ingest", ["ingest-mid", "ingest-before-publish"]),
        ("build", ["build-mid", "build-before-publish"]),
    ] {
        for point in list {
            let (ok, _) = step(what, Some(point))?;
            let disk_crashed = measure::total(&measure::disk(Path::new(root)));
            // What a reader sees while the step is unfinished: the store as the abort left it,
            // read before any recovery.
            let seen = get(step("state", None)?.1)?;
            let reads_same = seen["state"] == base["state"];
            let rec = get(step("recover", None)?.1)?;
            let same = rec["state"] == base["state"];
            eprintln!(
                "  {layout} {point}: aborted={} reads_before_recovery_same={reads_same} recovered_same_state={same} \
                 recover={}ms disk {:.1} → {:.1} MiB",
                !ok,
                rec["ms"],
                measure::mib(disk_crashed),
                measure::mib(rec["disk"].as_u64().unwrap_or(0)),
            );
            points.push(json!({
                "point": point,
                "aborted": !ok,
                "reads_before_recovery_same": reads_same,
                "state_restored": same,
                "disk_before": base["disk"],
                "disk_after_crash": disk_crashed,
                "disk_after_recovery": rec["disk"],
                "recover_ms": rec["ms"],
                "recover": rec["recover"],
            }));
        }
        // The step then completes normally and becomes the state the next points must keep.
        let done = get(step(what, None)?.1)?;
        points.push(
            json!({ "point": format!("{what}-uninterrupted"), "ms": done["ms"], "disk": done["disk"] }),
        );
        base = done;
    }
    let v = json!({ "layout": layout, "workload": Workload::load(Path::new(wdir))?.name, "crash_points": points });
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&out, serde_json::to_vec_pretty(&v)?)?;
    Ok(())
}
