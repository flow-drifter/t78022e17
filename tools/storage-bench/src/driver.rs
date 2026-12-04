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
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use picket_rules::formats::DomainsAs;
use picket_rules::name::reverse_dotted;
use serde_json::{Value, json};

use crate::measure::{self, Dist, Phase, TxnLog, dist};
use crate::model::{BuildMode, BundleSpec, parse_source};
use crate::store::{Browse, Store};
use crate::workload::{Workload, rev_path};
use crate::{Args, StoreMode};

struct Ctx {
    root: PathBuf,
    wdir: PathBuf,
    w: Workload,
    store: Box<dyn Store>,
    probe: PathBuf,
    txns: TxnLog,
    phases: Vec<Phase>,
    heads: BTreeMap<String, Vec<String>>,
    ingests: Vec<Value>,
    builds: Vec<Value>,
}

impl Ctx {
    fn open(layout: &str, root: &Path, wdir: &Path, mode: StoreMode) -> Result<Ctx> {
        let w = Workload::load(wdir)?;
        let store = crate::open_store(layout, root, mode)?;
        Ok(Ctx {
            root: root.to_path_buf(),
            wdir: wdir.to_path_buf(),
            probe: store.probe_db(),
            txns: store.txns(),
            w,
            store,
            phases: Vec::new(),
            heads: BTreeMap::new(),
            ingests: Vec::new(),
            builds: Vec::new(),
        })
    }

    /// Ingests revision `rev` of every feed that has one.
    fn ingest_rev(&mut self, rev: usize, name: &str) -> Result<()> {
        let feeds: Vec<_> = self
            .w
            .feeds
            .iter()
            .filter_map(|f| rev_path(&self.wdir, f, rev).map(|p| (f.spec.clone(), p)))
            .collect();
        let store = &mut self.store;
        let (outs, ph) = measure::phase(&self.root, Some(&self.probe), &self.txns, name, || {
            let mut outs = Vec::new();
            let mut slowest = (0u128, String::new());
            let (mut staged, mut added, mut removed) = (0u64, 0u64, 0u64);
            for (spec, path) in &feeds {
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
                outs.push(json!({ "feed": spec.id, "out": o }));
            }
            let detail = json!({
                "feeds": feeds.len(), "staged": staged, "added": added, "removed": removed,
                "slowest_feed": slowest.1, "slowest_ms": slowest.0 as u64,
            });
            Ok((outs, detail))
        })?;
        self.ingests.extend(outs);
        self.phases.push(ph);
        Ok(())
    }

    /// Builds the bundles a revision touched (all of them for `rev` 0).
    fn build_rev(&mut self, rev: usize, mode: BuildMode, name: &str) -> Result<()> {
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

    fn build(&mut self, bundles: &[BundleSpec], mode: BuildMode, name: &str) -> Result<()> {
        let store = &mut self.store;
        let (outs, ph) = measure::phase(&self.root, Some(&self.probe), &self.txns, name, || {
            let mut outs = Vec::new();
            let (mut keys, mut changed, mut recomputed) = (0u64, 0u64, 0u64);
            crate::compile::take_special_us();
            for b in bundles {
                let o = store.build(b, mode).with_context(|| format!("build {}", b.id))?;
                keys += o.keys;
                changed += o.changed;
                recomputed += o.recomputed;
                outs.push((b.id.clone(), o));
            }
            let special_ms = crate::compile::take_special_us() / 1000;
            let detail = json!({
                "bundles": bundles.len(), "keys": keys, "changed": changed, "recomputed": recomputed,
                "special_ms": special_ms,
            });
            Ok((outs, detail))
        })?;
        for (b, o) in outs {
            self.heads.entry(b.clone()).or_default().push(o.head_id.clone());
            self.builds.push(json!({ "bundle": b, "phase": name, "out": o }));
        }
        self.phases.push(ph);
        Ok(())
    }

    fn simple(&mut self, name: &str, f: impl FnOnce(&mut dyn Store) -> Result<Value>) -> Result<()> {
        let store = &mut self.store;
        let ((), ph) = measure::phase(&self.root, Some(&self.probe), &self.txns, name, || {
            Ok(((), f(store.as_mut())?))
        })?;
        self.phases.push(ph);
        Ok(())
    }

    fn digests(&mut self) -> Result<Value> {
        let mut out = serde_json::Map::new();
        for f in &self.w.feeds {
            out.insert(
                f.spec.id.clone(),
                serde_json::to_value(self.store.feed_digest(&f.spec.id)?)?,
            );
        }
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
            let (mut names, mut ips) = (Vec::new(), Vec::new());
            let (mut rows, mut unavailable) = (0u64, 0u64);
            for b in &bundles {
                let Some(heads) = ctx.heads.get(&b.id) else {
                    continue;
                };
                let head = if pick_first { heads.first() } else { heads.last() };
                let Some(head) = head.cloned() else { continue };
                for n in &q.names {
                    let a = timed(&mut names, || ctx.store.attribute_name(b, &head, n))?;
                    rows += a.rows.len() as u64;
                    unavailable += u64::from(!a.available);
                    let enc = serde_json::to_string(&a)?;
                    h.update(enc.as_bytes());
                    h_non_search.update(enc.as_bytes());
                }
                for ip in &q.ips {
                    let a = timed(&mut ips, || ctx.store.attribute_ip(b, &head, *ip))?;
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
        let mut after = 0u64;
        for _ in 0..10 {
            let rows = timed(&mut pages, || ctx.store.browse(f, Browse::After(after), 100))?;
            let enc = serde_json::to_string(&rows)?;
            h.update(enc.as_bytes());
            h_non_search.update(enc.as_bytes());
            match rows.last() {
                Some(r) => after = r.id,
                None => break,
            }
        }
        for term in &q.terms {
            let rows = timed(&mut searches, || ctx.store.browse(f, Browse::Search(term), 100))?;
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
        let n = timed(&mut exports, || ctx.store.export(f, &mut hw))?;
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

fn write_result(ctx: &mut Ctx, layout: &str, out: &Path, extra: Value) -> Result<()> {
    let stats = ctx.store.stats()?;
    let v = json!({
        "layout": layout,
        "workload": ctx.w.name,
        "workload_description": ctx.w.description,
        "source_bytes": ctx.w.source_bytes,
        "revisions": ctx.w.revisions,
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

pub fn run(args: &Args) -> Result<()> {
    let layout = args.get("layout")?.to_string();
    let wdir = args.path("workload")?;
    let root = args.path("dir")?;
    let out = args.path("out")?;
    let stop = args.opt("stop-after").map(str::to_string);
    let mut ctx = Ctx::open(&layout, &root, &wdir, StoreMode::Fresh)?;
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
    let stop_here = |name: &str| stop.as_deref() == Some(name);
    let revs = ctx.w.revisions.len();

    ctx.ingest_rev(0, "import")?;
    if !stop_here("import") {
        ctx.build_rev(0, BuildMode::Fresh, "build-fresh")?;
    }
    if !stop_here("import") && !stop_here("build-fresh") {
        ctx.simple("settle", |s| s.maintain())?;
        extra.insert("feeds_after_import".into(), ctx.digests()?);
    }
    if stop.is_none() {
        for rev in 1..=revs {
            ctx.ingest_rev(rev, &format!("update-{rev}"))?;
            ctx.build_rev(rev, BuildMode::Incremental, &format!("build-{rev}"))?;
        }
        extra.insert("feeds_final".into(), ctx.digests()?);
        let (lat, detail) = queries(&mut ctx)?;
        extra.insert("latency".into(), serde_json::to_value(&lat)?);
        extra.insert("queries".into(), detail);
        let first: Vec<BundleSpec> = ctx.w.bundles.iter().take(1).cloned().collect();
        ctx.build(&first, BuildMode::Full, "build-full")?;
        let bundles = ctx.w.bundles.clone();
        ctx.simple("retain", |s| s.retain(&bundles, 2))?;
        ctx.simple("maintain", |s| s.maintain())?;
        extra.insert("feeds_after_retention".into(), ctx.digests()?);
    }
    extra.insert("total_ms".into(), json!(total.elapsed().as_millis() as u64));
    write_result(&mut ctx, &layout, &out, Value::Object(extra))?;
    eprintln!(
        "{layout}: done in {:.1}s → {}",
        total.elapsed().as_secs_f64(),
        out.display()
    );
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
    let mut ctx = Ctx::open(&layout, &root, &wdir, mode)?;
    let t = Instant::now();
    let mut out = serde_json::Map::new();
    match what {
        "ingest" => ctx.ingest_rev(rev, "ingest")?,
        "build" => ctx.build_rev(rev, BuildMode::Incremental, "build")?,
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
