//! The compile steps every layout shares, built from picket-rules' and picket-bundle's own
//! pieces so each layout writes the same bytes: one key's rules → its value, subsumption pruning,
//! the shard directory, hot bases, deltas, the pattern and rich segments, IP shards and the head.
//!
//! A layout decides only where rules come from and where the compiled set is kept between
//! builds; given the same feeds it must publish the same head id (checked by the driver).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use picket_bundle::Head;
use picket_bundle::compile::{CompileOptions, compile_rules};
use picket_bundle::hash::{KeyHash, bundle_hash_seed};
use picket_bundle::head::{IpShardRef, PATTERNS, PartKind, RICH, ShardRef};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::patterns::PatternInput;
use picket_bundle::rich::RichBuilder;
use picket_bundle::runs::{IpRuleInput, fold_runs};
use picket_bundle::shard_dir::{Histogram, ShardDir, plan};
use picket_bundle::value::Value;
use picket_bundle::writer::{DeltaTarget, HotBaseWriter, KeyChange, ip_base, key_delta, segments};
use picket_rules::badfilter::{BadfilterEffect, effective_rich, resolve};
use picket_rules::compile::{KeyValue, Part, covering_subs, is_subsumed};
use picket_rules::matcher::BundlePurpose;
use picket_rules::rule::Folded;
use picket_rules::{Flags, Kind, Rule};

/// One rule at a domain key with its place in bundle order (feed position, line, identity).
#[derive(Clone, Debug)]
pub struct KeyRow {
    pub pos: u32,
    pub line_no: u32,
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    pub key: String,
    pub value_json: String,
    pub rule: Rule,
}

impl KeyRow {
    fn order(&self) -> (u32, u32, u8, u8, &str, u16, &str) {
        (
            self.pos,
            self.line_no,
            self.rule_type,
            self.kind,
            self.key.as_str(),
            self.flags,
            self.value_json.as_str(),
        )
    }
}

/// Sorts rows into bundle order.
pub fn sort_bundle_order(rows: &mut [KeyRow]) {
    rows.sort_by(|a, b| a.order().cmp(&b.order()));
}

/// One domain key's merged value from its rules (bundles.md §2 "Every build applies", per key):
/// `$badfilter` among the key's rules, then folding into flags and rich rules. `None` when no
/// rule contributes.
pub fn compile_key(rows: &mut [KeyRow]) -> Option<KeyValue> {
    sort_bundle_order(rows);
    // `$badfilter` resolution only when the key has such a rule (it compares identities).
    let effects: Option<Vec<BadfilterEffect>> = rows.iter().any(|r| r.rule.is_badfilter()).then(|| {
        let owned: Vec<Rule> = rows.iter().map(|r| r.rule.clone()).collect();
        resolve(&owned)
    });
    let mut kv = KeyValue::default();
    let mut any = false;
    for (i, row) in rows.iter().enumerate() {
        let r = &row.rule;
        if r.kind.is_browser() {
            continue;
        }
        let effect = effects
            .as_ref()
            .and_then(|e| e.get(i).cloned())
            .unwrap_or(BadfilterEffect::Kept);
        let rich = if r.is_badfilter() {
            if !r.is_rewrite() {
                continue;
            }
            r.rich()
        } else {
            match effective_rich(r, &effect) {
                Some(x) => x,
                None => continue,
            }
        };
        if !matches!(r.key_kind(), Kind::Name | Kind::HostMapping | Kind::IpLiteral) {
            continue;
        }
        let folded = match rich {
            Some(rr) => Folded {
                key: String::new(),
                flags: Flags::HAS_RICH,
                rich: Some(rr),
            },
            None => Folded {
                key: String::new(),
                flags: r.flags.and(Flags::ALL_LEVELS),
                rich: None,
            },
        };
        kv.add(folded);
        any = true;
    }
    any.then_some(kv)
}

/// The key's stored value: flags, and a rich set when it has rich rules.
pub fn key_value(kv: &KeyValue, rich: &mut RichBuilder) -> Value {
    if kv.rich.is_empty() {
        Value::flags_only(kv.flags)
    } else {
        Value::new(kv.flags | Flags::HAS_RICH, rich.set(&kv.rich))
    }
}

/// True when `key` is strictly below `parent` in the name tree.
pub fn is_below(key: &str, parent: &str) -> bool {
    key.len() > parent.len() && key.as_bytes()[parent.len()] == b'.' && key.starts_with(parent)
}

/// Subsumption pruning over keys arriving in sorted order (bundles.md §2): a stack of the keys
/// whose descendants may still come. A sibling such as `com.a-b` sorts between `com.a` and
/// `com.a.b`, so an entry leaves the stack only once the stream is past its whole subtree.
#[derive(Default)]
pub struct Pruner {
    /// Each key with its kept flags (`None` when it was pruned: only kept keys cover).
    stack: Vec<(String, Option<Flags>)>,
    pub pruned: u64,
}

impl Pruner {
    /// Drops the stack entries whose subtree `key` is past.
    fn settle(&mut self, key: &str) {
        while let Some((top, _)) = self.stack.last() {
            // Past `top`'s subtree: beyond every `top.…`.
            let past = !is_below(key, top) && {
                let t = top.as_bytes();
                let k = key.as_bytes();
                // key >= top + "/" (the byte after '.')
                match k.get(..t.len()) {
                    Some(p) if p == t => k.get(t.len()).is_some_and(|b| *b > b'.'),
                    _ => k > t,
                }
            };
            if past {
                self.stack.pop();
            } else {
                break;
            }
        }
    }

    /// Offers the next key (with its merged flags); returns whether it is kept.
    pub fn admit(&mut self, key: &str, flags: Flags) -> bool {
        self.settle(key);
        let ancestors: Vec<(Flags, Part)> = self
            .stack
            .iter()
            .filter(|(t, _)| is_below(key, t))
            .filter_map(|(_, f)| f.map(|f| (f, Part::Hot)))
            .collect();
        let keep = !is_subsumed(flags, covering_subs(Part::Hot, &ancestors));
        if !keep {
            self.pruned += 1;
        }
        self.stack.push((key.to_string(), keep.then_some(flags)));
        keep
    }
}

/// The key pass of an incremental build (keys arrive in sorted order, only the changed ones and
/// the descendants of keys whose kept flags changed): an ancestor recomputed in this pass is read
/// from the stack, any other from the compiled set through `lookup`.
#[derive(Default)]
pub struct IncrPass {
    seen: Pruner,
    cache: std::collections::HashMap<String, Option<Flags>>,
    pub pruned: u64,
    pub recomputed: u64,
}

impl IncrPass {
    /// The key's new stored value from its rules (`None`: no rule contributes, or subsumed).
    pub fn compute(
        &mut self,
        key: &str,
        rows: &mut [KeyRow],
        rich: &mut RichBuilder,
        lookup: &mut dyn FnMut(&str) -> Result<Option<u64>>,
    ) -> Result<Option<u64>> {
        self.recomputed += 1;
        self.seen.settle(key);
        let kv = if picket_bundle::delta::valid_key(key.as_bytes()) {
            compile_key(rows)
        } else {
            None
        };
        let Some(kv) = kv else {
            self.seen.stack.push((key.to_string(), None));
            return Ok(None);
        };
        let mut ancestors: Vec<(Flags, Part)> = Vec::new();
        let mut s: &str = key;
        while let Some(i) = s.rfind('.') {
            s = &s[..i];
            let state = match self.seen.stack.iter().find(|(t, _)| t == s) {
                Some((_, f)) => *f,
                None => match self.cache.get(s) {
                    Some(f) => *f,
                    None => {
                        let f = lookup(s)?.map(|v| Value::from_stored(v).flags());
                        if self.cache.len() >= 65_536 {
                            self.cache.clear();
                        }
                        self.cache.insert(s.to_string(), f);
                        f
                    }
                },
            };
            if let Some(f) = state {
                ancestors.push((f, Part::Hot));
            }
        }
        if is_subsumed(kv.flags, covering_subs(Part::Hot, &ancestors)) {
            self.pruned += 1;
            self.seen.stack.push((key.to_string(), None));
            return Ok(None);
        }
        let v = key_value(&kv, rich);
        self.seen.stack.push((key.to_string(), Some(v.flags())));
        Ok(Some(v.0))
    }
}

/// True when a key's kept flags differ between two stored values: its descendants' subsumption
/// may change, so they are recomputed.
pub fn flags_changed(old: Option<u64>, new: Option<u64>) -> bool {
    old.map(|v| Value::from_stored(v).flags()) != new.map(|v| Value::from_stored(v).flags())
}

/// The fresh and full builds' key pass: every key in sorted order.
#[derive(Default)]
pub struct FullPass {
    pruner: Pruner,
    pub recomputed: u64,
}

impl FullPass {
    pub fn compute(&mut self, key: &str, rows: &mut [KeyRow], rich: &mut RichBuilder) -> Option<u64> {
        self.recomputed += 1;
        if !picket_bundle::delta::valid_key(key.as_bytes()) {
            return None;
        }
        let kv = compile_key(rows)?;
        self.pruner.admit(key, kv.flags).then(|| key_value(&kv, rich).0)
    }

    pub fn pruned(&self) -> u64 {
        self.pruner.pruned
    }
}

/// Content-addressed blob storage used by the shared compile steps (`blobs/<id>` in the
/// benchmark layouts, fanout `blobs/<b3[0:2]>/<id>` in `core`).
pub trait Blobs {
    fn put(&self, id: &str, bytes: &[u8]) -> Result<()>;
    fn get(&self, id: &str) -> Result<Vec<u8>>;
}

/// A content-addressed blob directory (`blobs/<id>`): a blob is written to a temporary name,
/// synced and renamed, as core's blob store does.
#[derive(Clone)]
pub struct BlobStore {
    dir: PathBuf,
}

impl Blobs for BlobStore {
    fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        BlobStore::put(self, id, bytes)
    }

    fn get(&self, id: &str) -> Result<Vec<u8>> {
        BlobStore::get(self, id)
    }
}

impl BlobStore {
    pub fn open(root: &Path) -> Result<BlobStore> {
        let dir = root.join("blobs");
        std::fs::create_dir_all(&dir)?;
        Ok(BlobStore { dir })
    }

    pub fn path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    pub fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        let p = self.path(id);
        if p.exists() {
            return Ok(());
        }
        let tmp = self.dir.join(format!("{id}.tmp"));
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_data()?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Vec<u8>> {
        std::fs::read(self.path(id)).with_context(|| format!("blob {id}"))
    }

    /// Removes every blob not in `keep` (and leftover temporaries). Returns bytes removed.
    pub fn retain(&self, keep: &std::collections::HashSet<String>) -> Result<u64> {
        let mut freed = 0;
        for e in std::fs::read_dir(&self.dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !keep.contains(&name) {
                freed += e.metadata().map(|m| m.len()).unwrap_or(0);
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok(freed)
    }
}

/// The directory for a fresh build's keys.
pub fn plan_dir(hist: &Histogram, max_shard_keys: u64) -> (ShardDir, u32) {
    let start = ShardDir::single(0);
    match plan(&start, hist, max_shard_keys, 1) {
        Ok(p) => (p.dir, p.next),
        Err(_) => (start, 1),
    }
}

/// Hot base writers for a set of shards; keys arrive in sorted order and go to their shard.
pub struct BaseWriters {
    bundle: String,
    seed: u64,
    dir: ShardDir,
    writers: BTreeMap<u32, HotBaseWriter>,
}

impl BaseWriters {
    /// Writers for `only` (every shard of `dir` when `None`).
    pub fn new(bundle: &str, dir: &ShardDir, only: Option<&[u32]>) -> BaseWriters {
        let seed = bundle_hash_seed(bundle);
        let writers = dir
            .entries()
            .iter()
            .filter(|e| only.is_none_or(|o| o.contains(&e.shard)))
            .map(|e| (e.shard, HotBaseWriter::new(bundle, e.shard, seed)))
            .collect();
        BaseWriters {
            bundle: bundle.to_string(),
            seed,
            dir: dir.clone(),
            writers,
        }
    }

    pub fn shard_of(&self, key: &str) -> u32 {
        self.dir.shard_of(KeyHash::of(self.seed, key.as_bytes()))
    }

    /// Adds a key to its shard's base when that shard is being written.
    pub fn insert(&mut self, key: &str, value: Value) -> Result<()> {
        let s = self.shard_of(key);
        if let Some(w) = self.writers.get_mut(&s) {
            w.insert(key.as_bytes(), value)
                .map_err(|e| anyhow!("{}: base insert {key:?}: {e}", self.bundle))?;
        }
        Ok(())
    }

    /// Finishes every base, stores its blobs and returns the shard references and blob ids.
    pub fn finish(self, blobs: &impl Blobs, ids: &mut Vec<String>) -> Result<Vec<ShardRef>> {
        let mut out = Vec::new();
        for (n, w) in self.writers {
            let base = w.finish().map_err(|e| anyhow!("base {n}: {e}"))?;
            blobs.put(&base.manifest.id, &base.manifest.bytes)?;
            ids.push(base.manifest.id.clone());
            for (_, f) in &base.files {
                blobs.put(&f.id, &f.bytes)?;
                ids.push(f.id.clone());
            }
            let cost = base.cost();
            out.push(ShardRef {
                shard: n,
                base: base.id().to_string(),
                seq: 0,
                checksum: base.checksum,
                deltas: Vec::new(),
                base_seq: 0,
                ram: cost.ram,
                scratch: cost.scratch,
            });
        }
        Ok(out)
    }
}

/// The parts of a head that come from rules other than domain keys.
pub struct Special {
    pub ip_shards: Vec<IpShardRef>,
    pub ip_runs: BTreeMap<IpShardId, Vec<Run>>,
    pub segments: BTreeMap<String, String>,
    pub segment_hints: BTreeMap<String, picket_bundle::head::Hint>,
    pub ip_pattern_classes: Vec<picket_bundle::head::IpPatternClass>,
    /// The head's `overrides`, `answers_digest` and `has_answers` (#153 §6.6) over the pattern
    /// and IP rules only: the bench measures storage layouts, and no layout reads the domain keys'
    /// exceptions back from them.
    pub overrides: Option<picket_bundle::overrides::OverridesRef>,
    pub answers_digest: String,
    pub has_answers: bool,
}

/// Compiles a bundle's pattern and IP rules (in bundle order) with picket-bundle's reference
/// compile, folds the IP rules into runs, and writes the IP shard bases and the two segments.
/// `rich` already holds the sets of the domain keys.
static SPECIAL_US: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Microseconds spent in [`special`] since the last call (the driver reports it per build
/// phase: that work is the same code on the same rules in every layout).
pub fn take_special_us() -> u64 {
    SPECIAL_US.swap(0, std::sync::atomic::Ordering::Relaxed)
}

pub fn special(
    rules: &[Rule],
    seed: u64,
    rich: &mut RichBuilder,
    blobs: &impl Blobs,
    ids: &mut Vec<String>,
) -> Result<Special> {
    let t = std::time::Instant::now();
    let out = special_parts(rules, seed, rich, blobs, ids);
    SPECIAL_US.fetch_add(
        t.elapsed().as_micros() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    out
}

fn special_parts(
    rules: &[Rule],
    seed: u64,
    rich: &mut RichBuilder,
    blobs: &impl Blobs,
    ids: &mut Vec<String>,
) -> Result<Special> {
    let c = compile_rules(rules, &CompileOptions::new(BundlePurpose::Block, None));
    let ip_inputs: Vec<IpRuleInput> = c.ip_rules.iter().map(|(_, r)| r.clone()).collect();
    let runs = fold_runs(&ip_inputs, rich);
    let mut ip_shards = Vec::new();
    for (id, rs) in &runs {
        let b = ip_base(*id, rs).map_err(|e| anyhow!("ip base: {e}"))?;
        blobs.put(&b.blob.id, &b.blob.bytes)?;
        ids.push(b.blob.id.clone());
        let cost = picket_bundle::alloc::ip_base_cost(&b.blob.bytes).map_err(|e| anyhow!("ip base: {e}"))?;
        ip_shards.push(IpShardRef {
            ip_shard: *id,
            base: b.blob.id.clone(),
            seq: 0,
            checksum: b.checksum,
            deltas: Vec::new(),
            base_seq: 0,
            ram: cost.ram,
            scratch: cost.scratch,
        });
    }
    let inputs: Vec<PatternInput> = c
        .patterns
        .iter()
        .map(|p| PatternInput {
            rich_set: p.spec.rich.as_ref().map(|r| rich.set(std::slice::from_ref(r))),
            spec: p.spec.clone(),
            admit: p.admit,
        })
        .collect();
    let seg = segments(&inputs, c.pattern_budget, rich).map_err(|e| anyhow!("segments: {e}"))?;
    blobs.put(&seg.patterns.id, &seg.patterns.bytes)?;
    blobs.put(&seg.rich.id, &seg.rich.bytes)?;
    ids.push(seg.patterns.id.clone());
    ids.push(seg.rich.id.clone());
    let ov = picket_bundle::overrides::overrides_of(
        BundlePurpose::Block,
        seed,
        rich,
        std::iter::empty(),
        &inputs,
        &runs,
    )
    .map_err(|e| anyhow!("overrides: {e}"))?;
    let overrides = match ov.file {
        Some((b, entry)) => {
            blobs.put(&b.id, &b.bytes)?;
            ids.push(b.id.clone());
            Some(entry)
        }
        None => None,
    };
    Ok(Special {
        overrides,
        answers_digest: ov.answers_digest,
        has_answers: ov.has_answers,
        ip_shards,
        ip_runs: runs,
        segments: [
            (PATTERNS.to_string(), seg.patterns.id.clone()),
            (RICH.to_string(), seg.rich.id.clone()),
        ]
        .into_iter()
        .collect(),
        segment_hints: picket_bundle::compile::segment_hints(&seg.patterns.bytes, &seg.rich.bytes)
            .map_err(|e| anyhow!("segment hints: {e}"))?,
        ip_pattern_classes: c.ip_pattern_classes.clone(),
    })
}

/// The head of a version whose every shard is a new base.
#[expect(
    clippy::too_many_arguments,
    reason = "the head's parts, each from its own step"
)]
pub fn base_head(
    bundle: &str,
    dir: &ShardDir,
    next_shard: u32,
    mut shards: Vec<ShardRef>,
    special: &Special,
    feed_runs: &BTreeMap<String, u64>,
    issued_at: &str,
    max_shard_keys: u64,
) -> Head {
    shards.sort_by_key(|s| s.shard);
    Head {
        bundle: bundle.to_string(),
        format: picket_bundle::FORMAT,
        hash_seed: bundle_hash_seed(bundle),
        shard_dir: dir.entries().to_vec(),
        shards,
        cold_shard_dir: Vec::new(),
        cold_shards: Vec::new(),
        ip_shards: special.ip_shards.clone(),
        segments: special.segments.clone(),
        segment_hints: special.segment_hints.clone(),
        ip_pattern_classes: special.ip_pattern_classes.clone(),
        feed_runs: feed_runs.clone(),
        issued_at: issued_at.to_string(),
        purpose: BundlePurpose::Block,
        max_shard_keys,
        next_shard,
        next_cold_shard: 0,
        overrides: special.overrides.clone(),
        answers_digest: special.answers_digest.clone(),
        has_answers: special.has_answers,
    }
}

/// The shard a key of `head` lives in.
pub fn head_shard_of(head: &Head, dir: &ShardDir, key: &str) -> u32 {
    dir.shard_of(KeyHash::of(head.hash_seed, key.as_bytes()))
}

/// One changed key of a shard.
pub fn key_change(key: &str, old: Option<u64>, new: Option<u64>) -> KeyChange {
    KeyChange {
        key: key.as_bytes().to_vec(),
        old: old.map(Value::from_stored),
        new: new.map(Value::from_stored),
    }
}

/// The head after an incremental build: a delta per changed shard on top of `prev` (its `ram` and
/// `scratch` hints recomputed with the chain), the special parts replaced. `next_shard` yields each changed shard's key changes in key order, one shard
/// at a time (a layout reads them from wherever it keeps the build's ops), so memory holds one
/// shard's changes.
pub fn delta_head(
    prev: &Head,
    next_shard: &mut dyn FnMut() -> Result<Option<(u32, Vec<KeyChange>)>>,
    special: &Special,
    feed_runs: &BTreeMap<String, u64>,
    issued_at: &str,
    blobs: &impl Blobs,
    ids: &mut Vec<String>,
) -> Result<Head> {
    let mut head = prev.clone();
    while let Some((shard, changes)) = next_shard()? {
        let Some(sr) = head.shards.iter_mut().find(|s| s.shard == shard) else {
            return Err(anyhow!("shard {shard} missing from the head"));
        };
        let t = DeltaTarget {
            bundle: &prev.bundle,
            base: &sr.base,
            seq: sr.seq + 1,
            prev: sr.checksum,
            created_at: issued_at,
        };
        let d = key_delta(&t, PartKind::Hot, shard, &changes)?;
        if d.ops == 0 {
            continue;
        }
        blobs.put(&d.blob.id, &d.blob.bytes)?;
        ids.push(d.blob.id.clone());
        sr.seq += 1;
        sr.checksum = d.header.new_checksum;
        sr.deltas.push(d.reference());
        // The shard's hints with its chain, as core writes them (#153 §5.1).
        let cost = picket_bundle::alloc::shard_cost(sr, &|id| blobs.get(id).ok())
            .map_err(|e| anyhow!("shard {shard} hints: {e}"))?;
        sr.ram = cost.ram;
        sr.scratch = cost.scratch;
    }
    head.ip_shards = special.ip_shards.clone();
    head.segments = special.segments.clone();
    head.segment_hints = special.segment_hints.clone();
    head.ip_pattern_classes = special.ip_pattern_classes.clone();
    head.overrides = special.overrides.clone();
    head.answers_digest = special.answers_digest.clone();
    head.has_answers = special.has_answers;
    head.feed_runs = feed_runs.clone();
    head.issued_at = issued_at.to_string();
    Ok(head)
}

/// Stores a head and returns its id.
pub fn put_head(head: &Head, blobs: &impl Blobs, ids: &mut Vec<String>) -> Result<String> {
    let (bytes, id) = head.to_blob();
    blobs.put(&id, &bytes)?;
    ids.push(id.clone());
    Ok(id)
}

/// Every blob a head names (bases with their files, deltas, IP bases, segments), for retention.
pub fn head_blobs(head: &Head, blobs: &impl Blobs) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for s in &head.shards {
        out.push(s.base.clone());
        let m = picket_bundle::Manifest::from_bytes(&blobs.get(&s.base)?)
            .map_err(|e| anyhow!("manifest: {e}"))?;
        for f in m.files.values() {
            out.push(f.blake3.clone());
        }
        for d in &s.deltas {
            out.push(d.blake3.clone());
        }
    }
    for s in &head.ip_shards {
        out.push(s.base.clone());
        for d in &s.deltas {
            out.push(d.blake3.clone());
        }
    }
    out.extend(head.segments.values().cloned());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruner_keeps_ancestors_across_hyphen_siblings() {
        let mut p = Pruner::default();
        let subs = Flags::B_SUBS;
        assert!(p.admit("com.a", subs));
        // `com.a-b` sorts between `com.a` and `com.a.b` and is no descendant of `com.a`.
        assert!(p.admit("com.a-b", subs));
        assert!(!p.admit("com.a-b.x", Flags::B_EXACT));
        assert!(!p.admit("com.a.b", subs));
        assert!(!p.admit("com.a.b.c", Flags::B_EXACT));
        assert!(p.admit("com.b", Flags::B_EXACT));
        // An exact parent doesn't cover its children.
        assert!(p.admit("com.b.c", Flags::B_EXACT));
        assert_eq!(p.pruned, 3);
    }
}
