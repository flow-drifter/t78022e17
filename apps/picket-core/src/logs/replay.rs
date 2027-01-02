//! Replay of logged queries against feed entries as they stood (core.md §6, attribution steps 1–3),
//! shared by attribution, trial checks, retro-match and the tiering dry run.
//!
//! - **Published configs** ([`PublishedConfig`]): the profile and client definitions, tags
//!   included, from the record's config version (`versions.config`), never the current ones.
//! - **Versions** ([`VersionInfo`]): a bundle head → its `bundle_versions` row → the member feeds
//!   (as that version took them: `definition_json`) and each one's run. A row or a run that is
//!   gone makes the version [`Unavailable`]: replay never falls back to current entries.
//! - **Parts** ([`BundleAt`]): a domain key is replayed against its shard's head (both heads of a
//!   cold shard logged as `[previous, new]`), an address against its IP shard's head, patterns
//!   against their segment's head; rich rules come with the key or pattern that carries them
//!   (bundles.md §6).
//! - **Candidates** ([`Candidates`]): every rule of every member feed at those runs
//!   (`first_run ≤ run < removed_run`) that can match a value: the keys at each suffix of the
//!   name (whole wire labels, rules.md §3), the address's IP rules (an index probe per prefix
//!   length) and the IP-literal keys of its text, and the patterns whose shortcut and regex hit
//!   the text. Raw feed entries, so rules the compiler dropped (subsumed keys) are found too.
//! - **Caches** ([`ReplayCaches`]): published configs and versions (short-lived, so retention is
//!   seen), each feed run's pattern rows (weighed, [`PATTERN_ROW_BYTES`]), and the candidate LRU
//!   keyed by (the record's `versions`, value, qtype, profile, bundle), which holds candidate
//!   rules only: client conditions and response evidence are evaluated again for every event
//!   (weighed, [`CANDIDATE_BYTES`]). Every compiled pattern regex, whoever matches with it (feed
//!   runs' patterns, candidate matchers, retro-match), is in one cache under one budget
//!   ([`PatternBudget`], [`PATTERN_BUDGET`]: core.md §6 "compiled lazily, LRU-cached …, 32 MB
//!   cap"), least recently used dropped first, each eviction giving its bytes back. An entry that
//!   alone outweighs a cache's bound is never kept.
//! - **Pattern admission** ([`ReplayCaches::admission_cut`]): the patterns a version's compile
//!   left out past the pattern budget match nothing in replay either (bundles.md §2
//!   Determinism).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use picket_api::edge_config::{CoreNames, ForwardZone, Listener, LookupProviderConfig, Manifest, Profile};
use picket_api::logs::{BundleVersion, ColdShardVersion, Versions};
use picket_bundle::hash::KeyHash;
use picket_bundle::head::Head;
use picket_rules::adguard::{MatchTarget, URL_PREFIX, shortcut_present};
use picket_rules::admission::{Decision, is_limited};
use picket_rules::badfilter::cancels;
use picket_rules::compile::KeyValue;
use picket_rules::exclusion::is_local_exception;
use picket_rules::matcher::{PatternRegex, RegexProvider, is_pattern, pattern_places};
use picket_rules::order::MatchOrder;
use picket_rules::rule::{PatternForm, PatternSpec};
use picket_rules::{BundleMatcher, MatchResult, QueryCtx, Rule, RuleType};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::compiler::compile::{LeftOutRules, standing};
use crate::compiler::guard::Identity;
use crate::compiler::rewrite_order::RewriteOrders;
use crate::compiler::source::{
    LocalByFeed, MAX_LOCAL_EXCEPTIONS, OrderKey, Row, View, badfilter_effects, cuts, matcher_by_feed,
};
use crate::compiler::spec::{self, Member, Runs, Spec};
use crate::compiler::tier::is_public_suffix;
use crate::config::model::{BundlePurpose, Tier};
use crate::entries::{Entries, EntrySource, HEAD, Snapshot, Special};
use crate::logs::record::Rec;

/// The memory every compiled pattern regex replay holds may take (core.md §6: "compiled lazily,
/// LRU-cached per feed run, 32 MB cap"), whichever feed run or matcher uses it.
pub const PATTERN_BUDGET: usize = 32 * 1024 * 1024;
/// Patterns one feed run may hold in the cache; a feed run with more is matched without its
/// patterns and the attribution is marked incomplete (the compiler warns past 10k patterns,
/// bundles.md §2).
pub const MAX_PATTERNS_PER_RUN: usize = 100_000;
/// Candidate sets the LRU keeps, and the bytes they may take (rows and matchers, weighed).
pub const CANDIDATE_ENTRIES: usize = 8192;
pub const CANDIDATE_BYTES: usize = 64 * 1024 * 1024;
/// Feed runs whose pattern rows the cache keeps, and the bytes those rows may take (their
/// compiled regexes are in [`PATTERN_BUDGET`]).
pub const PATTERN_RUNS: usize = 4096;
pub const PATTERN_ROW_BYTES: usize = 64 * 1024 * 1024;
/// Versions whose feeds' own exceptions the cache keeps.
const LOCAL_ENTRIES: usize = 32;
/// Memory of the feeds' own exceptions kept, once for versions ([`ReplayCaches::local`]) and once
/// for feed runs ([`ReplayCaches::local_at`]).
const LOCAL_BYTES: usize = 128 * 1024 * 1024;
/// Memory of the versions' rewrite orders kept ([`ReplayCaches::rewrite_orders`]).
const REWRITE_ORDER_BYTES: usize = 16 * 1024 * 1024;
/// Published configs and versions kept; re-read after [`META_TTL`] so retention is seen.
const META_ENTRIES: usize = 512;
const META_TTL: Duration = Duration::from_secs(300);
/// Rules one value may gather in one bundle (README §2, Bounded).
pub const MAX_CANDIDATES: usize = 20_000;

/// A small LRU with weights: inserting past `cap` (entries) or `max_weight` evicts the least
/// recently used entries.
pub struct Lru<K, V> {
    map: HashMap<Arc<K>, (V, u64, usize)>,
    /// Each entry's key by its last use: the oldest comes first, found without a look at the others.
    order: BTreeMap<u64, Arc<K>>,
    tick: u64,
    cap: usize,
    max_weight: usize,
    weight: usize,
}

/// What an [`Lru`] entry takes beyond what its key and value hold on the heap: its places in the map and in
/// the order, and its key's own allocation.
const LRU_ENTRY_OVERHEAD: usize = 128;

impl<K: std::hash::Hash + Eq, V: Clone> Lru<K, V> {
    pub fn new(cap: usize, max_weight: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            cap: cap.max(1),
            max_weight,
            weight: 0,
        }
    }

    pub fn get(&mut self, k: &K) -> Option<V> {
        let e = self.map.get_mut(k)?;
        self.tick += 1;
        if let Some(key) = self.order.remove(&e.1) {
            self.order.insert(self.tick, key);
        }
        e.1 = self.tick;
        Some(e.0.clone())
    }

    /// Inserts `v` under `k`, evicting the least recently used entries until the cache is within
    /// both bounds. An entry heavier than `max_weight` on its own is refused (and an older value
    /// under `k` dropped): it never fits, and keeping it would hold the cache above its bound.
    /// Returns whether `v` is kept.
    pub fn insert(&mut self, k: K, v: V, weight: usize) -> bool {
        let k = match self.map.remove_entry(&k) {
            Some((key, old)) => {
                self.order.remove(&old.1);
                self.weight = self.weight.saturating_sub(old.2);
                key
            }
            None => Arc::new(k),
        };
        if weight > self.max_weight {
            return false;
        }
        self.tick += 1;
        self.order.insert(self.tick, k.clone());
        self.map.insert(k, (v, self.tick, weight));
        self.weight = self.weight.saturating_add(weight);
        // The new entry comes last, and fits on its own.
        while self.map.len() > self.cap || self.weight > self.max_weight {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some(e) = self.map.remove(&oldest) {
                self.weight = self.weight.saturating_sub(e.2);
            }
        }
        true
    }

    /// [`Self::insert`], but an entry heavier than `max_weight` on its own is kept too, alone: for
    /// values that would otherwise be built again for every use, and are bounded elsewhere.
    pub fn insert_any(&mut self, k: K, v: V, weight: usize) {
        self.insert(k, v, weight.min(self.max_weight));
    }

    /// The entries with their last use (larger is more recent), in no order.
    pub fn entries(&self) -> impl Iterator<Item = (&K, &V, u64)> {
        self.map.iter().map(|(k, e)| (&**k, &e.0, e.1))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// The summed weight of the entries held.
    pub fn weight(&self) -> usize {
        self.weight
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.weight = 0;
    }
}

// Published configs ---------------------------------------------------------------------------

/// The parts of a published `EdgeConfig` replay reads (core.md §6 "Published configs", #153 §4).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedConfig {
    /// The full config id.
    #[serde(skip)]
    pub id: String,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub core: CoreNames,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub forward_zones: BTreeMap<String, ForwardZone>,
    #[serde(default)]
    pub lookup_providers: BTreeMap<String, LookupProviderConfig>,
    /// Bundle heads when populated from a manifest (or a legacy config carrying targets).
    #[serde(default)]
    pub bundles: BTreeMap<String, String>,
    /// Verdict-set heads when populated from a manifest.
    #[serde(default)]
    pub verdict_sets: BTreeMap<String, String>,
    #[serde(default)]
    pub cache: Option<PublishedCache>,
    #[serde(default)]
    pub unifi: PublishedUnifi,
}

/// The UniFi part of a published config.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedUnifi {
    #[serde(default)]
    pub controller: Option<PublishedController>,
}

/// The controller of a published config: only its generation matters to replay.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedController {
    #[serde(default)]
    pub generation: String,
}

impl PublishedUnifi {
    /// The generation of the edge's controller, once it is connected.
    pub fn generation(&self) -> Option<&str> {
        self.controller.as_ref().map(|c| c.generation.as_str())
    }
}

/// One published edge revision: its manifest id, config, bundle heads and verdict-set heads
/// (#153 §4).
#[derive(Clone, Debug)]
pub struct PublishedRevision {
    pub object_id: String,
    pub config: PublishedConfig,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct PublishedCache {
    #[serde(default)]
    pub stale_ttl_s: u32,
}

/// The published config `short` (the record's `versions.config`) of `edge`.
pub fn load_config(c: &Connection, edge: &str, short: &str) -> Result<Option<PublishedConfig>> {
    load_config_inner(c, edge, short, false)
}

/// Loads a published config for `edge`. When `strict` is true, unreadable JSON returns `Ok(None)`
/// instead of substituting [`PublishedConfig::default`] (used by [`load_revision`] so transition
/// replay marks unreadable configs unavailable).
fn load_config_inner(
    c: &Connection,
    edge: &str,
    short: &str,
    strict: bool,
) -> Result<Option<PublishedConfig>> {
    if short.is_empty() || short.len() > 64 || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let short = short.to_ascii_lowercase();
    let row: Option<(String, String)> = c
        .query_row(
            "SELECT config_id, body_json FROM edge_configs
             WHERE config_id >= ?1 AND config_id < ?1 || 'g' AND edge_id = ?2 ORDER BY published_at DESC LIMIT 1",
            params![short, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, body)) = row else { return Ok(None) };
    let mut cfg: PublishedConfig = match serde_json::from_str(&body) {
        Ok(cfg) => cfg,
        Err(_) if strict => return Ok(None),
        Err(_) => PublishedConfig::default(),
    };
    cfg.id = id;
    Ok(Some(cfg))
}

/// Loads a published revision (manifest id or hex prefix → manifest + referenced config) for
/// `edge` (#153 §4).
pub fn load_revision(c: &Connection, edge: &str, object_id: &str) -> Result<Option<PublishedRevision>> {
    if object_id.is_empty() || object_id.len() > 64 || !object_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let key = object_id.to_ascii_lowercase();
    let row: Option<(String, String)> = c
        .query_row(
            "SELECT manifest_id, body_json FROM edge_manifests
             WHERE manifest_id >= ?1 AND manifest_id < ?1 || 'g' AND edge_id = ?2
             ORDER BY pub_seq DESC LIMIT 1",
            params![key, edge],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((manifest_id, body)) = row else {
        return Ok(None);
    };
    let manifest: Manifest = match serde_json::from_str(&body) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    let Some(mut config) = load_config_inner(c, edge, &manifest.config, true)? else {
        return Ok(None);
    };
    config.bundles = manifest.bundles;
    config.verdict_sets = manifest.verdict_sets;
    Ok(Some(PublishedRevision {
        object_id: manifest_id,
        config,
    }))
}

// Versions -------------------------------------------------------------------------------------

/// Why a version can't be replayed (core.md §6 step 1: store `unavailable`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unavailable {
    pub bundle: String,
    pub head: String,
    pub reason: String,
}

/// One bundle version as replay reads it.
#[derive(Debug)]
pub struct VersionInfo {
    pub bundle: String,
    /// The full head id.
    pub head_id: String,
    pub head: Head,
    pub spec: Spec,
    pub runs: Runs,
    /// Each member feed's format as the run this version read it at was ingested with (#188: the
    /// rules' source context, never today's definition). A run that recorded none has no entry:
    /// its matches show no format.
    pub formats: BTreeMap<String, String>,
}

/// A bundle as a build would read it now, for [`ReplayCaches::leaves_out`].
pub struct BundleNow {
    spec: Spec,
    now: Snapshot,
    /// [`ReplayCaches::admission_cut`], once asked for. Kept here, as the cache may not hold those of many bundles.
    cut: Option<CachedCut>,
}

impl BundleNow {
    pub fn new(entries: &Entries, spec: Spec) -> BundleNow {
        BundleNow {
            now: spec::snapshot(entries, &spec),
            spec,
            cut: None,
        }
    }
}

/// The stored form of a version's definition (`bundle_versions.definition_json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDefinition {
    pub purpose: String,
    pub members: Vec<StoredMember>,
    /// The feeds of its ignore bundle. Versions of releases before 1.0.6 have none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignores: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMember {
    pub feed: String,
    pub types: Vec<String>,
    pub tier: String,
    /// It comes from a provider, so that its rules can be ignored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imported: bool,
}

/// The `definition_json` the compiler stores with each version.
pub fn definition_json(spec: &Spec) -> String {
    let d = StoredDefinition {
        purpose: spec.purpose.as_str().to_string(),
        members: spec
            .members
            .iter()
            .map(|m| StoredMember {
                feed: m.feed.clone(),
                types: m.types.iter().map(|t| t.as_str().to_string()).collect(),
                tier: m.tier.as_str().to_string(),
                imported: m.downloaded,
            })
            .collect(),
        ignores: spec.ignores.clone(),
    };
    serde_json::to_string(&d).unwrap_or_else(|_| "{}".into())
}

fn action_of(s: &str) -> BundlePurpose {
    match s {
        "allow" => BundlePurpose::Allow,
        "lookup_scope" => BundlePurpose::LookupScope,
        "reference" => BundlePurpose::Reference,
        "ids" => BundlePurpose::Ids,
        "ignore" => BundlePurpose::Ignore,
        _ => BundlePurpose::Block,
    }
}

fn tier_of(s: &str) -> Tier {
    match s {
        "cold" => Tier::Cold,
        "auto" => Tier::Auto,
        _ => Tier::Hot,
    }
}

/// The format a run's ingest parameters (`feed_runs.params_json`) name: of an applied run, the
/// format its rows were read in.
fn run_format(params_json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(params_json)
        .ok()?
        .get("format")?
        .as_str()
        .map(str::to_string)
}

/// The spec a version was built from: its stored definition. `None` when that doesn't parse.
fn version_spec(bundle: &str, def_json: &str, def_hash: &str) -> Option<Spec> {
    let d: StoredDefinition = serde_json::from_str(def_json).ok()?;
    let members = d
        .members
        .iter()
        .enumerate()
        .map(|(i, m)| Member {
            feed: m.feed.clone(),
            position: u32::try_from(i).unwrap_or(u32::MAX),
            types: m.types.iter().filter_map(|t| RuleType::parse(t)).collect(),
            tier: tier_of(&m.tier),
            downloaded: m.imported,
        })
        .collect();
    Some(Spec {
        id: bundle.to_string(),
        purpose: action_of(&d.purpose),
        members,
        ignores: d.ignores,
        max_shard_keys: 0,
        hot_max_mib: None,
        pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
        def_hash: def_hash.to_string(),
    })
}

/// Why a member feed of `v` can no longer be read at the version's run, if one can't. Its
/// `feed_runs` row may still be there: a rebuild of the feed's store ends what older runs held.
fn unreadable(entries: &Entries, v: &VersionInfo) -> Option<Unavailable> {
    let compiled = v
        .spec
        .members
        .iter()
        .filter(|m| !v.spec.compiled_types(m).is_empty());
    let (feed, run) = compiled
        .map(|m| &m.feed)
        .chain(&v.spec.ignores)
        .map(|f| (f.as_str(), v.runs.get(f).copied().unwrap_or(0)))
        .find(|m| !entries.readable(*m))?;
    Some(Unavailable {
        bundle: v.bundle.clone(),
        head: v.head_id.clone(),
        reason: format!("feed {feed} can no longer be read at run {run}"),
    })
}

/// The version of `bundle` whose head id starts with `short` (logs show 16 hex characters).
pub fn load_version(
    c: &Connection,
    entries: &Entries,
    bundle: &str,
    short: &str,
) -> Result<Result<VersionInfo, Unavailable>> {
    let unavailable = |reason: &str| Unavailable {
        bundle: bundle.to_string(),
        head: short.to_string(),
        reason: reason.to_string(),
    };
    if short.is_empty() || short.len() > 64 || !short.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Err(unavailable("not a head id")));
    }
    let short_l = short.to_ascii_lowercase();
    let row: Option<(String, String, String, String, String, u32)> = c
        .query_row(
            "SELECT head_id, heads_json, feed_runs_json, definition_hash, definition_json, compiler
             FROM bundle_versions
             WHERE bundle_id = ?1 AND head_id >= ?2 AND head_id < ?2 || 'g' LIMIT 1",
            params![bundle, short_l],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((head_id, head_json, runs_json, def_hash, def_json, compiler)) = row else {
        return Ok(Err(unavailable("the bundle version is gone")));
    };
    if compiler != spec::COMPILER_VERSION {
        return Ok(Err(unavailable(
            "another compiler version read the bundle's rules",
        )));
    }
    let Ok(head) = Head::from_bytes(head_json.as_bytes()) else {
        return Ok(Err(unavailable("the version's head doesn't parse")));
    };
    let runs = spec::parse_runs(&runs_json);
    let mut recorded = c.prepare_cached("SELECT 1 FROM feed_runs WHERE id = ?1")?;
    // The rows open at a recorded run were read by the newest applied run at or before it: the
    // run itself, or the run an expiry sweep followed. A sweep's own parameters are the
    // definition at the sweep, which a `format` edit waiting for its re-ingest has already
    // changed. Run ids follow the order runs changed a feed's entries.
    let mut accepted = c.prepare_cached(
        "SELECT params_json FROM feed_runs
         WHERE feed_id = (SELECT feed_id FROM feed_runs WHERE id = ?1) AND id <= ?1 AND status = 'accepted'
         ORDER BY id DESC LIMIT 1",
    )?;
    let mut formats = BTreeMap::new();
    for (feed, run) in &runs {
        if *run <= 0 {
            continue;
        }
        if !recorded.exists([run])? {
            return Ok(Err(unavailable(&format!("feed {feed}'s run {run} is gone"))));
        }
        let params = accepted
            .query_row([run], |r| r.get::<_, Option<String>>(0))
            .optional()?
            .flatten();
        if let Some(f) = params.as_deref().and_then(run_format) {
            formats.insert(feed.clone(), f);
        }
    }
    let Some(mut spec) = version_spec(bundle, &def_json, &def_hash) else {
        return Ok(Err(unavailable("the version's definition doesn't parse")));
    };
    spec.pattern_budget = head.pattern_budget;
    let v = VersionInfo {
        bundle: bundle.to_string(),
        head_id,
        head,
        spec,
        runs,
        formats,
    };
    Ok(match unreadable(entries, &v) {
        Some(u) => Err(u),
        None => Ok(v),
    })
}

// Caches ---------------------------------------------------------------------------------------

type Meta<T> = (Instant, T);

/// A published config, if core still has it.
pub type Config = Option<Arc<PublishedConfig>>;

/// A version, or why it can't be replayed.
pub type Version = Arc<Result<VersionInfo, Unavailable>>;

/// One feed run's patterns (rows read once; their regexes live in the shared [`PatternBudget`]).
pub struct FeedPatterns {
    rows: Vec<(Row, PatternSpec)>,
    /// The rows' approximate heap bytes (the patterns LRU's weight).
    bytes: usize,
    /// Too many patterns: matched without them.
    pub over_cap: bool,
    /// The `$badfilter` rules that target a pattern.
    badfilters: Vec<Row>,
}

impl FeedPatterns {
    /// The rows whose pattern matches the text form `text` (rules.md §3).
    pub fn matching(&self, text: &str, budget: &PatternBudget) -> Vec<Row> {
        self.rows
            .iter()
            .filter(|(_, p)| budget.pattern_hits(p, text))
            .map(|(row, _)| row.clone())
            .collect()
    }
}

/// True when the reference matcher's pattern admission decides `rule`'s pattern `p` (picket-rules'
/// `pattern_entry`, and a pattern that doesn't match nothing): the patterns a compile can leave out.
fn admission_costed(purpose: picket_rules::BundlePurpose, rule: &Rule, p: &PatternSpec) -> bool {
    is_pattern(purpose, false, rule) && p.takes_place()
}

/// The costed patterns a version's compile left out ([`ReplayCaches::admission_cut`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionCut {
    /// Where the pattern budget ran out, in admission order: whether among the exceptions (every other
    /// pattern is left out too), and the pattern there (its member's position).
    at: Option<(bool, OrderKey)>,
    /// The patterns past the cut that are kept, those for every name and those that repeat one before it
    /// ([`pattern_places`]): each one's member position and entry id.
    kept: HashSet<(u32, i64)>,
    /// The patterns past a limit on what a lookup runs ([`picket_rules::admission`]), as in `kept`.
    past_limits: HashSet<(u32, i64)>,
}

impl AdmissionCut {
    /// True when the compile left out `row`, a costed pattern.
    pub fn drops(&self, row: &Row) -> bool {
        let id = (row.order.position, row.entry_id);
        self.past_limits.contains(&id) || self.is_past(row) && !self.kept.contains(&id)
    }

    fn is_past(&self, row: &Row) -> bool {
        let Some((exceptions, at)) = &self.at else {
            return false;
        };
        match (*exceptions, row.rule.is_exception()) {
            (true, true) | (false, false) => row.order >= *at,
            (true, false) => true,
            (false, true) => false,
        }
    }
}

/// Bytes a stored row takes on the heap, approximately: its strings, and its rule's spec about
/// twice its stored JSON (README §2 Bounded: the caches are weighed by what they hold).
pub fn row_bytes(r: &Row) -> usize {
    std::mem::size_of::<Row>()
        .saturating_add(r.order.key.len())
        .saturating_add(r.order.value_json.len().saturating_mul(3))
        .saturating_add(r.feed.len())
        .saturating_add(r.first_seen_at.len())
        .saturating_add(r.rule.key.len())
        .saturating_add(32)
}

fn pattern_spec_bytes(p: &PatternSpec) -> usize {
    std::mem::size_of::<PatternSpec>()
        .saturating_add(p.source.len())
        .saturating_add(match &p.form {
            PatternForm::Text(t) => t.heap_usage(),
            PatternForm::Regex(regex) => regex.len(),
            PatternForm::All | PatternForm::Nothing => 0,
        })
        .saturating_add(p.shortcut.as_ref().map_or(0, String::len))
}

/// The share of the pattern budget (1/n) that holds the regexes' search caches grown past their
/// fresh size, as picket-rules' reference matcher splits its own budget: the rest holds the
/// regexes with fresh caches.
const GROWTH_SHARE: usize = 4;
/// The most the remembered admissions of bundle versions take: over ten with every pattern a repeat.
const ADMISSION_BYTES: usize = 32 * 1024 * 1024;
/// Pattern sources whose resident cost is remembered for the admission of bundle versions
/// ([`ReplayCaches::admission_cut`]); each entry is a source and a number.
const COST_ENTRIES: usize = 1 << 18;
const COST_BYTES: usize = 32 * 1024 * 1024;

/// The compiled pattern regexes of everything replay matches, under one budget (core.md §6:
/// "compiled lazily, LRU-cached …, 32 MB cap"): one entry per regex source, shared by every feed
/// run's patterns, every candidate set's matcher ([`picket_rules::matcher::RegexProvider`]: a candidate
/// matcher compiles nothing of its own) and retro-match ([`ReplayCaches::pattern_hits`]).
///
/// The budget is split as the reference matcher splits its own: three quarters hold the regexes,
/// each charged what it holds when kept ([`PatternRegex::resident_cost`]: its heap and a fresh
/// search cache, plus its key), least recently used dropped first when a new one doesn't fit, an
/// evicted or cleared entry's charge given back with it; the last quarter is one pool for the
/// search caches' growth past their fresh size, measured after each search: past the pool, the
/// least recently used grown caches are reset (their regexes stay). A regex costing more than the
/// regexes' share on its own is built for the one use and not kept. A regex that doesn't build
/// matches nothing.
pub struct PatternBudget {
    cache: Mutex<Lru<String, Option<Arc<PatternRegex>>>>,
    max: usize,
    /// The search caches' growth past their fresh size, as last summed (approximate between
    /// trims, exact after one).
    growth: std::sync::atomic::AtomicUsize,
    #[cfg(feature = "testkit")]
    builds: std::sync::atomic::AtomicU64,
}

impl PatternBudget {
    pub fn new(max: usize) -> Self {
        Self {
            cache: Mutex::new(Lru::new(1 << 20, Self::resident_limit(max))),
            max,
            growth: Default::default(),
            #[cfg(feature = "testkit")]
            builds: Default::default(),
        }
    }

    /// The share of `max` that holds regexes with fresh caches.
    fn resident_limit(max: usize) -> usize {
        max.saturating_sub(max / GROWTH_SHARE)
    }

    /// The pool for search caches grown past their fresh size.
    fn growth_pool(&self) -> usize {
        self.max / GROWTH_SHARE
    }

    /// The regex built from `source`, from the cache or built now (and kept when it fits).
    fn regex(&self, source: &str) -> Option<Arc<PatternRegex>> {
        if let Ok(mut c) = self.cache.lock()
            && let Some(r) = c.get(&source.to_string())
        {
            return r;
        }
        let built = PatternRegex::build(source).map(Arc::new);
        #[cfg(feature = "testkit")]
        self.builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cost = built
            .as_ref()
            .map_or(0, |r| r.resident_cost())
            .saturating_add(source.len())
            .saturating_add(LRU_ENTRY_OVERHEAD);
        if let Ok(mut c) = self.cache.lock() {
            c.insert(source.to_string(), built.clone(), cost);
        }
        built
    }

    /// The resident cost of the regex `source` builds ([`picket_rules::matcher::regex_source_cost`]),
    /// from the cache when it holds it; `None` when it doesn't build.
    fn resident_cost(&self, source: &str) -> Option<usize> {
        if let Ok(mut c) = self.cache.lock()
            && let Some(r) = c.get(&source.to_string())
        {
            return r.map(|r| r.resident_cost());
        }
        picket_rules::matcher::regex_source_cost(source)
    }

    /// Searches `hay` with the regex built from `source`, then charges its cache's growth to
    /// the pool, resetting the least recently used grown caches when the pool is full.
    fn search(&self, source: &str, hay: &str) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(r) = self.regex(source) else {
            return false;
        };
        let before = r.growth();
        let hit = r.is_match(hay);
        let after = r.growth();
        if after > before {
            let total = self
                .growth
                .fetch_add(after - before, Relaxed)
                .saturating_add(after - before);
            if total > self.growth_pool() {
                self.trim();
            }
        } else if before > after {
            let d = before - after;
            self.growth.update(Relaxed, Relaxed, |g| g.saturating_sub(d));
        }
        hit
    }

    /// Resets the least recently used grown caches until the kept regexes' growth fits the pool;
    /// the sum is taken again from the entries, so growth of evicted regexes stops counting.
    fn trim(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let Ok(c) = self.cache.lock() else { return };
        let mut grown: Vec<(u64, Arc<PatternRegex>)> = c
            .entries()
            .filter_map(|(_, v, t)| v.as_ref().filter(|r| r.growth() > 0).map(|r| (t, r.clone())))
            .collect();
        let mut total: usize = grown.iter().map(|(_, r)| r.growth()).sum();
        grown.sort_unstable_by_key(|(t, _)| *t);
        for (_, r) in grown {
            if total <= self.growth_pool() {
                break;
            }
            total = total.saturating_sub(r.reset_cache());
        }
        self.growth.store(total, Relaxed);
    }

    /// True when pattern `p` matches the text form `text` (rules.md §3): its shortcut is present
    /// and its text or regex matches the text (or, for an `HttpHost` pattern, `"http://"` + text); a
    /// pattern whose regex doesn't build matches nothing.
    pub fn pattern_hits(&self, p: &PatternSpec, text: &str) -> bool {
        if !shortcut_present(p.shortcut.as_deref(), text) {
            return false;
        }
        let hay = match p.target {
            MatchTarget::Host => Cow::Borrowed(text),
            MatchTarget::HttpHost => Cow::Owned(format!("{URL_PREFIX}{text}")),
        };
        match &p.form {
            PatternForm::Text(t) => t.is_match(hay.as_bytes()),
            PatternForm::Regex(source) => self.is_match(source, &hay),
            PatternForm::All => true,
            PatternForm::Nothing => false,
        }
    }

    /// Bytes charged now: the kept regexes with fresh caches and their caches' growth (at most
    /// the budget once trimmed).
    pub fn used(&self) -> usize {
        let resident = self.cache.lock().map(|c| c.weight()).unwrap_or(0);
        resident.saturating_add(
            self.growth
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(self.growth_pool()),
        )
    }

    /// Regexes kept now.
    pub fn len(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Regexes built so far (a rebuild after an eviction counts again).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn builds(&self) -> u64 {
        self.builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The budget in bytes.
    pub fn max(&self) -> usize {
        self.max
    }

    /// Drops every regex, giving back their charge.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn clear(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
        self.growth.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

impl RegexProvider for PatternBudget {
    fn is_match(&self, source: &str, haystack: &str) -> bool {
        self.search(source, haystack)
    }
}

/// A candidate set: the rules of one bundle that can match one value, with their matcher.
pub struct Candidates {
    pub rows: Vec<Row>,
    /// Each row's feed format, as the version it was read from had it ([`VersionInfo::formats`]).
    pub formats: Vec<Option<String>>,
    pub matcher: BundleMatcher,
    /// Some rules couldn't be read or were cut by a cap (a feed run with too many patterns, more
    /// than [`MAX_CANDIDATES`] rules for the value, more parts than replay reads), or the version's
    /// order of two rewrites for the value couldn't: the result may be wrong, so the attribution is
    /// `incomplete` and skips the self-check.
    pub partial: bool,
    /// The rows (indices) the version's compile left out, which match nothing: past the pattern budget
    /// ([`ReplayCaches::admission_cut`]) or one of its limits ([`ReplayCaches::past_limits`]).
    pub left_out: Vec<usize>,
    /// The blocks (indices) that carry only part of their feed's exceptions ([`cuts`]).
    pub cuts: HashMap<usize, String>,
    /// The rewrites' orders in the version they were read at, where which one answers turns on it.
    pub orders: HashMap<usize, MatchOrder>,
    /// Which of `heads` each row was read at.
    pub versions: Vec<usize>,
    /// The heads of the versions the rows come from, for a bundle whose feeds keep their
    /// exceptions to themselves. Another bundle's rows are all of version 0, and this is empty.
    pub heads: Vec<String>,
}

impl Candidates {
    /// These candidates without the rows `drop` picks, matched by a matcher of their own (not
    /// cached): the edge view of a bundle whose cold part the edge couldn't read (#187,
    /// `logs::attribution`). The patterns the compile left out stay left out.
    pub fn without(
        &self,
        caches: &ReplayCaches,
        purpose: BundlePurpose,
        drop: impl Fn(&Row) -> bool,
    ) -> Candidates {
        let mut rows = Vec::new();
        let mut formats = Vec::new();
        let mut left_out = Vec::new();
        let mut cuts = HashMap::new();
        let mut orders = HashMap::new();
        let mut versions = Vec::new();
        for (i, r) in self.rows.iter().enumerate() {
            if drop(r) {
                continue;
            }
            if self.left_out.contains(&i) {
                left_out.push(rows.len());
            }
            if let Some(cut) = self.cuts.get(&i) {
                cuts.insert(rows.len(), cut.clone());
            }
            if let Some(order) = self.orders.get(&i) {
                orders.insert(rows.len(), *order);
            }
            rows.push(r.clone());
            formats.push(self.formats.get(i).cloned().flatten());
            versions.push(self.versions.get(i).copied().unwrap_or(0));
        }
        let matcher = caches
            .matcher(purpose, &rows, &versions)
            .with_rules_left_out(left_out.iter().copied())
            .with_cuts(cuts.clone());
        let matcher = if orders.is_empty() {
            matcher
        } else {
            matcher.with_rewrite_orders(&orders)
        };
        Candidates {
            rows,
            formats,
            matcher,
            partial: self.partial,
            left_out,
            cuts,
            orders,
            versions,
            heads: self.heads.clone(),
        }
    }

    /// Its rows plus the matcher's copies of their rules and its indexes (about the rows again).
    fn weight(&self) -> usize {
        self.rows
            .iter()
            .map(row_bytes)
            .sum::<usize>()
            .saturating_mul(2)
            .saturating_add(1024)
    }
}

/// The candidate LRU's key (core.md §6): the record's versions, the value, qtype, profile and
/// bundle.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CandKey {
    pub versions: String,
    pub value: Value,
    pub qtype: u16,
    pub profile: String,
    pub bundle: String,
    /// The bundle's retained version in union mode ([`BundleAt::retained`]), not its parts.
    pub retained: bool,
}

impl CandKey {
    /// Approximate bytes the key takes in the candidate LRU, charged alongside
    /// [`Candidates::weight`].
    fn weight(&self) -> usize {
        std::mem::size_of::<CandKey>()
            .saturating_add(self.versions.len())
            .saturating_add(self.profile.len())
            .saturating_add(self.bundle.len())
            .saturating_add(self.value.heap_bytes())
    }
}

/// The patterns a version's compile left out; `None`: none.
type CachedCut = Option<Arc<AdmissionCut>>;

/// A version's exceptions by feed; `None`: its feeds act as one list.
type CachedLocal = Option<Arc<LocalByFeed>>;

/// A feed, its run and the rule types taken of it.
type RunKey = (String, i64, Vec<RuleType>);

/// Replay's caches, shared by every analysis batch, with the entry store its rules come from.
pub struct ReplayCaches {
    /// The feed entries replay and retro-match read.
    pub entries: Entries,
    configs: Mutex<Lru<(String, String), Meta<Config>>>,
    versions: Mutex<Lru<(String, String), Meta<Version>>>,
    patterns: Mutex<Lru<(String, i64, u8), Arc<FeedPatterns>>>,
    /// Every compiled pattern regex (one budget, [`PatternBudget`]).
    pub budget: Arc<PatternBudget>,
    candidates: Mutex<Lru<CandKey, Arc<Candidates>>>,
    /// Per pattern version (bundle, head), the first pattern its compile left out
    /// ([`ReplayCaches::admission_cut`]).
    admissions: Mutex<Lru<(String, String), CachedCut>>,
    /// Per version (bundle, head), each feed's own exceptions ([`ReplayCaches::local`]).
    locals: Mutex<Lru<(String, String), CachedLocal>>,
    /// Per feed, run and rule types, the feed's own exceptions ([`ReplayCaches::local_at`]).
    run_locals: Mutex<Lru<RunKey, Arc<LocalByFeed>>>,
    /// Per version (bundle, head), the rules its limits on entities and conditions leave out
    /// ([`ReplayCaches::past_limits`]).
    limits: Mutex<Lru<(String, String), Arc<LeftOutRules>>>,
    /// Per version (bundle, head), its rewrites' stored orders ([`ReplayCaches::rewrite_orders`]).
    orders: Mutex<Lru<(String, String), Arc<RewriteOrders>>>,
    /// Each regex's resident cost ([`picket_rules::matcher::regex_source_cost`]; `None`: it
    /// doesn't build), for the admissions.
    costs: Mutex<Lru<String, Option<usize>>>,
    #[cfg(feature = "testkit")]
    hits: std::sync::atomic::AtomicU64,
    #[cfg(feature = "testkit")]
    misses: std::sync::atomic::AtomicU64,
}

impl Default for ReplayCaches {
    fn default() -> Self {
        Self::with_budget(PATTERN_BUDGET)
    }
}

impl ReplayCaches {
    /// Caches for replay over `entries`.
    pub fn new(entries: Entries) -> Self {
        Self {
            entries,
            ..Self::default()
        }
    }

    pub fn with_budget(budget: usize) -> Self {
        Self {
            entries: Entries::default(),
            configs: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            versions: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            patterns: Mutex::new(Lru::new(PATTERN_RUNS, PATTERN_ROW_BYTES)),
            budget: Arc::new(PatternBudget::new(budget)),
            candidates: Mutex::new(Lru::new(CANDIDATE_ENTRIES, CANDIDATE_BYTES)),
            admissions: Mutex::new(Lru::new(META_ENTRIES, ADMISSION_BYTES)),
            locals: Mutex::new(Lru::new(LOCAL_ENTRIES, LOCAL_BYTES)),
            run_locals: Mutex::new(Lru::new(LOCAL_ENTRIES, LOCAL_BYTES)),
            limits: Mutex::new(Lru::new(META_ENTRIES, usize::MAX)),
            orders: Mutex::new(Lru::new(META_ENTRIES, REWRITE_ORDER_BYTES)),
            costs: Mutex::new(Lru::new(COST_ENTRIES, COST_BYTES)),
            #[cfg(feature = "testkit")]
            hits: Default::default(),
            #[cfg(feature = "testkit")]
            misses: Default::default(),
        }
    }

    /// Candidate LRU hits and misses so far.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn candidate_stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.hits.load(Relaxed), self.misses.load(Relaxed))
    }

    /// Forgets everything (tests).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn clear(&self) {
        if let Ok(mut m) = self.configs.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.versions.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.candidates.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.patterns.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.admissions.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.locals.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.run_locals.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.limits.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.orders.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.costs.lock() {
            m.clear();
        }
        self.budget.clear();
    }

    /// The exceptions version `v`'s compile applied within each feed; `None` for a bundle whose
    /// feeds act as one list.
    pub fn local(&self, c: &Connection, v: &VersionInfo) -> Result<Option<Arc<LocalByFeed>>> {
        let k = (v.bundle.clone(), v.head_id.clone());
        if let Ok(mut m) = self.locals.lock()
            && let Some(l) = m.get(&k)
        {
            return Ok(l);
        }
        let l = View::new(&self.entries, &v.spec, &v.runs)?
            .local_exceptions(c, &mut 0)?
            .map(|(l, _)| Arc::new(l));
        if let Ok(mut m) = self.locals.lock() {
            m.insert_any(k, l.clone(), l.as_ref().map_or(0, |l| l.bytes()));
        }
        Ok(l)
    }

    /// The exceptions a compile of `feed` at `run` applies to its blocks, as [`Self::local`] for a
    /// block bundle that takes `types` of that feed alone. Built once per run while it is kept.
    pub fn local_at(
        &self,
        c: &Connection,
        feed: &str,
        run: i64,
        types: &[RuleType],
    ) -> Result<Arc<LocalByFeed>> {
        let k = (feed.to_string(), run, types.to_vec());
        if let Ok(mut m) = self.run_locals.lock()
            && let Some(l) = m.get(&k)
        {
            return Ok(l);
        }
        let (spec, runs) = one_feed(feed, run, types);
        let l = View::new(&self.entries, &spec, &runs)?
            .local_exceptions(c, &mut 0)?
            .map(|(l, _)| l)
            .unwrap_or_default();
        let l = Arc::new(l);
        if let Ok(mut m) = self.run_locals.lock() {
            m.insert_any(k, l.clone(), l.bytes());
        }
        Ok(l)
    }

    /// The order version `v` answers its rewrites in; `None` when it can't be read.
    fn rewrite_orders(&self, c: &Connection, v: &VersionInfo) -> Result<Option<Arc<RewriteOrders>>> {
        let k = (v.bundle.clone(), v.head_id.clone());
        if let Ok(mut m) = self.orders.lock()
            && let Some(o) = m.get(&k)
        {
            return Ok(Some(o));
        }
        let local = self.local(c, v)?;
        let cut = local.as_ref().and_then(|l| l.rich_cut.as_ref());
        let view = View::new(&self.entries, &v.spec, &v.runs)?;
        let Some(o) = RewriteOrders::of(c, &self.entries, &view, v, cut)?.map(Arc::new) else {
            return Ok(None);
        };
        if let Ok(mut m) = self.orders.lock() {
            m.insert(k, o.clone(), o.weight().saturating_add(1024));
        }
        Ok(Some(o))
    }

    /// The indices of the rules among `rows`, read at version `v`, that its compile left out for
    /// their entities or conditions ([`LeftOutRules`]). `rows` holds, with a rule, the `$badfilter`
    /// rules on it.
    fn past_limits(&self, c: &Connection, v: &VersionInfo, rows: &[Row]) -> Result<HashSet<usize>> {
        let cut = self.limits_of((v.bundle.clone(), v.head_id.clone()), || {
            let local = self.local(c, v)?;
            LeftOutRules::of(&View::new(&self.entries, &v.spec, &v.runs)?, c, local.as_deref())
        })?;
        Ok(cut.left_out(v.spec.purpose, rows))
    }

    /// What `find` finds, remembered as `k`.
    fn limits_of(
        &self,
        k: (String, String),
        find: impl FnOnce() -> Result<LeftOutRules>,
    ) -> Result<Arc<LeftOutRules>> {
        if let Ok(mut m) = self.limits.lock()
            && let Some(cut) = m.get(&k)
        {
            return Ok(cut);
        }
        let cut = Arc::new(find()?);
        if let Ok(mut m) = self.limits.lock() {
            m.insert(k, cut.clone(), 1);
        }
        Ok(cut)
    }

    /// Where version `v` could place `key` (reversed) with the rules `rows`, by the hottest tier of
    /// the members listing it, and the key's value: `Hot` in the hot part only (a value that isn't a
    /// plain block and a public suffix too), `Cold` in the cold one only, `Auto` in either.
    pub fn placed(
        &self,
        c: &Connection,
        v: &VersionInfo,
        key: &str,
        rows: &[Row],
    ) -> Result<(Tier, KeyValue)> {
        let local = self.local(c, v)?;
        let past = self.past_limits(c, v, rows)?;
        let kept: Vec<Row> = rows
            .iter()
            .enumerate()
            .filter(|(i, _)| !past.contains(i))
            .map(|(_, r)| r.clone())
            .collect();
        let value = standing(local.as_deref(), &kept);
        if v.spec.purpose != BundlePurpose::Block || !value.plain || is_public_suffix(key) {
            return Ok((Tier::Hot, value.value));
        }
        let hotness = |t: &Tier| match t {
            Tier::Cold => 0,
            Tier::Auto => 1,
            Tier::Hot => 2,
        };
        // The compiler takes the tiers of every rule here, those past its limits too.
        let hottest = standing(local.as_deref(), rows)
            .rows
            .iter()
            .filter_map(|r| v.spec.member(&r.feed))
            .map(|m| m.tier)
            .max_by_key(hotness)
            .unwrap_or(Tier::Hot);
        Ok((hottest, value.value))
    }

    /// The resident cost of pattern regex `source` (remembered; `None`: it doesn't build).
    fn cost_of(&self, source: &str) -> Option<usize> {
        if let Ok(mut m) = self.costs.lock()
            && let Some(c) = m.get(&source.to_string())
        {
            return c;
        }
        let c = self.budget.resident_cost(source);
        if let Ok(mut m) = self.costs.lock() {
            m.insert(
                source.to_string(),
                c,
                source.len().saturating_add(LRU_ENTRY_OVERHEAD),
            );
        }
        c
    }

    /// What the compile of pattern version `v` left out as over the pattern budget or past a limit on
    /// what a lookup runs, if anything: the compiler admits patterns as picket-rules' reference matcher does
    /// over the whole bundle ([`picket_rules::admission::Admission`] under picket-bundle's
    /// budget: the exceptions in bundle order, then the other patterns in bundle order (#153
    /// §6.7), each costed and kept while the total fits; at the first that doesn't, it and every
    /// later costed pattern in that order are dropped, but for one that repeats a pattern kept),
    /// so the edge never runs them. Replay
    /// matches one value's candidates, a part of the bundle whose own admission would keep more,
    /// so it applies the whole bundle's (bundles.md §2 Determinism: replay decides as the
    /// compiled bundle does). Computed once per version, each source's cost
    /// remembered.
    pub fn admission_cut(&self, c: &Connection, v: &VersionInfo) -> Result<CachedCut> {
        self.cut_of(c, (v.bundle.clone(), v.head_id.clone()), &v.spec, &v.runs)
    }

    /// [`Self::admission_cut`] of `spec`'s bundle with its feeds at `runs`, remembered as `k`.
    fn cut_of(&self, c: &Connection, k: (String, String), spec: &Spec, runs: &Runs) -> Result<CachedCut> {
        if let Ok(mut m) = self.admissions.lock()
            && let Some(cut) = m.get(&k)
        {
            return Ok(cut);
        }
        let purpose = spec::rules_action(spec.purpose);
        let mut admission = picket_rules::admission::Admission::new(spec.pattern_budget);
        let view = View::new(&self.entries, spec, runs)?;
        let isolates = spec.isolates_feeds();
        // Read as the build reads them: the cache holds no patterns of a feed with very many. No version was
        // built with more.
        let rows = view.patterns(c, view.pattern_cap(), &mut 0)?.unwrap_or_default();
        let effects = badfilter_effects(isolates, &rows);
        let places = pattern_places(purpose, isolates, rows.iter().map(|r| &r.rule), &effects);
        let id = |r: &Row| (r.order.position, r.entry_id);
        let mut cut = AdmissionCut::default();
        for exceptions in [true, false] {
            for i in (0..rows.len()).filter(|i| !places.copies.contains_key(i)) {
                let Some(row) = rows.get(i).filter(|r| r.rule.is_exception() == exceptions) else {
                    continue;
                };
                let Some(p) = row
                    .rule
                    .pattern_spec()
                    .filter(|p| admission_costed(purpose, &row.rule, p))
                else {
                    continue;
                };
                let cost = || match &p.form {
                    PatternForm::Regex(source) => self.cost_of(source),
                    _ => picket_rules::matcher::pattern_cost(&p),
                };
                let held = !places.removed.contains(&i);
                match admission.decide(&p, is_limited(purpose, &row.rule), held, cost) {
                    // One for every name, which is never over the budget.
                    Decision::Kept(_) if cut.at.is_some() => {
                        cut.kept.insert(id(row));
                    }
                    Decision::Kept(_) | Decision::TooLarge => {}
                    Decision::PastLimit(_) => {
                        cut.past_limits.insert(id(row));
                    }
                    Decision::OverBudget => {
                        cut.at.get_or_insert_with(|| (exceptions, row.order.clone()));
                    }
                }
            }
        }
        // One that repeats another is decided as that one.
        for (row, first) in places
            .copies
            .iter()
            .filter_map(|(i, f)| Some((rows.get(*i)?, rows.get(*f)?)))
        {
            if cut.past_limits.contains(&id(first)) {
                cut.past_limits.insert(id(row));
            } else if cut.is_past(row) && !cut.drops(first) {
                cut.kept.insert(id(row));
            }
        }
        let cut = (cut != AdmissionCut::default()).then(|| Arc::new(cut));
        // Each entry with the free places of its table.
        let bytes = cut.as_ref().map_or(0, |c| {
            c.kept
                .len()
                .saturating_add(c.past_limits.len())
                .saturating_mul(32)
        });
        if let Ok(mut m) = self.admissions.lock() {
            m.insert(k, cut.clone(), bytes.saturating_add(1024));
        }
        Ok(cut)
    }

    /// True when a build of `bundle` leaves out `rule` of `feed`: one that is ignored, a pattern as [`Self::admission_cut`] says, or
    /// a rule with conditions as [`Self::past_limits`] does. False for one the feed no longer lists.
    pub fn leaves_out(
        &self,
        c: &Connection,
        bundle: &mut BundleNow,
        feed: &str,
        rule: &Identity,
    ) -> Result<bool> {
        let (spec, runs) = (&bundle.spec, &bundle.now.runs);
        let view = View::new(&self.entries, spec, runs)?;
        if rule.rule().is_some_and(|r| view.ignores(feed, &r)) {
            return Ok(true);
        }
        // With the `$badfilter` rules on it.
        let rows = view.stored_at(c, &rule.key, Some(feed), &mut 0)?;
        let Some(at) = rows.iter().position(|r| Identity::from_row(r) == *rule) else {
            return Ok(false);
        };
        let Some(row) = rows.get(at) else { return Ok(false) };
        let key = || {
            let content = view.content()?;
            Ok::<_, crate::entries::Error>((spec.id.clone(), format!("{} {content}", spec.pattern_budget)))
        };
        if row.rule.key_kind().is_pattern() {
            let cut = match &bundle.cut {
                Some(cut) => cut,
                None => bundle.cut.insert(self.cut_of(c, key()?, spec, runs)?),
            };
            if cut.as_ref().is_some_and(|cut| cut.drops(row)) {
                return Ok(true);
            }
        }
        if !rows.iter().any(|r| r.rule.rich().is_some()) {
            return Ok(false);
        }
        let limits = self.limits_of(key()?, || LeftOutRules::of(&view, c, None))?;
        Ok(limits.left_out(spec.purpose, &rows).contains(&at))
    }

    /// True when pattern `p` matches the text form `text` (rules.md §3), its regex from the
    /// shared budget ([`PatternBudget::pattern_hits`]); conditions aren't looked at.
    pub fn pattern_hits(&self, p: &PatternSpec, text: &str) -> bool {
        self.budget.pattern_hits(p, text)
    }

    /// A matcher over `rows` of a bundle of `purpose` for replay's callers: the public suffix list
    /// given, and its pattern regexes from the shared budget (it compiles none of its own).
    /// `versions`: [`Candidates::versions`]. In a bundle whose feeds keep their exceptions to
    /// themselves a feed's rules at two versions are two feeds': a block carries the exclusions
    /// of the version its part was built at.
    pub fn matcher(&self, purpose: BundlePurpose, rows: &[Row], versions: &[usize]) -> BundleMatcher {
        let provider: Arc<dyn RegexProvider> = self.budget.clone();
        let rules = rows.iter().map(|r| r.rule.clone()).collect();
        let feeds: Vec<(&str, usize)> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.feed.as_str(), versions.get(i).copied().unwrap_or(0)))
            .collect();
        matcher_by_feed(purpose, rules, &feeds)
            .with_public_suffix_list(crate::psl::rules_list())
            .with_regex_provider(provider)
    }

    pub fn config(&self, c: &Connection, edge: &str, short: &str) -> Result<Option<Arc<PublishedConfig>>> {
        let k = (edge.to_string(), short.to_string());
        if let Ok(mut m) = self.configs.lock()
            && let Some((at, v)) = m.get(&k)
            && at.elapsed() < META_TTL
        {
            return Ok(v);
        }
        let v = load_config(c, edge, short)?.map(Arc::new);
        if let Ok(mut m) = self.configs.lock() {
            m.insert(k, (Instant::now(), v.clone()), 1);
        }
        Ok(v)
    }

    pub fn version(
        &self,
        c: &Connection,
        bundle: &str,
        short: &str,
    ) -> Result<Arc<Result<VersionInfo, Unavailable>>> {
        let k = (bundle.to_string(), short.to_string());
        if let Ok(mut m) = self.versions.lock()
            && let Some((at, v)) = m.get(&k)
            && at.elapsed() < META_TTL
            // A rebuild of a member's store since ends the version at once.
            && !v.as_ref().as_ref().is_ok_and(|v| unreadable(&self.entries, v).is_some())
        {
            return Ok(v);
        }
        let v = Arc::new(load_version(c, &self.entries, bundle, short)?);
        if let Ok(mut m) = self.versions.lock() {
            m.insert(k, (Instant::now(), v.clone()), 1);
        }
        Ok(v)
    }

    /// The patterns of `v` that match the text form `text`, without the ignored ones, with the `$badfilter` rules
    /// written as one of them, at their members' positions; and whether a feed's patterns are past the cap
    /// (left out).
    fn patterns_matching(&self, c: &Connection, v: &VersionInfo, text: &str) -> Result<(Vec<Row>, bool)> {
        let view = View::new(&self.entries, &v.spec, &v.runs)?;
        let mut hit: Vec<Row> = Vec::new();
        let mut badfilters: Vec<Row> = Vec::new();
        let mut over_cap = false;
        for (feed, run) in view.feeds() {
            let Some(m) = v.spec.member(feed) else { continue };
            let fp = self.feed_patterns(c, &v.spec, m, run)?;
            over_cap |= fp.over_cap;
            let (h, b) = (hit.len(), badfilters.len());
            let matching = fp.matching(text, &self.budget).into_iter();
            hit.extend(matching.filter(|r| !view.ignores(feed, &r.rule)));
            badfilters.extend(fp.badfilters.iter().cloned());
            for r in hit.iter_mut().skip(h).chain(badfilters.iter_mut().skip(b)) {
                r.order.position = m.position;
            }
        }
        let written: HashSet<&str> = hit.iter().filter_map(|r| r.rule.adguard_pattern()).collect();
        badfilters.retain(|b| b.rule.adguard_pattern().is_some_and(|p| written.contains(p)));
        hit.append(&mut badfilters);
        Ok((hit, over_cap))
    }

    /// What of `feed` at `run` can lift `blocks`, its blocks of `value`, in a bundle that takes
    /// `types` of it: the exceptions that match the value, less those with conditions, which no block
    /// carries (`docs/decisions/0310-feed-local-exceptions.md`), and the `$badfilter` rules on one of
    /// either. `None` when they take more than `room` bytes ([`row_bytes`]), or those with a pattern
    /// more than is kept of a feed ([`Self::pattern_lifts`]). Adds one to `work` per lookup, per rule
    /// read and per pattern tested.
    pub fn lifting(
        &self,
        c: &Connection,
        (feed, run, types): (&str, i64, &[RuleType]),
        value: &Value,
        blocks: &[&Rule],
        room: usize,
        work: &mut usize,
    ) -> Result<Option<Vec<Row>>> {
        let (spec, runs) = one_feed(feed, run, types);
        let view = View::new(&self.entries, &spec, &runs)?;
        let mut bytes = 0usize;
        // Adds a row, and says whether there is room for it.
        let mut push = |out: &mut Vec<Row>, r: Row| {
            bytes = bytes.saturating_add(row_bytes(&r));
            out.push(r);
            bytes <= room
        };
        let lifts = |r: &Rule| is_local_exception(r) && !r.spec.has_restriction();
        let mut out: Vec<Row> = Vec::new();
        let mut bad = 0u64;
        let keys = value_keys(value).into_iter().map(Some);
        let covering = matches!(value, Value::Ip(_)).then_some(None);
        for key in keys.chain(covering) {
            let rows = match (&key, value) {
                (Some(key), _) => view.key_rules(c, key, &mut bad)?,
                (None, Value::Ip(ip)) => ip_rules_covering(c, &view, *ip, &mut bad)?,
                (None, Value::Name(_)) => Vec::new(),
            };
            *work = work.saturating_add(1).saturating_add(rows.len());
            let (badfilters, rows): (Vec<Row>, Vec<Row>) =
                rows.into_iter().partition(|r| r.rule.is_badfilter());
            let from = out.len();
            for r in rows.into_iter().filter(|r| lifts(&r.rule)) {
                if !push(&mut out, r) {
                    return Ok(None);
                }
            }
            let exceptions = out.iter().skip(from).map(|r| &r.rule);
            for b in cancelling(badfilters.iter(), exceptions.chain(blocks.iter().copied())) {
                if !push(&mut out, b.clone()) {
                    return Ok(None);
                }
            }
        }
        let text = value_text(value);
        let patterns = self.pattern_lifts(c, &view, (feed, run, types))?;
        if patterns.over_cap {
            return Ok(None);
        }
        let from = out.len();
        for (row, p) in &patterns.rows {
            *work = work.saturating_add(1);
            if self.pattern_hits(p, &text) && !push(&mut out, row.clone()) {
                return Ok(None);
            }
        }
        *work = work.saturating_add(patterns.badfilters.len());
        let exceptions = out.iter().skip(from).map(|r| &r.rule);
        let rules = exceptions.chain(blocks.iter().copied());
        for b in cancelling(patterns.badfilters.iter(), rules) {
            if !push(&mut out, b.clone()) {
                return Ok(None);
            }
        }
        Ok(Some(out))
    }

    /// The pattern exceptions of `feed` at `run` without conditions, and its `$badfilter` rules on
    /// patterns, however many other patterns it has. A feed past [`MAX_LOCAL_EXCEPTIONS`] has none
    /// that applies. `over_cap`: they take more than [`PATTERN_ROW_BYTES`], and none is kept.
    fn pattern_lifts(
        &self,
        c: &Connection,
        view: &View<'_>,
        (feed, run, types): (&str, i64, &[RuleType]),
    ) -> Result<Arc<FeedPatterns>> {
        let k = (feed.to_string(), run, type_bits(types) | LIFTS);
        if let Ok(mut l) = self.patterns.lock()
            && let Some(p) = l.get(&k)
        {
            return Ok(p);
        }
        let src = self.entries.open(c);
        let mut found = FeedPatterns {
            rows: Vec::new(),
            bytes: std::mem::size_of::<FeedPatterns>(),
            over_cap: false,
            badfilters: Vec::new(),
        };
        let (mut exceptions, mut bad) = (0usize, 0u64);
        src.special((feed, run), Special::Exceptions, &mut |e| {
            let Some(row) = view.row_of(e, &mut bad) else {
                return ControlFlow::Continue(());
            };
            let local = is_local_exception(&row.rule);
            exceptions = exceptions.saturating_add(usize::from(local || row.rule.is_badfilter()));
            if exceptions > MAX_LOCAL_EXCEPTIONS {
                return ControlFlow::Break(());
            }
            // Past the bytes the count goes on: with too many exceptions none is needed.
            if local
                && !found.over_cap
                && !row.rule.spec.has_restriction()
                && let Some(p) = row.rule.pattern_spec()
            {
                let bytes = row_bytes(&row).saturating_add(pattern_spec_bytes(&p));
                found.bytes = found.bytes.saturating_add(bytes);
                found.over_cap = found.bytes > PATTERN_ROW_BYTES;
                if found.over_cap {
                    found.rows = Vec::new();
                } else {
                    found.rows.push((row, p));
                }
            }
            ControlFlow::Continue(())
        })?;
        // None applies, so nothing need cancel one.
        let too_many = exceptions > MAX_LOCAL_EXCEPTIONS;
        if too_many {
            found.rows = Vec::new();
            found.bytes = std::mem::size_of::<FeedPatterns>();
            found.over_cap = false;
        }
        if !found.over_cap {
            src.special((feed, run), Special::Badfilters, &mut |e| {
                if let Some(row) = view.row_of(e, &mut bad)
                    && row.rule.key_kind().is_pattern()
                    && !(too_many && row.rule.is_exception())
                {
                    found.bytes = found.bytes.saturating_add(row_bytes(&row));
                    found.over_cap = found.bytes > PATTERN_ROW_BYTES;
                    if found.over_cap {
                        return ControlFlow::Break(());
                    }
                    found.badfilters.push(row);
                }
                ControlFlow::Continue(())
            })?;
        }
        if found.over_cap {
            tracing::warn!(
                feed,
                run,
                "pattern exceptions too large for retro-match; what they may lift is skipped"
            );
            found.rows = Vec::new();
            found.badfilters = Vec::new();
            found.bytes = std::mem::size_of::<FeedPatterns>();
        }
        let found = Arc::new(found);
        if let Ok(mut l) = self.patterns.lock() {
            l.insert(k, found.clone(), found.bytes);
        }
        Ok(found)
    }

    /// One member feed's patterns at `run`, as `spec` takes it.
    fn feed_patterns(&self, c: &Connection, spec: &Spec, m: &Member, run: i64) -> Result<Arc<FeedPatterns>> {
        let types = spec.compiled_types(m);
        let k = (m.feed.clone(), run, type_bits(&types));
        if let Ok(mut l) = self.patterns.lock()
            && let Some(p) = l.get(&k)
        {
            return Ok(p);
        }
        // Read at position 0; the caller re-stamps the member's position.
        let one = Spec {
            id: spec.id.clone(),
            purpose: spec.purpose,
            members: vec![Member {
                position: 0,
                ..m.clone()
            }],
            // Kept for every bundle with the feed: `patterns_matching` leaves the ignored ones out.
            ignores: Vec::new(),
            max_shard_keys: 0,
            hot_max_mib: None,
            pattern_budget: spec.pattern_budget,
            def_hash: String::new(),
        };
        let runs = Runs::from([(m.feed.clone(), run)]);
        let view = View::new(&self.entries, &one, &runs)?;
        let mut bad = 0u64;
        let (rows, over_cap) = match view.patterns_and_exceptions(c, MAX_PATTERNS_PER_RUN, &mut bad)? {
            Ok(rows) => (rows, false),
            Err(_) => (Vec::new(), true),
        };
        if over_cap {
            tracing::warn!(feed = %m.feed, run, "too many patterns to replay; matched without them");
        }
        let mut badfilters: Vec<Row> = Vec::new();
        let rows: Vec<(Row, PatternSpec)> = rows
            .into_iter()
            .filter_map(|r| match r.rule.pattern_spec() {
                Some(p) => Some((r, p)),
                None => {
                    if r.rule.is_badfilter() {
                        badfilters.push(r);
                    }
                    None
                }
            })
            .collect();
        let bytes = rows
            .iter()
            .map(|(r, p)| row_bytes(r).saturating_add(pattern_spec_bytes(p)))
            .chain(badfilters.iter().map(row_bytes))
            .sum::<usize>()
            .saturating_add(std::mem::size_of::<FeedPatterns>());
        // Rows that alone outweigh the cache's bound are never kept (README §2 Bounded): matched
        // without them, like a feed run past the pattern cap.
        let (rows, bytes, over_cap) = if bytes > PATTERN_ROW_BYTES {
            tracing::warn!(feed = %m.feed, run, bytes, "pattern rows too large to replay; matched without them");
            badfilters = Vec::new();
            (Vec::new(), std::mem::size_of::<FeedPatterns>(), true)
        } else {
            (rows, bytes, over_cap)
        };
        let fp = Arc::new(FeedPatterns {
            rows,
            bytes,
            over_cap,
            badfilters,
        });
        if let Ok(mut l) = self.patterns.lock() {
            l.insert(k, fp.clone(), fp.bytes);
        }
        Ok(fp)
    }
}

/// `types` in the key of the patterns LRU.
fn type_bits(types: &[RuleType]) -> u8 {
    types.iter().fold(0, |a, t| {
        a | match t {
            RuleType::Dns => 1,
            RuleType::Ip => 2,
            RuleType::Browser => 4,
        }
    })
}

/// Beside [`type_bits`]: only what lifts blocks ([`ReplayCaches::pattern_lifts`]).
const LIFTS: u8 = 8;

/// Those of `badfilters` that cancel one of `rules`, which then has their key.
fn cancelling<'b, 'r>(
    badfilters: impl Iterator<Item = &'b Row>,
    rules: impl Iterator<Item = &'r Rule>,
) -> Vec<&'b Row> {
    let mut badfilters = badfilters.peekable();
    if badfilters.peek().is_none() {
        return Vec::new();
    }
    let mut by_key: HashMap<&str, Vec<&Rule>> = HashMap::new();
    for r in rules {
        by_key.entry(&r.key).or_default().push(r);
    }
    badfilters
        .filter(|b| {
            let at = by_key.get(b.rule.key.as_str());
            at.is_some_and(|rules| rules.iter().any(|r| cancels(&b.rule, r)))
        })
        .collect()
}

/// A block bundle that takes `types` of `feed` alone, at `run`.
fn one_feed(feed: &str, run: i64, types: &[RuleType]) -> (Spec, Runs) {
    let member = Member {
        feed: feed.to_string(),
        position: 0,
        types: types.to_vec(),
        tier: Tier::Hot,
        downloaded: false,
    };
    let spec = Spec {
        id: String::new(),
        purpose: BundlePurpose::Block,
        members: vec![member],
        ignores: Vec::new(),
        max_shard_keys: 0,
        hot_max_mib: None,
        pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
        def_hash: String::new(),
    };
    (spec, Runs::from([(feed.to_string(), run)]))
}

// The record's bundles -------------------------------------------------------------------------

/// The heads one bundle's parts came from, for one record (api.md §5 `versions`).
pub struct BundleAt {
    pub bundle: String,
    /// The head every part came from (plain), or the head being activated.
    pub head: Arc<Result<VersionInfo, Unavailable>>,
    /// Per active shard number, its head; per cold shard number, one or two heads; per IP shard,
    /// its head; per segment, its head. Empty for a plain version.
    shards: Vec<(u32, Arc<Result<VersionInfo, Unavailable>>)>,
    cold: Vec<(u32, Vec<Version>)>,
    ip_shards: HashMap<String, Arc<Result<VersionInfo, Unavailable>>>,
    patterns: Option<Arc<Result<VersionInfo, Unavailable>>>,
    /// Every part comes from the head: the record doesn't list them.
    whole: bool,
    /// The record listed more parts than replay reads ([`MAX_PARTS`]): a value in a part past the
    /// cap is read at the head, so its candidates are `partial`.
    pub truncated: bool,
    /// In union mode (#153 §3.5, §6.8; `BundleParts.previous`): the version the bundle ran before,
    /// retained until the config swap. The edge asks it when this version doesn't allow, or doesn't
    /// block where `BundleParts.previous_blocks` says so.
    pub previous: Option<Box<BundleAt>>,
    /// This is a bundle's retained version (its [`BundleAt::previous`]), so its candidates are
    /// cached apart from the bundle's own ([`CandKey::retained`]).
    pub retained: bool,
}

/// Shards (hot or cold) and IP shards one record's `versions` entry is read for (README §2
/// Bounded; a head's shard directory has 256 entries and a bundle at most 257 IP shards,
/// bundles.md §4, so a real record stays below).
pub const MAX_PARTS: usize = 1024;

impl BundleAt {
    /// Resolves the record's `versions` entry for `bundle`.
    pub fn resolve(
        caches: &ReplayCaches,
        c: &Connection,
        bundle: &str,
        v: &BundleVersion,
    ) -> Result<BundleAt> {
        Self::resolve_one(caches, c, bundle, v, false)
    }

    /// [`Self::resolve`]; for a `retained` version, without its own `previous` (the edge retains
    /// one level, `Bundle::with_previous`).
    fn resolve_one(
        caches: &ReplayCaches,
        c: &Connection,
        bundle: &str,
        v: &BundleVersion,
        retained: bool,
    ) -> Result<BundleAt> {
        match v {
            BundleVersion::Plain(short) => Ok(BundleAt {
                bundle: bundle.to_string(),
                head: caches.version(c, bundle, short)?,
                shards: Vec::new(),
                cold: Vec::new(),
                ip_shards: HashMap::new(),
                patterns: None,
                whole: true,
                truncated: false,
                previous: None,
                retained,
            }),
            BundleVersion::Parts(p) => {
                let head = caches.version(c, bundle, &p.head)?;
                let mut shards = Vec::new();
                let truncated = p.shards.len() > MAX_PARTS
                    || p.cold_shards.len() > MAX_PARTS
                    || p.ip_shards.len() > MAX_PARTS;
                for (n, h) in p.shards.iter().take(MAX_PARTS) {
                    if let Ok(n) = n.parse::<u32>() {
                        shards.push((n, caches.version(c, bundle, h)?));
                    }
                }
                let mut cold = Vec::new();
                for (n, h) in p.cold_shards.iter().take(MAX_PARTS) {
                    let Ok(n) = n.parse::<u32>() else { continue };
                    let heads = match h {
                        ColdShardVersion::One(h) => vec![caches.version(c, bundle, h)?],
                        ColdShardVersion::Moving([a, b]) => {
                            vec![caches.version(c, bundle, a)?, caches.version(c, bundle, b)?]
                        }
                    };
                    cold.push((n, heads));
                }
                let mut ip_shards = HashMap::new();
                for (id, h) in p.ip_shards.iter().take(MAX_PARTS) {
                    ip_shards.insert(id.clone(), caches.version(c, bundle, h)?);
                }
                let patterns = match p.segments.get("patterns.bin") {
                    Some(h) => Some(caches.version(c, bundle, h)?),
                    None => None,
                };
                let previous = match &p.previous {
                    Some(pv) if !retained => Some(Box::new(Self::resolve_one(caches, c, bundle, pv, true)?)),
                    _ => None,
                };
                Ok(BundleAt {
                    bundle: bundle.to_string(),
                    head,
                    shards,
                    cold,
                    ip_shards,
                    patterns,
                    whole: false,
                    truncated,
                    previous,
                    retained,
                })
            }
        }
    }

    /// The bundle's entry in the record's `versions`: for a retained version, the one nested in it.
    pub fn entry_in<'v>(&self, versions: &'v Versions) -> Option<&'v BundleVersion> {
        let entry = versions.bundles.get(&self.bundle)?;
        match entry {
            BundleVersion::Parts(p) if self.retained => p.previous.as_deref(),
            _ => Some(entry),
        }
    }

    /// Every version this record's parts of the bundle came from; the first unavailable one, if
    /// any (core.md §6 step 1).
    pub fn unavailable(&self) -> Option<Unavailable> {
        let all = std::iter::once(&self.head)
            .chain(self.shards.iter().map(|(_, v)| v))
            .chain(self.cold.iter().flat_map(|(_, v)| v.iter()))
            .chain(self.ip_shards.values())
            .chain(self.patterns.iter());
        for v in all {
            if let Err(u) = v.as_ref() {
                return Some(u.clone());
            }
        }
        self.previous.as_ref().and_then(|p| p.unavailable())
    }

    fn ok(v: &Arc<Result<VersionInfo, Unavailable>>) -> Option<&VersionInfo> {
        v.as_ref().as_ref().ok()
    }

    /// True when `v`'s hot (or cold) shard `n` holds the directory index `idx`.
    fn covers(v: &VersionInfo, n: u32, cold: bool, idx: usize) -> bool {
        let dir = if cold {
            &v.head.cold_shard_dir
        } else {
            &v.head.shard_dir
        };
        dir.iter()
            .find(|e| e.shard == n)
            .and_then(|e| e.index_range())
            .is_some_and(|(a, b)| a <= idx && idx < b)
    }

    /// The versions a domain key can be read at: its hot shard's head, and those of the cold shard
    /// holding its hash, if any, the newer first.
    fn key_versions(&self, key: &str) -> (Option<&VersionInfo>, Vec<&VersionInfo>) {
        let Some(head) = Self::ok(&self.head) else {
            return (None, Vec::new());
        };
        if self.whole {
            return (Some(head), Vec::new());
        }
        let idx = usize::from(KeyHash::of(head.head.hash_seed, key.as_bytes()).dir_index());
        let hot = self
            .shards
            .iter()
            .find_map(|(n, v)| Self::ok(v).filter(|v| Self::covers(v, *n, false, idx)));
        let cold: Vec<&VersionInfo> = self
            .cold
            .iter()
            .map(|(n, vs)| (n, vs.iter().rev().filter_map(Self::ok)))
            .find(|(n, vs)| vs.clone().any(|v| Self::covers(v, **n, true, idx)))
            .map(|(_, vs)| vs.collect())
            .unwrap_or_default();
        (hot.or_else(|| cold.is_empty().then_some(head)), cold)
    }

    /// The heads a domain key's parts came from on the edge: its hot shard's, and its cold
    /// shard's (two mid-move). A part the record doesn't name, and a plain version, are the
    /// head's. During an incremental activation the two can differ (a key promoted or demoted in
    /// the new head has its hot shard on one head and its cold shard on the other), so where the
    /// edge had the key is decided per head (#187).
    pub fn key_heads(&self, key: &str) -> Option<(&VersionInfo, Vec<&VersionInfo>)> {
        let head = Self::ok(&self.head)?;
        if self.shards.is_empty() && self.cold.is_empty() {
            return Some((head, vec![head]));
        }
        let idx = usize::from(KeyHash::of(head.head.hash_seed, key.as_bytes()).dir_index());
        let hot = self
            .shards
            .iter()
            .find_map(|(n, v)| Self::ok(v).filter(|v| Self::covers(v, *n, false, idx)))
            .unwrap_or(head);
        let cold = self
            .cold
            .iter()
            .find(|(n, vs)| {
                vs.iter()
                    .filter_map(Self::ok)
                    .any(|v| Self::covers(v, *n, true, idx))
            })
            .map_or_else(|| vec![head], |(_, vs)| vs.iter().filter_map(Self::ok).collect());
        Some((hot, cold))
    }

    /// True while a cold shard is mid-move: its keys come from two heads.
    pub fn cold_moving(&self) -> bool {
        self.cold.iter().any(|(_, heads)| heads.len() > 1)
    }

    /// The version of the IP shard holding `ip`; `None` when a record that lists its parts names no
    /// such shard: the edge had none.
    fn ip_version(&self, ip: IpAddr) -> Option<&VersionInfo> {
        let id = match picket_rules::ip::canonical_ip(ip) {
            IpAddr::V4(v4) => format!("v4/{}", v4.octets()[0]),
            IpAddr::V6(_) => "v6".to_string(),
        };
        self.ip_shards
            .get(&id)
            .or((self.whole || self.truncated).then_some(&self.head))
            .and_then(Self::ok)
    }

    fn pattern_version(&self) -> Option<&VersionInfo> {
        self.patterns
            .as_ref()
            .and_then(Self::ok)
            .or_else(|| Self::ok(&self.head))
    }

    /// The bundle's purpose as its head took it.
    pub fn purpose(&self) -> Option<BundlePurpose> {
        Self::ok(&self.head).map(|v| v.spec.purpose)
    }

    /// The full head id of the head every part came from (or the one being activated).
    pub fn head_id(&self) -> Option<&str> {
        Self::ok(&self.head).map(|v| v.head_id.as_str())
    }

    /// The member spec of the head.
    pub fn spec(&self) -> Option<&Spec> {
        Self::ok(&self.head).map(|v| &v.spec)
    }
}

/// A value replay checks: a name (wire labels) or an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    Name(Vec<Vec<u8>>),
    Ip(IpAddr),
}

impl Value {
    /// Normalizes `self` in place for cache keys: ASCII-lowercases name labels and folds
    /// IPv4-mapped IPv6 addresses to IPv4, matching [`gather`]'s lookup semantics while keeping
    /// names and addresses distinct.
    pub fn canonicalize(&mut self) {
        match self {
            Value::Name(labels) => {
                for label in labels {
                    label.make_ascii_lowercase();
                }
            }
            Value::Ip(ip) => {
                *ip = picket_rules::ip::canonical_ip(*ip);
            }
        }
    }

    /// Canonical form for cache keys (see [`Value::canonicalize`]).
    pub fn canonical(&self) -> Value {
        let mut v = self.clone();
        v.canonicalize();
        v
    }

    /// Bytes it takes on the heap, approximately.
    pub fn heap_bytes(&self) -> usize {
        match self {
            Value::Name(labels) => labels
                .len()
                .saturating_mul(std::mem::size_of::<Vec<u8>>())
                .saturating_add(labels.iter().map(Vec::len).sum()),
            Value::Ip(_) => 0,
        }
    }

    /// A name from its log text (api.md §5 escapes); `None` when it doesn't decode.
    pub fn name_from_log(text: &str) -> Option<Value> {
        let t = text.trim_end_matches('.');
        if t.is_empty() {
            return None;
        }
        picket_api::names::decode_labels(t).map(Value::Name)
    }

    /// Whether a record's `text` names this value, read as the value's own kind: a name can look
    /// like an address (`1.2.3.4`). Compared in canonical form, since the edge logs an IPv4-mapped
    /// address as IPv4.
    pub fn is_logged_as(&self, text: &str) -> bool {
        let logged = match self {
            Value::Name(_) => Value::name_from_log(text),
            Value::Ip(_) => text.parse().ok().map(Value::Ip),
        };
        logged.is_some_and(|l| l.canonical() == self.canonical())
    }

    /// Its log text (names) or address text.
    pub fn text(&self) -> String {
        match self {
            Value::Name(l) => picket_api::names::encode_labels(l.iter().map(Vec::as_slice)),
            Value::Ip(ip) => picket_rules::ip::go_ip_string(*ip),
        }
    }
}

/// One candidate rule.
struct GatheredRow<'a> {
    row: Row,
    /// The version it was read at.
    at: &'a VersionInfo,
    /// The format its version's run read ([`VersionInfo::formats`]).
    format: Option<String>,
    /// Which of [`Gathered::versions`] it was read at.
    version: usize,
    /// The version's compile left it out: past the pattern budget
    /// ([`ReplayCaches::admission_cut`]) or one of its limits ([`ReplayCaches::past_limits`]).
    left_out: bool,
}

/// The candidate rules of one bundle for one value ([`gather`]).
struct Gathered<'a> {
    /// The bundle's feeds keep their exceptions to themselves.
    isolated: bool,
    rows: Vec<GatheredRow<'a>>,
    /// The versions rows were read at, of an isolated bundle.
    versions: Vec<&'a VersionInfo>,
    seen: HashSet<(usize, i64)>,
    partial: bool,
    capped: bool,
}

impl<'a> Gathered<'a> {
    /// Adds `rows`, read at version `v` with the `$badfilter` rules on each.
    fn add(
        &mut self,
        c: &Connection,
        caches: &ReplayCaches,
        rows: Vec<Row>,
        v: &'a VersionInfo,
    ) -> Result<()> {
        let past = caches.past_limits(c, v, &rows)?;
        for (i, r) in rows.into_iter().enumerate() {
            self.push(r, v, past.contains(&i));
        }
        Ok(())
    }

    fn push(&mut self, r: Row, v: &'a VersionInfo, left_out: bool) {
        let mut n = 0;
        if self.isolated {
            let known = self.versions.iter().position(|o| o.head_id == v.head_id);
            n = known.unwrap_or(self.versions.len());
            if known.is_none() {
                self.versions.push(v);
            }
        }
        if !self.seen.insert((n, r.entry_id)) {
            return;
        }
        if self.rows.len() < MAX_CANDIDATES {
            let format = v.formats.get(&r.feed).cloned();
            self.rows.push(GatheredRow {
                row: r,
                at: v,
                format,
                version: n,
                left_out,
            });
        } else {
            self.capped = true;
        }
    }

    /// The exceptions of version `v` for `value`, wherever they are written, and the `$badfilter`
    /// rules on them.
    fn exceptions(
        &mut self,
        c: &Connection,
        caches: &ReplayCaches,
        v: &'a VersionInfo,
        value: &Value,
        text: &str,
        bad: &mut u64,
    ) -> Result<()> {
        let view = View::new(&caches.entries, &v.spec, &v.runs)?;
        let (mut own, over_cap) = caches.patterns_matching(c, v, text)?;
        self.partial |= over_cap;
        for key in value_keys(value) {
            own.extend(view.key_rules(c, &key, bad)?);
        }
        if let Value::Ip(ip) = value {
            own.extend(ip_rules_covering(c, &view, *ip, bad)?);
        }
        for r in own {
            if is_local_exception(&r.rule) || (r.rule.is_badfilter() && r.rule.is_exception()) {
                // A `$badfilter` rule that also rewrites is here for what it cancels.
                let rewrites = r.rule.is_rewrite();
                self.push(r, v, rewrites);
            }
        }
        Ok(())
    }

    /// The rules at `key`, each at the version of a part that held it. Mid-activation the key's
    /// hot shard and its cold shard can be at different versions, and it can have moved between
    /// the parts: a version counts for a part only if it could place the key there, and the
    /// previous half of a moving cold shard only for a key the new half lacks, as the edge reads
    /// them. Whether an `auto` key was in a part can't be told here: when the versions give it
    /// different values the candidates are partial.
    fn key(
        &mut self,
        c: &Connection,
        caches: &ReplayCaches,
        at: &'a BundleAt,
        key: &str,
        bad: &mut u64,
    ) -> Result<()> {
        let rows = |v: &VersionInfo, bad: &mut u64| {
            View::new(&caches.entries, &v.spec, &v.runs)?.key_rules(c, key, bad)
        };
        let (hot, cold) = at.key_versions(key);
        let mut heads = hot.iter().chain(&cold).map(|v| v.head_id.as_str());
        let first = heads.next();
        if heads.all(|h| Some(h) == first) {
            for v in hot.into_iter().chain(cold).take(1) {
                self.add(c, caches, rows(v, bad)?, v)?;
            }
            return Ok(());
        }
        let mut values: Vec<(Tier, KeyValue)> = Vec::new();
        for (v, is_hot) in hot
            .map(|v| (v, true))
            .into_iter()
            .chain(cold.into_iter().map(|v| (v, false)))
        {
            let own = rows(v, bad)?;
            let (tier, value) = caches.placed(c, v, key, &own)?;
            values.push((tier, value));
            if tier == if is_hot { Tier::Cold } else { Tier::Hot } {
                continue;
            }
            self.add(c, caches, own, v)?;
            if tier == Tier::Cold {
                break;
            }
        }
        self.partial |= values.iter().any(|(t, _)| *t == Tier::Auto)
            && values.windows(2).any(|w| matches!(w, [a, b] if a.1 != b.1));
        Ok(())
    }
}

/// The candidate rules of one bundle for one value (see the module docs).
fn gather<'a>(
    c: &Connection,
    caches: &ReplayCaches,
    at: &'a BundleAt,
    value: &Value,
) -> Result<Gathered<'a>> {
    let mut g = Gathered {
        isolated: at.spec().is_some_and(Spec::isolates_feeds),
        rows: Vec::new(),
        versions: Vec::new(),
        seen: HashSet::new(),
        partial: at.truncated,
        capped: false,
    };
    let mut bad = 0u64;
    // Keys at each suffix of the name, or of the address's text labels.
    for key in value_keys(value) {
        g.key(c, caches, at, &key, &mut bad)?;
    }
    // An address's IP rules: one index probe per prefix length (rules are CIDRs; ranges hold
    // their network address as `ip_first`).
    if let Value::Ip(ip) = value
        && let Some(v) = at.ip_version(*ip)
    {
        let view = View::new(&caches.entries, &v.spec, &v.runs)?;
        let rows = ip_rules_covering(c, &view, *ip, &mut bad)?;
        g.add(c, caches, rows, v)?;
    }
    let text = value_text(value);
    let blocks_at = g.versions.clone();
    // Patterns whose shortcut and regex hit the text form.
    if let Some(v) = at.pattern_version() {
        let (hit, over_cap) = caches.patterns_matching(c, v, &text)?;
        g.partial |= over_cap;
        // The rules the version's compile left out match nothing.
        let cut = if hit.is_empty() {
            None
        } else {
            caches.admission_cut(c, v)?
        };
        let past = caches.past_limits(c, v, &hit)?;
        let purpose = spec::rules_action(v.spec.purpose);
        for (i, r) in hit.into_iter().enumerate() {
            let over_budget = cut.as_ref().is_some_and(|cut| {
                !(v.spec.isolates_feeds() && is_local_exception(&r.rule))
                    && cut.drops(&r)
                    && r.rule
                        .pattern_spec()
                        .is_some_and(|p| admission_costed(purpose, &r.rule, &p))
            });
            g.push(r, v, over_budget || past.contains(&i));
        }
    }
    // A block carries the exclusions of its own part's version, and the exceptions behind them can
    // be at keys and patterns read at another. After the rules that act, which it doesn't replace.
    if !at.whole {
        for v in blocks_at {
            g.exceptions(c, caches, v, value, &text, &mut bad)?;
        }
    }
    if bad > 0 {
        tracing::debug!(bad, bundle = %at.bundle, "replay skipped stored rows that don't make a rule");
    }
    if g.capped {
        tracing::debug!(bundle = %at.bundle, cap = MAX_CANDIDATES, "replay cut a value's candidates at the cap");
        g.partial = true;
    }
    g.rows
        .sort_by(|a, b| (&a.row.order, a.version).cmp(&(&b.row.order, b.version)));
    Ok(g)
}

/// The keys a value is looked up at: each suffix of the name, or of an address's text labels
/// (reversed, lowercase), up to the first label with a dot.
pub(crate) fn value_keys(value: &Value) -> Vec<String> {
    let labels: Vec<Vec<u8>> = match value {
        Value::Name(l) => l.clone(),
        Value::Ip(ip) => {
            let t = picket_rules::ip::go_ip_string(picket_rules::ip::canonical_ip(*ip));
            if ip.is_ipv4() || picket_rules::ip::canonical_ip(*ip).is_ipv4() {
                t.split('.').map(|s| s.as_bytes().to_vec()).collect()
            } else {
                vec![t.into_bytes()]
            }
        }
    };
    let first_ok = labels
        .iter()
        .rposition(|l| l.contains(&b'.'))
        .map_or(0, |j| j.saturating_add(1));
    (first_ok..labels.len())
        .map(|start| {
            let key: Vec<String> = labels[start..]
                .iter()
                .rev()
                .map(|l| String::from_utf8_lossy(&l.to_ascii_lowercase()).into_owned())
                .collect();
            key.join(".")
        })
        .collect()
}

/// The text form patterns match a value against.
fn value_text(value: &Value) -> String {
    match value {
        Value::Name(l) => picket_api::names::adguard_text(l.iter().map(Vec::as_slice)),
        Value::Ip(ip) => picket_rules::ip::go_ip_string(picket_rules::ip::canonical_ip(*ip)),
    }
}

/// The IP rules of `view`'s feeds whose range covers `ip`, plus the
/// `$badfilter` rules targeting one.
pub(crate) fn ip_rules_covering(
    c: &Connection,
    view: &View<'_>,
    ip: IpAddr,
    bad: &mut u64,
) -> Result<Vec<Row>> {
    let canon = picket_rules::ip::canonical_ip(ip);
    let (bits, value): (u32, u128) = match canon {
        IpAddr::V4(a) => (32, u128::from(u32::from(a)) | 0xffff_0000_0000),
        IpAddr::V6(a) => (128, u128::from(a)),
    };
    let ip_bytes = value.to_be_bytes();
    let src = view.entries().open(c);
    // The member feeds whose `ip` rules the bundle compiles, each at its run.
    let compiled = view.feeds().zip(view.ip_mask());
    let feeds: Vec<(&str, i64)> = compiled.filter(|(_, takes)| *takes).map(|(f, _)| f).collect();
    let mut out = Vec::new();
    let mut last = None;
    for plen in 0..=bits {
        let host_bits = bits - plen;
        let mask: u128 = if host_bits >= 128 {
            0
        } else {
            !((1u128 << host_bits) - 1)
        };
        let net = if canon.is_ipv4() {
            (value & mask) | 0xffff_0000_0000
        } else {
            value & mask
        };
        // Prefix lengths over trailing zero bits share a network address.
        if last.replace(net) == Some(net) {
            continue;
        }
        src.ip_at(&feeds, &net.to_be_bytes(), false, &mut |_, e| {
            if e.ip.is_none_or(|(_, last)| last >= ip_bytes) {
                out.extend(view.row_of(e, bad));
            }
            ControlFlow::Continue(())
        })?;
    }
    Ok(out)
}

/// The candidates of `at` for `key.value`, through the LRU.
pub fn candidates(
    c: &Connection,
    caches: &ReplayCaches,
    at: &BundleAt,
    mut key: CandKey,
) -> Result<Arc<Candidates>> {
    key.value.canonicalize();
    if let Ok(mut l) = caches.candidates.lock()
        && let Some(v) = l.get(&key)
    {
        #[cfg(feature = "testkit")]
        caches.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Ok(v);
    }
    #[cfg(feature = "testkit")]
    caches.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let g = gather(c, caches, at, &key.value)?;
    let mut rows: Vec<Row> = Vec::with_capacity(g.rows.len());
    let mut formats = Vec::with_capacity(g.rows.len());
    let mut versions = Vec::with_capacity(g.rows.len());
    let mut left_out = Vec::new();
    let mut read_at = Vec::with_capacity(g.rows.len());
    for (i, r) in g.rows.into_iter().enumerate() {
        read_at.push(r.at);
        rows.push(r.row);
        formats.push(r.format);
        versions.push(r.version);
        if r.left_out {
            left_out.push(i);
        }
    }
    let purpose = at.purpose().unwrap_or(BundlePurpose::Block);
    let mut matcher = caches
        .matcher(purpose, &rows, &versions)
        .with_rules_left_out(left_out.iter().copied());
    let mut cut = HashMap::new();
    if rows.iter().any(|r| is_local_exception(&r.rule)) {
        for (n, v) in g.versions.iter().enumerate() {
            let Some(local) = caches.local(c, v)? else {
                continue;
            };
            let (at, own): (Vec<usize>, Vec<Row>) = rows
                .iter()
                .enumerate()
                .filter(|(i, _)| versions.get(*i) == Some(&n))
                .map(|(i, r)| (i, r.clone()))
                .unzip();
            cut.extend(
                cuts(&local, &own)
                    .into_iter()
                    .filter_map(|(i, text)| Some((*at.get(i)?, text))),
            );
        }
        matcher = matcher.with_cuts(cut.clone());
    }
    let mut partial = g.partial;
    let mut orders = HashMap::new();
    if matcher.rewrite_order_matters(0..rows.len()) {
        let mut taken: HashMap<u32, i64> = HashMap::new();
        let rewrites = rows.iter().zip(&read_at).enumerate();
        for (i, (row, v)) in rewrites.filter(|(_, (r, _))| r.rule.is_rewrite()) {
            let Some(stored) = caches.rewrite_orders(c, v)? else {
                partial = true;
                break;
            };
            let Some(order) = stored.get(row) else { continue };
            // Mid-activation, rules of two versions can have the same place.
            partial |= taken
                .insert(order.seq, row.entry_id)
                .is_some_and(|other| other != row.entry_id);
            orders.insert(i, order);
        }
        matcher = matcher.with_rewrite_orders(&orders);
    }
    let cands = Arc::new(Candidates {
        rows,
        formats,
        matcher,
        partial,
        left_out,
        cuts: cut,
        orders,
        versions,
        heads: g.versions.iter().map(|v| v.head_id.clone()).collect(),
    });
    if let Ok(mut l) = caches.candidates.lock() {
        let w = cands.weight().saturating_add(key.weight());
        l.insert(key, cands.clone(), w);
    }
    Ok(cands)
}

/// True when `rule` turns on a client's name.
pub fn names_client(rule: &Rule) -> bool {
    let names = |c: &picket_rules::modifiers::ClientCond| {
        !c.permitted.names.is_empty() || !c.restricted.names.is_empty()
    };
    rule.spec.client.as_ref().is_some_and(names)
}

/// A record's client context for rule conditions: `$client` against its names and address,
/// `$ctag` against its tags.
pub struct ClientCtx {
    pub ip: Option<IpAddr>,
    pub names: Vec<String>,
    pub tags: Vec<String>,
    /// False when the record doesn't keep who the client was, so a rule with a `$client` name
    /// can't be decided for it ([`ClientCtx::undetermined`]).
    pub identity_known: bool,
}

impl ClientCtx {
    /// Record `r`'s context, as the edge matched it: `$client` the MAC it verified on ingress
    /// (none for a source without one), `$ctag` the profile that answered. The identity is
    /// unknown for a record that lacks a verified key.
    pub fn of(r: &Rec) -> ClientCtx {
        let (names, identity_known) = match (
            r.device_key.as_deref().and_then(|k| k.split_once(':')),
            r.mac.as_deref(),
        ) {
            (Some(("mac", k)), Some(m)) if k == m => (vec![m.to_owned()], true),
            // A routed source can have a verified address without a MAC.
            (Some(("addr", _)), None) => (Vec::new(), true),
            _ => (Vec::new(), false),
        };
        ClientCtx {
            ip: r.client_ip.parse().ok(),
            names,
            tags: r
                .profile
                .as_deref()
                .map(picket_api::unifi::profile_ctag)
                .into_iter()
                .collect(),
            identity_known,
        }
    }

    /// True when the client's identity is unknown and one of `cands` has a `$client` name, which
    /// it could decide either way.
    pub fn undetermined(&self, cands: &Candidates) -> bool {
        !self.identity_known && cands.rows.iter().any(|r| names_client(&r.rule))
    }

    /// Matches `value` against `cands` for this client and record type.
    pub fn eval(&self, cands: &Candidates, value: &Value, qtype: u16) -> MatchResult {
        self.eval_with(&cands.matcher, value, qtype)
    }

    /// Matches `value` against `matcher` for this client and record type.
    pub fn eval_with(&self, matcher: &BundleMatcher, value: &Value, qtype: u16) -> MatchResult {
        self.query(qtype, |ctx| match value {
            Value::Name(l) => {
                let labels: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
                matcher.match_name(&labels, ctx)
            }
            Value::Ip(ip) => matcher.match_ip(*ip, ctx),
        })
    }

    /// The rules of `matcher` whose `$client` address condition could decide `value` while this
    /// client's address is unknown ([`BundleMatcher::address_dependent_name`]); empty with an
    /// address.
    pub fn address_dependent(&self, matcher: &BundleMatcher, value: &Value, qtype: u16) -> Vec<usize> {
        if self.ip.is_some() {
            return Vec::new();
        }
        self.query(qtype, |ctx| match value {
            Value::Name(l) => {
                let labels: Vec<&[u8]> = l.iter().map(Vec::as_slice).collect();
                matcher.address_dependent_name(&labels, ctx)
            }
            Value::Ip(ip) => matcher.address_dependent_ip(*ip, ctx),
        })
    }

    fn query<T>(&self, qtype: u16, f: impl FnOnce(&QueryCtx<'_>) -> T) -> T {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let tags: Vec<&str> = self.tags.iter().map(String::as_str).collect();
        f(&QueryCtx {
            qtype,
            client_ip: self.ip,
            client_names: &names,
            client_tags: &tags,
        })
    }
}

/// The line as written and the line number of a candidate row's entry, for display (empty when
/// its feed no longer keeps the entry).
pub fn raw_of(c: &Connection, caches: &ReplayCaches, row: &Row) -> Result<(String, Option<i64>)> {
    Ok(caches
        .entries
        .open(c)
        .raw_of((&row.feed, HEAD), row.entry_id)?
        .unwrap_or_default())
}

/// The record's `versions` block, parsed.
pub fn parse_versions(json: &str) -> Option<Versions> {
    serde_json::from_str(json).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_evicts_least_recently_used_by_count_and_weight() {
        let mut l: Lru<u32, u32> = Lru::new(2, 100);
        l.insert(1, 10, 1);
        l.insert(2, 20, 1);
        assert_eq!(l.get(&1), Some(10));
        l.insert(3, 30, 1);
        assert_eq!(l.get(&2), None, "2 was least recently used");
        assert_eq!(l.get(&1), Some(10));
        let mut w: Lru<u32, u32> = Lru::new(10, 10);
        w.insert(1, 1, 6);
        w.insert(2, 2, 6);
        assert_eq!(w.len(), 1);
        assert_eq!(w.get(&2), Some(2));
    }

    /// Random operations against a plain list, the least recently used entry first.
    #[test]
    fn lru_does_as_a_plain_list_does() {
        use rand::{RngExt as _, SeedableRng as _};
        for seed in 0..200 {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let (cap, max) = (rng.random_range(1..8_usize), rng.random_range(5..40_usize));
            let mut lru: Lru<u8, u32> = Lru::new(cap, max);
            let mut list: Vec<(u8, u32, usize)> = Vec::new();
            for v in 0..400 {
                let k = rng.random_range(0..12_u8);
                let at = list.iter().position(|e| e.0 == k);
                match rng.random_range(0..100) {
                    0 => {
                        lru.clear();
                        list.clear();
                    }
                    1..40 => {
                        let e = at.map(|i| list.remove(i));
                        list.extend(e);
                        assert_eq!(lru.get(&k), e.map(|e| e.1), "seed {seed}");
                    }
                    _ => {
                        // Now and then one that is too heavy, or that takes the place of several.
                        let weight = rng.random_range(0..=max + 2);
                        if let Some(i) = at {
                            list.remove(i);
                        }
                        if weight <= max {
                            list.push((k, v, weight));
                        }
                        while list.len() > cap || list.iter().map(|e| e.2).sum::<usize>() > max {
                            list.remove(0);
                        }
                        assert_eq!(lru.insert(k, v, weight), weight <= max, "seed {seed}");
                    }
                }
                let mut held: Vec<_> = lru.entries().map(|(k, v, used)| (used, *k, *v)).collect();
                held.sort_unstable();
                let held: Vec<_> = held.into_iter().map(|(_, k, v)| (k, v)).collect();
                let want: Vec<_> = list.iter().map(|e| (e.0, e.1)).collect();
                assert_eq!(held, want, "seed {seed}");
                assert_eq!(
                    lru.weight(),
                    list.iter().map(|e| e.2).sum::<usize>(),
                    "seed {seed}"
                );
                assert_eq!(
                    (lru.len(), lru.order.len()),
                    (list.len(), list.len()),
                    "seed {seed}"
                );
            }
        }
    }

    fn rule(line: &str) -> Rule {
        match picket_rules::classify::classify_adblock_line(line, false) {
            picket_rules::classify::Line::Items(v) => v
                .into_iter()
                .find_map(|i| match i {
                    picket_rules::classify::Item::Rule(r) => Some(r),
                    _ => None,
                })
                .unwrap(),
            picket_rules::classify::Line::Skipped => panic!("{line} skipped"),
        }
    }

    /// The versions' exceptions are kept by their size, and an index past the limit alone.
    #[test]
    fn version_exceptions_are_kept_by_size() {
        use crate::feeds::testkit;
        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let first = crate::store::record::tests::run(1);
        for (feed, n) in [("f", 50), ("big", 500)] {
            let recs = (0..n)
                .map(|i| {
                    let line = format!("@@||n{i}.example^");
                    testkit::rule(i + 1, &rule(&line), &line, first)
                })
                .collect();
            testkit::seed(&c, entries.registry(), feed, Some(1), recs).unwrap();
        }
        let mut caches = ReplayCaches::new(entries);
        let local = |caches: &ReplayCaches, feed: &str, head: &str| {
            let v = version_at("b", head, feed, 1);
            caches.local(&c, v.as_ref().as_ref().unwrap()).unwrap().unwrap()
        };
        let one = local(&caches, "f", "h0").bytes();
        assert!(one > 0);
        caches.locals = Mutex::new(Lru::new(LOCAL_ENTRIES, 3 * one));
        let kept = |caches: &ReplayCaches| caches.locals.lock().unwrap().len();
        for i in 0..5 {
            local(&caches, "f", &format!("h{i}"));
        }
        assert_eq!(kept(&caches), 3);
        let big = local(&caches, "big", "h9");
        assert!(big.bytes() > 3 * one);
        assert_eq!(kept(&caches), 1);
        let again = local(&caches, "big", "h9");
        assert!(Arc::ptr_eq(&big, &again), "kept, not built again");
    }

    #[test]
    fn one_pattern_budget_evicts_and_gives_back() {
        // Review fix-w5a N12 (core.md §6: one 32 MB cap for compiled patterns): every regex is
        // charged once, the least recently used go when a new one doesn't fit, and eviction and
        // clear give their bytes back, so the budget never fills with leaked charges.
        // Review round 2 (S3): each is charged what it holds (heap and a fresh cache, not a flat
        // growth allowance), cache growth sharing one pool.
        let spec = |i: usize| {
            rule(&format!("/^ad{i}[0-9]+x\\.example$/"))
                .pattern_spec()
                .unwrap()
        };
        let src = spec(0).regex().unwrap().into_owned();
        let per = PatternRegex::build(&src).unwrap().resident_cost() + src.len() + LRU_ENTRY_OVERHEAD;
        assert!(per < picket_rules::matcher::PATTERN_CACHE_GROWTH, "{per}");
        // Room for three regexes (three quarters of the budget): a fourth evicts the least
        // recently used.
        let b = PatternBudget::new((per * 3 + per / 2) * GROWTH_SHARE / (GROWTH_SHARE - 1) + GROWTH_SHARE);
        for i in 0..3 {
            assert!(b.pattern_hits(&spec(i), &format!("ad{i}7x.example")));
        }
        assert_eq!(b.len(), 3);
        assert!(
            b.pattern_hits(&spec(0), "ad07x.example"),
            "0 is now the most recent"
        );
        let builds = b.builds();
        assert!(!b.pattern_hits(&spec(3), "nothing.example"));
        assert!(b.pattern_hits(&spec(3), "ad37x.example"));
        assert_eq!(b.len(), 3, "one evicted");
        assert!(b.used() <= b.max(), "{} > {}", b.used(), b.max());
        assert_eq!(b.builds(), builds + 1, "a kept regex isn't built again");
        assert!(b.pattern_hits(&spec(0), "ad07x.example"));
        assert_eq!(b.builds(), builds + 1, "the most recent one stayed");
        assert!(b.pattern_hits(&spec(1), "ad17x.example"));
        assert_eq!(b.builds(), builds + 2, "the least recent one (1) went");
        // Every charge is the sum of what is kept: eviction gave the rest back.
        assert!(b.used() <= b.max(), "{}", b.used());
        assert!(
            b.cache.lock().unwrap().weight() <= per * 3 + 3 * 64,
            "{}",
            b.used()
        );
        b.clear();
        assert_eq!((b.used(), b.len()), (0, 0), "clear gives everything back");
        // A regex costing more than the whole budget is used once and not kept.
        let tiny = PatternBudget::new(16);
        assert!(tiny.pattern_hits(&spec(5), "ad55x.example"));
        assert_eq!((tiny.used(), tiny.len()), (0, 0));
        // A pattern whose shortcut is absent never reaches its regex.
        let before = tiny.builds();
        assert!(!tiny.pattern_hits(&rule("||track*er.example^").pattern_spec().unwrap(), "x.example"));
        assert_eq!(tiny.builds(), before);
    }

    #[test]
    fn search_caches_grow_within_one_pool() {
        // Review round 2 (S3): the caches' growth past their fresh size shares one pool (a
        // quarter of the budget); past it the least recently used grown caches are reset.
        let b = PatternBudget::new(512 * 1024);
        let specs: Vec<PatternSpec> = (0..8)
            .map(|i| {
                rule(&format!("/(?:a|b)*a(?:a|b){{{}}}x{i}/", 10 + i))
                    .pattern_spec()
                    .unwrap()
            })
            .collect();
        for round in 0..40 {
            for p in &specs {
                let hay: String = (0..96)
                    .map(|j| if (round * 7 + j) % 3 == 0 { 'a' } else { 'b' })
                    .collect();
                let _ = b.pattern_hits(p, &hay);
                assert!(b.used() <= b.max(), "{} > {}", b.used(), b.max());
            }
        }
        let grown: usize = b
            .cache
            .lock()
            .unwrap()
            .entries()
            .filter_map(|(_, v, _)| v.as_ref().map(|r| r.growth()))
            .sum();
        assert!(grown <= b.growth_pool(), "{grown}");
    }

    #[test]
    fn candidate_matchers_compile_nothing_of_their_own() {
        // N12: a candidate set's matcher takes its regexes from the shared budget.
        let caches = ReplayCaches::with_budget(PATTERN_BUDGET);
        let m = caches.matcher(
            BundlePurpose::Block,
            &["/^ad[0-9]+\\.example$/", "||plain.example^"].map(|l| Row::alone("f".into(), rule(l), 0)),
            &[0, 0],
        );
        let r = m.match_dotted("ad1.example", &QueryCtx::default());
        assert_eq!(r.outcome, picket_rules::Outcome::Block);
        assert_eq!(m.regex_cache_stats(), (0, 0), "nothing compiled in the matcher");
        assert_eq!(caches.budget.len(), 1, "the regex is in the shared budget");
        assert!(caches.budget.used() > 0);
        assert!(caches.pattern_hits(
            &rule("/^ad[0-9]+\\.example$/").pattern_spec().unwrap(),
            "ad2.example"
        ));
        assert_eq!(caches.budget.builds(), 1, "one build for both users");
        caches.clear();
        assert_eq!(caches.budget.used(), 0);
    }

    #[test]
    fn values_round_trip_log_text() {
        let v = Value::name_from_log("a\\033b.example.com").unwrap();
        let Value::Name(l) = &v else { panic!() };
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], b"a!b".to_vec());
        assert_eq!(v.text(), "a\\033b.example.com");
        assert!(Value::name_from_log("").is_none());
    }

    #[test]
    fn stored_definitions_round_trip() {
        let spec = Spec {
            id: "b".into(),
            purpose: BundlePurpose::Block,
            members: vec![Member {
                feed: "f".into(),
                position: 0,
                types: vec![RuleType::Dns],
                tier: Tier::Cold,
                downloaded: true,
            }],
            ignores: Vec::new(),
            max_shard_keys: 0,
            hot_max_mib: None,
            pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
            def_hash: "h".into(),
        };
        let j = definition_json(&spec);
        let back = version_spec("b", &j, "h").unwrap();
        assert_eq!(back.members.len(), 1);
        assert_eq!(back.members[0].types, vec![RuleType::Dns]);
        assert_eq!(back.members[0].tier, Tier::Cold);
        assert_eq!(back.purpose, BundlePurpose::Block);
        // One that doesn't parse is never guessed.
        for bad in ["", "null", "{}", r#"{"purpose":"block"}"#] {
            assert!(version_spec("b", bad, "h").is_none(), "{bad}");
        }
    }

    fn version_at(
        bundle: &str,
        head_id: &str,
        feed: &str,
        run_id: i64,
    ) -> Arc<Result<VersionInfo, Unavailable>> {
        let head = Head {
            bundle: bundle.into(),
            format: 1,
            hash_seed: 0,
            shard_dir: Vec::new(),
            shards: Vec::new(),
            cold_shard_dir: Vec::new(),
            cold_shards: Vec::new(),
            ip_shards: Vec::new(),
            segments: BTreeMap::new(),
            pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
            segment_hints: BTreeMap::new(),
            ip_pattern_classes: Vec::new(),
            feed_runs: BTreeMap::new(),
            issued_at: String::new(),
            purpose: picket_rules::BundlePurpose::Block,
            max_shard_keys: 0,
            next_shard: 0,
            next_cold_shard: 0,
            overrides: None,
            answers_digest: String::new(),
            has_answers: false,
        };
        Arc::new(Ok(VersionInfo {
            bundle: bundle.into(),
            head_id: head_id.into(),
            head,
            spec: Spec {
                id: bundle.into(),
                purpose: BundlePurpose::Block,
                members: vec![Member {
                    feed: feed.into(),
                    position: 0,
                    types: RuleType::ALL.to_vec(),
                    tier: Tier::Hot,
                    downloaded: false,
                }],
                ignores: Vec::new(),
                max_shard_keys: 0,
                hot_max_mib: None,
                pattern_budget: picket_bundle::patterns::DEFAULT_BUDGET,
                def_hash: String::new(),
            },
            runs: Runs::from([(feed.into(), run_id)]),
            formats: BTreeMap::new(),
        }))
    }

    fn seed_same_text_fixtures() -> (Connection, Entries) {
        use crate::feeds::testkit;
        use crate::store::record::tests::run;
        use picket_rules::classify::{Item, Line};
        use picket_rules::formats::{DomainsAs, Format, parse_line};

        let c = crate::store::control::tests::db();
        let entries = testkit::memory(&c).unwrap();
        let cidr = match parse_line(Format::Plain, DomainsAs::Subdomains, "1.2.3.0/24", false) {
            Line::Items(items) => match items.as_slice() {
                [Item::Rule(r)] => r.clone(),
                other => panic!("unexpected: {other:?}"),
            },
            Line::Skipped => panic!("skipped"),
        };
        let name_block = rule("||3.4^");
        let ip_exc = rule("@@||1.2.3.4^");
        testkit::seed(
            &c,
            entries.registry(),
            "f-cidr",
            Some(1),
            vec![testkit::rule(1, &cidr, "1.2.3.0/24", run(1))],
        )
        .unwrap();
        testkit::seed(
            &c,
            entries.registry(),
            "f-split",
            Some(2),
            vec![
                testkit::rule(1, &name_block, "||3.4^", run(1)),
                testkit::rule(2, &ip_exc, "@@||1.2.3.4^", run(2)),
            ],
        )
        .unwrap();
        (c, entries)
    }

    /// A rule whose line a damaged store lost stays among the matches, without its text: another try
    /// would read nothing of the feed any more. A read that fails for the moment is an error instead.
    #[test]
    fn a_match_outlives_its_lost_line() {
        use crate::logs::attribution::{Env, MatchRole, matches_of};
        use crate::store::fs::{Fault, MemFs, Op};
        use crate::store::record::tests::run;

        let c = crate::store::control::tests::db();
        let fs = MemFs::new();
        let reg = crate::store::feed::Registry::new(Arc::new(fs.clone()), std::path::Path::new("/d"));
        crate::store::control::load(&reg, &c).unwrap();
        let entries = Entries::new(reg);
        let block = crate::feeds::testkit::rule(1, &rule("||ads.example^"), "||ads.example^", run(1));
        crate::feeds::testkit::seed(&c, entries.registry(), "f", Some(1), vec![block]).unwrap();
        let caches = ReplayCaches::new(entries);
        let at = BundleAt {
            bundle: "b".into(),
            head: version_at("b", "head1", "f", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards: HashMap::new(),
            patterns: None,
            whole: true,
            truncated: false,
            previous: None,
            retained: false,
        };
        let value = Value::name_from_log("www.ads.example").unwrap();
        let key = CandKey {
            versions: "v1".into(),
            value: value.clone(),
            qtype: 1,
            profile: "p1".into(),
            bundle: "b".into(),
            retained: false,
        };
        let cands = candidates(&c, &caches, &at, key).unwrap();
        let client = ClientCtx {
            ip: None,
            names: Vec::new(),
            tags: Vec::new(),
            identity_known: true,
        };
        let res = client.eval(&cands, &value, 1);
        let model = crate::config::Model::default();
        let env = Env {
            c: &c,
            caches: &caches,
            model: &model,
        };
        let read = || {
            let mut out = Vec::new();
            let role = |_: &_| MatchRole::Decisive;
            let whole = matches_of(
                &env,
                "b",
                &cands,
                &res,
                picket_api::logs::Stage::Query,
                &value,
                role,
                &mut out,
            );
            let texts: Vec<String> = out.into_iter().map(|(_, m)| m.text).collect();
            whole.map(|whole| (whole, texts))
        };
        fs.count_only(&[Op::Read]);
        fs.fail_at(0, Fault::Error);
        assert!(read().is_err(), "the moment's");
        fs.fail_at(0, Fault::Device);
        assert_eq!(read().unwrap(), (false, vec![String::new()]));
        fs.heal();
        assert_eq!(read().unwrap(), (false, vec![String::new()]), "until the rebuild");
    }

    #[test]
    fn candidate_cache_name_first_does_not_poison_address() {
        use picket_rules::matcher::Outcome;

        let (c, entries) = seed_same_text_fixtures();
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let client = ClientCtx {
            ip: Some("192.0.2.10".parse().unwrap()),
            names: Vec::new(),
            tags: Vec::new(),
            identity_known: true,
        };
        let at_cidr = BundleAt {
            bundle: "b-cidr".into(),
            head: version_at("b-cidr", "head1", "f-cidr", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards: HashMap::new(),
            patterns: None,
            whole: true,
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries);
        let key_for = |v: &Value| CandKey {
            versions: "v1".into(),
            value: v.clone(),
            qtype: 1,
            profile: "p1".into(),
            bundle: "b-cidr".into(),
            retained: false,
        };
        let name_cands = candidates(&c, &caches, &at_cidr, key_for(&name)).unwrap();
        assert_eq!(client.eval(&name_cands, &name, 1).outcome, Outcome::None);
        let ip_cands = candidates(&c, &caches, &at_cidr, key_for(&ip)).unwrap();
        assert_eq!(
            client.eval(&ip_cands, &ip, 1).outcome,
            Outcome::Block,
            "address must not inherit domain-only candidates cached under the same text"
        );
        assert_eq!(caches.candidate_stats(), (0, 2));

        // Canonical forms still reuse cache entries without colliding across kinds.
        let upper = Value::Name(vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"4".to_vec()]);
        let _ = candidates(&c, &caches, &at_cidr, key_for(&upper)).unwrap();
        let mapped = Value::Ip("::ffff:1.2.3.4".parse().unwrap());
        let mapped_cands = candidates(&c, &caches, &at_cidr, key_for(&mapped)).unwrap();
        assert_eq!(client.eval(&mapped_cands, &mapped, 1).outcome, Outcome::Block);
        assert_eq!(caches.candidate_stats(), (2, 2));
        let mixed_case = Value::Name(vec![b"Example".to_vec(), b"COM".to_vec()]);
        let lower_case = Value::Name(vec![b"example".to_vec(), b"com".to_vec()]);
        let _ = candidates(&c, &caches, &at_cidr, key_for(&mixed_case)).unwrap();
        let _ = candidates(&c, &caches, &at_cidr, key_for(&lower_case)).unwrap();
        assert_eq!(caches.candidate_stats(), (3, 3));
    }

    #[test]
    fn candidate_cache_address_first_does_not_poison_name() {
        use picket_rules::matcher::Outcome;

        let (c, entries) = seed_same_text_fixtures();
        let name = Value::name_from_log("1.2.3.4").unwrap();
        let ip = Value::Ip("1.2.3.4".parse().unwrap());
        let client = ClientCtx {
            ip: Some("192.0.2.10".parse().unwrap()),
            names: Vec::new(),
            tags: Vec::new(),
            identity_known: true,
        };

        // Plain IP range bundle: name must not receive IP range rows from the address entry.
        let at_cidr = BundleAt {
            bundle: "b-cidr".into(),
            head: version_at("b-cidr", "head1", "f-cidr", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards: HashMap::new(),
            patterns: None,
            whole: true,
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries.clone());
        let key_for = |bundle: &str, v: &Value| CandKey {
            versions: "v1".into(),
            value: v.clone(),
            qtype: 1,
            profile: "p1".into(),
            bundle: bundle.into(),
            retained: false,
        };
        let ip_cands = candidates(&c, &caches, &at_cidr, key_for("b-cidr", &ip)).unwrap();
        assert_eq!(client.eval(&ip_cands, &ip, 1).outcome, Outcome::Block);
        let name_cands = candidates(&c, &caches, &at_cidr, key_for("b-cidr", &name)).unwrap();
        assert!(
            name_cands.rows.is_empty(),
            "name must not inherit IP range candidates cached under the same text"
        );
        assert_eq!(client.eval(&name_cands, &name, 1).outcome, Outcome::None);
        assert_eq!(caches.candidate_stats(), (0, 2));

        // Split-head bundle whose IP shard's head has `@@||1.2.3.4^`, absent from the domain
        // shard's (`||3.4^`), which has no exception: its block stands for the address too, and
        // the address-first lookup must not give the name the IP shard's rules.
        let mut ip_shards = HashMap::new();
        ip_shards.insert("v4/1".into(), version_at("b-split", "head2", "f-split", 2));
        let at_split = BundleAt {
            bundle: "b-split".into(),
            head: version_at("b-split", "head1", "f-split", 1),
            shards: Vec::new(),
            cold: Vec::new(),
            ip_shards,
            patterns: None,
            whole: false,
            truncated: false,
            previous: None,
            retained: false,
        };
        let caches = ReplayCaches::new(entries);
        let ip_cands = candidates(&c, &caches, &at_split, key_for("b-split", &ip)).unwrap();
        assert_eq!(client.eval(&ip_cands, &ip, 1).outcome, Outcome::Block);
        let name_cands = candidates(&c, &caches, &at_split, key_for("b-split", &name)).unwrap();
        assert_eq!((ip_cands.rows.len(), name_cands.rows.len()), (2, 1));
        assert_eq!(
            client.eval(&name_cands, &name, 1).outcome,
            Outcome::Block,
            "name must not inherit IP-shard candidates cached under the same text"
        );
        assert_eq!(caches.candidate_stats(), (0, 2));
    }
}
