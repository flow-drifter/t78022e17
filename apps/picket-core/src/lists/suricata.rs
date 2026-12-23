//! Generated Suricata >= 8.0.7 dataset rulesets for block and allow bundles:
//! `GET /lists/<bundle>.suricata.tar.gz`.
//!
//! Unlike [`super::rules`], which streams raw `suricata` feed downloads verbatim at
//! `/lists/<bundle>.rules`, this module compiles a bundle's effective plain domain and IP entries
//! from its committed key set into a deterministic `.tar.gz` archive containing:
//!
//! - `picket-<bundle>.rules` — static Suricata >= 8.0.7 signatures (`requires: version >= 8.0.7;`)
//!   covering `dns.query`, `tls.sni`, `quic.sni`, and `http.host` backed by base64 `type string`
//!   datasets (`exact`, `subs` with `dotprefix` + `match subdomain`, and `subs_only` with
//!   `match subdomain`), plus bidirectional chunked IPv4/IPv6 CIDR rules (`$HOME_NET any <> [...]
//!   any`).
//! - `picket-<bundle>-{exact,subs,subs-only}.lst` — base64-encoded indicator files for each
//!   non-empty dataset.
//!
//! Block bundles emit `alert` rules guarded by `flowbits:isnotset,picket.allow.name;` (names) and
//! `flowbits:isnotset,picket.allow.ip;` (IPs), plus a per-bundle IP flowbit so each blocked flow
//! alerts at most once per bundle rather than on every packet. Allow bundles emit `noalert` rules
//! setting `picket.allow.name` / `picket.allow.ip`, so loading an allow bundle suppresses Picket
//! block alerts without affecting unrelated IDS rules (such as ET Open), while block bundles
//! continue to alert normally when no allow bundle is loaded. Because Suricata `flowbits` are
//! flow-scoped rather than transaction-scoped, an allow hit on a multiplexed flow (such as TCP DNS
//! forwarding or HTTP keep-alive) suppresses subsequent Picket name alerts on that same flow until
//! the flow expires.
//!
//! Each bundle receives a persistent non-overlapping 1,000-SID block in `1,000,000–1,999,999`
//! (`suricata_sid_blocks`), archives are published as immutable content-addressed files under
//! `lists/suricata/` before atomically flipping `suricata_lists`, and builds run as bounded
//! heavy-lane steps streaming both domain keys and IP runs so core's peak memory stays small even
//! for million-indicator bundles.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::{Compression, GzBuilder};
use picket_bundle::Value;
use picket_bundle::head::{Head, RICH, verify_blob};
use picket_bundle::ips::{IpShardId, Run};
use picket_bundle::patterns::PatternSegment;
use picket_bundle::reader::load_rich;
use picket_bundle::rich::RichSegment;
use picket_rules::compile::decide_keys;
use picket_rules::rule::RichRule;
use picket_rules::{Flags, RuleName};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::suricata_coverage::{self, CoverageCandidates, NarrowCause, ip_range_from_run};
use crate::config::model::{BundleDef, BundlePurpose};
use crate::scheduler::{BoxFuture, HeavyJob, Step};
use crate::state::SharedState;
use crate::store::keys::{KeyRegistry, KeySetView, KeyWalk, ShardRunWalk};

/// Minimum Suricata engine version required by generated dataset rules (`match subdomain`).
pub const MIN_SURICATA_VERSION: &str = "8.0.7";
/// Local SID range start (`1,000,000–1,999,999`).
pub const SID_RANGE_START: u32 = 1_000_000;
/// SIDs reserved per bundle (12 domain rules at offsets `0..12`, up to 900 IP rules at `100..1000`).
pub const SID_BLOCK_SIZE: u32 = 1_000;
/// Maximum number of bundles allocated persistent SID blocks inside the local SID range.
pub const MAX_SID_BLOCKS: u32 = 1_000;
/// Offset of the first IP chunk rule inside a bundle's SID block.
pub const IP_SID_OFFSET: u32 = 100;
/// Maximum IP chunk rules emitted per bundle inside its SID block.
pub const MAX_IP_RULES_PER_BUNDLE: usize = (SID_BLOCK_SIZE - IP_SID_OFFSET) as usize;
/// Maximum CIDRs grouped into one Suricata IP rule header.
pub const MAX_CIDRS_PER_RULE: usize = 256;
/// Soft cap on a single generated Suricata IP rule line length.
pub const MAX_IP_RULE_LINE_BYTES: usize = 8 * 1024;
/// Keys processed per heavy-lane step.
pub const KEYS_PER_STEP: usize = 25_000;
/// IP address runs processed per heavy-lane step (streamed via `ShardRunWalk`).
pub const IP_RUNS_PER_STEP: usize = 25_000;
/// Maximum per-dataset `hashsize`, matching Suricata 8.0.x's default `single-hashsize: 65536`.
const MAX_DATASET_HASHSIZE: u32 = 65_536;
/// Minimum per-dataset `hashsize`.
const MIN_DATASET_HASHSIZE: u32 = 1_024;
/// Minimum per-dataset `memcap` in MiB.
const MIN_DATASET_MEMCAP_MIB: u64 = 16;

/// Statistics stored in `suricata_lists.stats_json` and surfaced via bundle status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SuricataStats {
    pub exact_domains: u64,
    pub subs_domains: u64,
    pub subs_only_domains: u64,
    /// Emitted IPv4 CIDRs included in the generated rules (excluding CIDRs past the SID cap).
    pub ipv4_cidrs: u64,
    /// Emitted IPv6 CIDRs included in the generated rules (excluding CIDRs past the SID cap).
    pub ipv6_cidrs: u64,
    pub rules: u64,
    pub base_sid: u32,
    pub end_sid: u32,
    pub narrowed_subtrees: u64,
    pub omitted_rich: u64,
    pub omitted_rich_ips: u64,
    pub omitted_patterns: u64,
    pub omitted_by_pattern: u64,
    pub omitted_ip_runs: u64,
    pub omitted_ip_cidrs: u64,
}

/// Returns true when `def` opts into a generated Suricata ruleset archive.
pub fn enabled(def: &BundleDef) -> bool {
    def.suricata_rules && matches!(def.purpose, BundlePurpose::Block | BundlePurpose::Allow)
}

/// Download URL path when the bundle generates a Suricata ruleset archive.
pub fn url_path(def: &BundleDef) -> Option<String> {
    enabled(def).then(|| format!("/lists/{}.suricata.tar.gz", def.id))
}

/// Directory storing immutable content-addressed Suricata archive files.
pub fn archive_dir(data_dir: &Path) -> PathBuf {
    super::dir(data_dir).join("suricata")
}

/// Relative storage path under `data_dir` for an immutable content-addressed archive.
pub fn archive_rel_path(bundle: &str, blake3: &str) -> String {
    format!("lists/suricata/{bundle}-{blake3}.tar.gz")
}

/// Builds a Suricata dataset name strictly within `DATASET_NAME_MAX_LEN` (63 bytes) and unique per
/// `(bundle, suffix)`.
pub fn dataset_name(bundle: &str, suffix: &str) -> String {
    let mut clean: String = bundle
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b.to_ascii_lowercase() as char
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let trimmed = clean.trim_matches('_');
    clean = if trimmed.is_empty() {
        "b".to_string()
    } else {
        trimmed.to_string()
    };
    let digest = picket_api::ids::object_id(bundle.as_bytes());
    let short = &digest[..8];
    format!("pk_{clean}_{short}_{suffix}")
}

/// Computes a Suricata `hashsize` power of two within `[1024, 65536]` (the Suricata 8 default
/// `single-hashsize` limit).
pub fn dataset_hashsize(count: u64) -> u32 {
    let target = u32::try_from(count / 4)
        .unwrap_or(MAX_DATASET_HASHSIZE)
        .clamp(MIN_DATASET_HASHSIZE, MAX_DATASET_HASHSIZE);
    target.next_power_of_two().min(MAX_DATASET_HASHSIZE)
}

/// Computes a conservative Suricata `memcap` in MiB for a `type string` dataset.
pub fn dataset_memcap_mib(count: u64, decoded_bytes: u64) -> u64 {
    let est = decoded_bytes.saturating_add(count.saturating_mul(128));
    let mib = est / (1024 * 1024) + MIN_DATASET_MEMCAP_MIB;
    mib.max(MIN_DATASET_MEMCAP_MIB)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DatasetKind {
    Exact,
    Subs,
    SubsOnly,
}

impl DatasetKind {
    fn suffix(self) -> &'static str {
        match self {
            DatasetKind::Exact => "exact",
            DatasetKind::Subs => "subs",
            DatasetKind::SubsOnly => "subonly",
        }
    }

    fn file_suffix(self) -> &'static str {
        match self {
            DatasetKind::Exact => "exact",
            DatasetKind::Subs => "subs",
            DatasetKind::SubsOnly => "subs-only",
        }
    }

    fn label(self) -> &'static str {
        match self {
            DatasetKind::Exact => "exact",
            DatasetKind::Subs => "subdomains",
            DatasetKind::SubsOnly => "subdomains only",
        }
    }

    fn sid_offset(self) -> u32 {
        match self {
            DatasetKind::Exact => 0,
            DatasetKind::Subs => 1,
            DatasetKind::SubsOnly => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DatasetMeta {
    count: u64,
    decoded_bytes: u64,
}

/// Sink receiving classified domains from [`DomainEmitter`].
trait DomainSink {
    fn emit(&mut self, kind: DatasetKind, value: &str) -> Result<()>;
}

/// Writes base64 lines straight to temporary `.lst` files on disk, keeping memory O(1).
struct TempDatasets {
    dir: PathBuf,
    prefix: String,
    exact: Option<BufWriter<File>>,
    subs: Option<BufWriter<File>>,
    subs_only: Option<BufWriter<File>>,
    exact_meta: DatasetMeta,
    subs_meta: DatasetMeta,
    subs_only_meta: DatasetMeta,
}

impl TempDatasets {
    fn new(dir: PathBuf, bundle: &str) -> Self {
        let nonce = crate::util::random_hex(8);
        Self {
            dir,
            prefix: format!(".suricata-{bundle}-{nonce}"),
            exact: None,
            subs: None,
            subs_only: None,
            exact_meta: DatasetMeta::default(),
            subs_meta: DatasetMeta::default(),
            subs_only_meta: DatasetMeta::default(),
        }
    }

    fn path(&self, kind: DatasetKind) -> PathBuf {
        self.dir
            .join(format!("{}-{}.lst", self.prefix, kind.file_suffix()))
    }

    fn writer(&mut self, kind: DatasetKind) -> Result<(&mut BufWriter<File>, &mut DatasetMeta)> {
        let p = self.path(kind);
        let (slot, meta) = match kind {
            DatasetKind::Exact => (&mut self.exact, &mut self.exact_meta),
            DatasetKind::Subs => (&mut self.subs, &mut self.subs_meta),
            DatasetKind::SubsOnly => (&mut self.subs_only, &mut self.subs_only_meta),
        };
        if slot.is_none() {
            crate::util::ensure_dir(&self.dir)?;
            let f = File::create(&p).with_context(|| format!("create {}", p.display()))?;
            *slot = Some(BufWriter::with_capacity(64 * 1024, f));
        }
        let w = slot.as_mut().ok_or_else(|| anyhow!("missing dataset writer"))?;
        Ok((w, meta))
    }

    fn flush_all(&mut self) -> Result<()> {
        for slot in [&mut self.exact, &mut self.subs, &mut self.subs_only] {
            if let Some(w) = slot.as_mut() {
                w.flush()?;
            }
        }
        Ok(())
    }

    fn meta(&self, kind: DatasetKind) -> DatasetMeta {
        match kind {
            DatasetKind::Exact => self.exact_meta,
            DatasetKind::Subs => self.subs_meta,
            DatasetKind::SubsOnly => self.subs_only_meta,
        }
    }
}

impl DomainSink for TempDatasets {
    fn emit(&mut self, kind: DatasetKind, value: &str) -> Result<()> {
        let (w, meta) = self.writer(kind)?;
        let encoded = B64.encode(value.as_bytes());
        w.write_all(encoded.as_bytes())?;
        w.write_all(b"\n")?;
        meta.count = meta.count.saturating_add(1);
        meta.decoded_bytes = meta.decoded_bytes.saturating_add(value.len() as u64);
        Ok(())
    }
}

impl Drop for TempDatasets {
    fn drop(&mut self) {
        self.exact = None;
        self.subs = None;
        self.subs_only = None;
        for kind in [DatasetKind::Exact, DatasetKind::Subs, DatasetKind::SubsOnly] {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of temporary dataset file"
            )]
            let _ = fs::remove_file(self.path(kind));
        }
    }
}

/// Removes a temporary file on drop unless disarmed after atomic rename.
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of temporary archive file"
            )]
            let _ = fs::remove_file(p);
        }
    }
}

/// Deletes leftover `.suricata-*` temporary files and unreferenced immutable archives in
/// `lists/suricata/` from an interrupted prior run.
pub fn cleanup_and_sweep(lists_dir: &Path, referenced_rel_paths: &HashSet<String>) {
    let sweep_tmp = |dir: &Path| {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if s.starts_with(".suricata-") && (s.ends_with(".lst") || s.ends_with(".tar.gz.tmp")) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort startup cleanup of temporary files"
                )]
                let _ = fs::remove_file(entry.path());
            }
        }
    };
    sweep_tmp(lists_dir);
    let sub = lists_dir.join("suricata");
    sweep_tmp(&sub);
    let Ok(entries) = fs::read_dir(&sub) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s.ends_with(".tar.gz") && !s.starts_with('.') {
            let rel = format!("lists/suricata/{s}");
            if !referenced_rel_paths.contains(&rel) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort startup sweep of unreferenced archives"
                )]
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// True when `child` is a strict subdomain of `parent` (both reversed dotted names).
fn is_proper_descendant(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.starts_with(parent)
        && child.as_bytes().get(parent.len()) == Some(&b'.')
}

/// The blocks of a key that their own feed's exceptions exempt names below it from
/// ([`picket_rules::exclusion`]).
#[derive(Clone, Debug, Default)]
struct Narrowed {
    /// Their forms.
    flags: Flags,
    /// The first exempt names, reversed.
    names: Vec<String>,
}

impl Narrowed {
    /// Those of set `idx`, when no rule of the set has any other condition.
    fn of(rich: &RichSegment, idx: u32) -> Option<Narrowed> {
        let mut out = Narrowed::default();
        for &r in rich.set(idx) {
            let rule = rich.rule(r)?.to_rich_rule();
            let (flags, except) = (rule.flags, rule.except.clone());
            let only = RichRule {
                flags,
                except: except.clone(),
                ..RichRule::default()
            };
            if except.is_empty() || rule != only {
                return None;
            }
            out.flags |= flags;
            let named = [&except.exact, &except.below, &except.subtree, &except.ordinary];
            let globs = except.globs.iter().map(|g| picket_rules::name::reverse_dotted(g));
            out.names
                .extend(named.into_iter().flatten().map(RuleName::reversed).chain(globs));
        }
        out.names.truncate(MAX_INTERFERING);
        Some(out)
    }
}

/// Exempt names, or keys below one, that a narrowed key's report names.
const MAX_INTERFERING: usize = 16;

/// Whether a key's plain rules cover its exact name, and its subtree, below ancestors with `up`;
/// `narrowed`: its blocks with holes in their subtree, which hold for the name alone.
fn plain_emits(purpose: BundlePurpose, flags: Flags, narrowed: Flags, up: Flags) -> (bool, bool) {
    match purpose {
        BundlePurpose::Block => {
            let exact = decide_keys(flags.union(narrowed), up).is_some_and(|d| !d.level.is_allow());
            let subs = decide_keys(Flags::NONE, flags.union(up)).is_some_and(|d| !d.level.is_allow());
            (exact, subs)
        }
        BundlePurpose::Allow => {
            let exact = !flags.exact().is_empty() || !up.subs().is_empty();
            let subs = !flags.subs().is_empty() || !up.subs().is_empty();
            (exact, subs)
        }
        _ => (false, false),
    }
}

struct PendingKey {
    rev_key: String,
    /// Exclusive upper bound of every descendant (`format!("{rev_key}/")`, since `'/' == '.' + 1`).
    hi: String,
    flags: Flags,
    rich_affected: bool,
    descendant_interfered: bool,
    interfering_descendants: Vec<String>,
    emit_exact: bool,
    emit_subs: bool,
}

/// Single-pass laminar interval-stack classifier over sorted reversed domain keys.
///
/// Because `[k, "{k}/")` intervals are strictly nested in ASCII order (even when `'-'` sits
/// between a parent and its `'.'` children), each key is visited once in O(N) time and O(depth)
/// memory, resolving both inherited parent flags and descendant exceptions/rich rules.
struct DomainEmitter {
    purpose: BundlePurpose,
    stack: Vec<PendingKey>,
    has_override_patterns: bool,
    patterns: Option<Arc<PatternSegment>>,
    rich: Option<Arc<RichSegment>>,
    stats: SuricataStats,
    coverage: CoverageCandidates,
}

impl DomainEmitter {
    fn new(
        purpose: BundlePurpose,
        patterns: Option<Arc<PatternSegment>>,
        rich: Option<Arc<RichSegment>>,
        has_override_patterns: bool,
        omitted_patterns: u64,
    ) -> Self {
        let stats = SuricataStats {
            omitted_patterns,
            ..SuricataStats::default()
        };
        Self {
            purpose,
            stack: Vec::new(),
            has_override_patterns,
            rich,
            stats,
            coverage: CoverageCandidates {
                patterns: patterns.clone(),
                ..CoverageCandidates::default()
            },
            patterns,
        }
    }

    fn push(&mut self, rev_key: String, value: Value, sink: &mut dyn DomainSink) -> Result<()> {
        let mut flags = value.flags();
        // A dataset can't hold a subtree with holes: such a block keeps its exact name.
        let narrowed = self
            .rich
            .as_ref()
            .zip(value.rich_idx())
            .and_then(|(rich, idx)| Narrowed::of(rich, idx))
            .unwrap_or_default();
        if !narrowed.flags.is_empty() {
            flags = flags.without(Flags::HAS_RICH);
        }
        while self
            .stack
            .last()
            .is_some_and(|top| rev_key.as_str() >= top.hi.as_str())
        {
            if let Some(top) = self.stack.pop() {
                self.finalize(top, sink)?;
            }
        }
        let mut up = Flags::NONE;
        let mut ancestor_rich = false;
        let interferes = self.purpose == BundlePurpose::Block
            && (flags.intersects(Flags::ALL_ALLOW) || flags.contains(Flags::HAS_RICH));
        for entry in &mut self.stack {
            if is_proper_descendant(&rev_key, &entry.rev_key) {
                up = up.union(entry.flags);
                ancestor_rich |= entry.rich_affected;
                if interferes {
                    entry.descendant_interfered = true;
                    if entry.interfering_descendants.len() < MAX_INTERFERING {
                        entry.interfering_descendants.push(rev_key.clone());
                    }
                }
            }
        }
        let rich_affected = ancestor_rich || flags.contains(Flags::HAS_RICH);
        let (emit_exact, emit_subs) = if rich_affected {
            let own_plain_emits = match self.purpose {
                BundlePurpose::Block => {
                    decide_keys(flags, Flags::NONE).is_some_and(|d| !d.level.is_allow())
                        || decide_keys(Flags::NONE, flags).is_some_and(|d| !d.level.is_allow())
                }
                BundlePurpose::Allow => !flags.exact().is_empty() || !flags.subs().is_empty(),
                _ => false,
            };
            if flags.contains(Flags::HAS_RICH) || own_plain_emits {
                self.stats.omitted_rich = self.stats.omitted_rich.saturating_add(1);
                self.coverage.push_rich_key(rev_key.clone());
            }
            (false, false)
        } else {
            plain_emits(self.purpose, flags, narrowed.flags, up)
        };
        // The subtree goes unless another block covers it, and the report says why.
        let holes = !emit_subs && !rich_affected && narrowed.flags.intersects(Flags::ALL_SUBS);
        let hi = format!("{rev_key}/");
        self.stack.push(PendingKey {
            rev_key,
            hi,
            flags,
            rich_affected,
            descendant_interfered: holes,
            interfering_descendants: if holes { narrowed.names } else { Vec::new() },
            emit_exact,
            emit_subs: emit_subs || holes,
        });
        Ok(())
    }

    fn finish(&mut self, sink: &mut dyn DomainSink) -> Result<()> {
        while let Some(top) = self.stack.pop() {
            self.finalize(top, sink)?;
        }
        Ok(())
    }

    fn finalize(&mut self, item: PendingKey, sink: &mut dyn DomainSink) -> Result<()> {
        if !item.emit_exact && !item.emit_subs {
            return Ok(());
        }
        let Ok(rn) = RuleName::from_reversed(&item.rev_key) else {
            return Ok(());
        };
        let name = rn.as_str();
        if super::is_ip_host(name) {
            return Ok(());
        }
        let mut emit_exact = item.emit_exact;
        let mut emit_subs = item.emit_subs;
        if self.purpose == BundlePurpose::Block {
            if self.has_override_patterns {
                let mut narrowed = false;
                if emit_subs {
                    emit_subs = false;
                    narrowed = true;
                    self.stats.narrowed_subtrees = self.stats.narrowed_subtrees.saturating_add(1);
                }
                let mut matched_override: Option<String> = None;
                if emit_exact
                    && let Some(pats) = &self.patterns
                    && let Some(src) = pattern_overrides_name(pats, name)
                {
                    emit_exact = false;
                    matched_override = Some(src.clone());
                    self.stats.omitted_by_pattern = self.stats.omitted_by_pattern.saturating_add(1);
                    self.coverage
                        .push_omitted_by_pattern(item.rev_key.clone(), Some(src));
                }
                if narrowed {
                    let cause_pat = matched_override.or_else(|| {
                        self.patterns
                            .as_ref()
                            .and_then(|pats| pattern_overrides_name(pats, &format!("_.{name}")))
                    });
                    self.coverage.push_narrowed(
                        item.rev_key.clone(),
                        emit_exact,
                        NarrowCause::OverridingPattern(cause_pat),
                    );
                }
            } else if emit_subs && item.descendant_interfered {
                emit_subs = false;
                self.stats.narrowed_subtrees = self.stats.narrowed_subtrees.saturating_add(1);
                self.coverage.push_narrowed(
                    item.rev_key.clone(),
                    emit_exact,
                    NarrowCause::Descendants(item.interfering_descendants),
                );
            }
        }
        match (emit_exact, emit_subs) {
            (true, true) => {
                sink.emit(DatasetKind::Subs, &format!(".{name}"))?;
                self.stats.subs_domains = self.stats.subs_domains.saturating_add(1);
            }
            (true, false) => {
                sink.emit(DatasetKind::Exact, name)?;
                self.stats.exact_domains = self.stats.exact_domains.saturating_add(1);
            }
            (false, true) => {
                sink.emit(DatasetKind::SubsOnly, &format!(".{name}"))?;
                self.stats.subs_only_domains = self.stats.subs_only_domains.saturating_add(1);
            }
            (false, false) => {}
        }
        Ok(())
    }
}

fn pattern_can_override_block(p: &picket_bundle::patterns::Pattern) -> bool {
    p.flags().intersects(Flags::ALL_ALLOW) || p.rich_set().is_some()
}

fn has_overriding_pattern(pats: &PatternSegment) -> bool {
    (0..pats.len())
        .filter_map(|i| u32::try_from(i).ok().and_then(|idx| pats.get(idx)))
        .any(pattern_can_override_block)
}

fn pattern_overrides_name(pats: &PatternSegment, name: &str) -> Option<String> {
    let url = format!("http://{name}");
    let mut hit: Option<String> = None;
    pats.for_each_match(name.as_bytes(), url.as_bytes(), |_, p| {
        if hit.is_none() && pattern_can_override_block(p) {
            hit = Some(p.source().to_string());
        }
    });
    hit
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

/// Coalesces adjacent inclusive ranges and streams their minimal CIDR covers straight into
/// bounded Suricata rule chunks (at most `max_rules` chunks, each within [`MAX_CIDRS_PER_RULE`]
/// and [`MAX_IP_RULE_LINE_BYTES`]), stopping string allocation once the SID cap is reached.
struct BoundedIpCollector {
    overhead_bytes: usize,
    max_rules: usize,
    v4_open: Option<(u32, u32)>,
    v6_open: Option<(u128, u128)>,
    v4_chunks: Vec<Vec<String>>,
    v6_chunks: Vec<Vec<String>>,
    cur_family: Option<IpFamily>,
    cur_chunk: Vec<String>,
    cur_bytes: usize,
    emitted_v4: u64,
    emitted_v6: u64,
    omitted_cidrs: u64,
    omitted_cidr_samples: Vec<String>,
}

struct FinishedIps {
    v4_chunks: Vec<Vec<String>>,
    v6_chunks: Vec<Vec<String>>,
    emitted_v4: u64,
    emitted_v6: u64,
    omitted_cidrs: u64,
    omitted_cidr_samples: Vec<String>,
}

impl BoundedIpCollector {
    fn new(bundle: &str) -> Self {
        Self::with_limits(ip_rule_overhead(bundle), MAX_IP_RULES_PER_BUNDLE)
    }

    fn with_limits(overhead_bytes: usize, max_rules: usize) -> Self {
        Self {
            overhead_bytes,
            max_rules,
            v4_open: None,
            v6_open: None,
            v4_chunks: Vec::new(),
            v6_chunks: Vec::new(),
            cur_family: None,
            cur_chunk: Vec::new(),
            cur_bytes: overhead_bytes,
            emitted_v4: 0,
            emitted_v6: 0,
            omitted_cidrs: 0,
            omitted_cidr_samples: Vec::new(),
        }
    }

    fn committed_chunks(&self) -> usize {
        self.v4_chunks.len() + self.v6_chunks.len()
    }

    fn flush_current_chunk(&mut self) {
        if self.cur_chunk.is_empty() {
            return;
        }
        let chunk = std::mem::take(&mut self.cur_chunk);
        match self.cur_family {
            Some(IpFamily::V4) => self.v4_chunks.push(chunk),
            Some(IpFamily::V6) => self.v6_chunks.push(chunk),
            None => {}
        }
        self.cur_bytes = self.overhead_bytes;
    }

    fn record_omitted_cidr(&mut self, cidr: String) {
        self.omitted_cidrs = self.omitted_cidrs.saturating_add(1);
        if self.omitted_cidr_samples.len() < suricata_coverage::MAX_COVERAGE_ROWS {
            self.omitted_cidr_samples.push(cidr);
        }
    }

    fn push_cidr(&mut self, family: IpFamily, make_cidr: impl FnOnce() -> String) {
        if self.cur_family != Some(family) {
            self.flush_current_chunk();
            self.cur_family = Some(family);
        }
        if self.cur_chunk.is_empty() && self.committed_chunks() >= self.max_rules {
            self.record_omitted_cidr(make_cidr());
            return;
        }
        if !self.cur_chunk.is_empty()
            && self.cur_chunk.len() >= MAX_CIDRS_PER_RULE
            && self.committed_chunks() + 1 >= self.max_rules
        {
            self.record_omitted_cidr(make_cidr());
            return;
        }
        let cidr = make_cidr();
        let add = cidr.len() + usize::from(!self.cur_chunk.is_empty());
        if !self.cur_chunk.is_empty()
            && (self.cur_chunk.len() >= MAX_CIDRS_PER_RULE || self.cur_bytes + add > MAX_IP_RULE_LINE_BYTES)
        {
            if self.committed_chunks() + 1 >= self.max_rules {
                self.record_omitted_cidr(cidr);
                return;
            }
            self.flush_current_chunk();
        }
        self.cur_bytes += cidr.len() + usize::from(!self.cur_chunk.is_empty());
        self.cur_chunk.push(cidr);
        match family {
            IpFamily::V4 => self.emitted_v4 = self.emitted_v4.saturating_add(1),
            IpFamily::V6 => self.emitted_v6 = self.emitted_v6.saturating_add(1),
        }
    }

    fn emit_v4_range(&mut self, first: u32, last: u32) {
        for_each_v4_cidr(first, last, |addr, prefix| {
            self.push_cidr(IpFamily::V4, || {
                if prefix == 32 {
                    addr.to_string()
                } else {
                    format!("{addr}/{prefix}")
                }
            });
        });
    }

    fn emit_v6_range(&mut self, first: u128, last: u128) {
        for_each_v6_cidr(first, last, |addr, prefix| {
            self.push_cidr(IpFamily::V6, || {
                if prefix == 128 {
                    addr.to_string()
                } else {
                    format!("{addr}/{prefix}")
                }
            });
        });
    }

    fn push_v4(&mut self, first: u32, last: u32) {
        if let Some((of, ol)) = self.v4_open {
            if first >= of && u64::from(first) <= u64::from(ol) + 1 {
                self.v4_open = Some((of, ol.max(last)));
                return;
            }
            self.emit_v4_range(of, ol);
        }
        self.v4_open = Some((first, last));
    }

    fn push_v6(&mut self, first: u128, last: u128) {
        if let Some((f, l)) = self.v4_open.take() {
            self.emit_v4_range(f, l);
        }
        if let Some((of, ol)) = self.v6_open {
            if first >= of && (ol == u128::MAX || first <= ol.saturating_add(1)) {
                self.v6_open = Some((of, ol.max(last)));
                return;
            }
            self.emit_v6_range(of, ol);
        }
        self.v6_open = Some((first, last));
    }

    fn finish(mut self) -> FinishedIps {
        if let Some((f, l)) = self.v4_open.take() {
            self.emit_v4_range(f, l);
        }
        if let Some((f, l)) = self.v6_open.take() {
            self.emit_v6_range(f, l);
        }
        self.flush_current_chunk();
        FinishedIps {
            v4_chunks: self.v4_chunks,
            v6_chunks: self.v6_chunks,
            emitted_v4: self.emitted_v4,
            emitted_v6: self.emitted_v6,
            omitted_cidrs: self.omitted_cidrs,
            omitted_cidr_samples: self.omitted_cidr_samples,
        }
    }
}

/// Conservative non-address byte overhead of a generated Suricata IP rule line.
fn ip_rule_overhead(bundle: &str) -> usize {
    360 + bundle.len() * 2
}

/// Visits the minimal CIDR cover of an inclusive IPv4 range.
fn for_each_v4_cidr(mut first: u32, last: u32, mut f: impl FnMut(Ipv4Addr, u32)) {
    loop {
        let max_align = if first == 0 { 32 } else { first.trailing_zeros() };
        let rem = u64::from(last) - u64::from(first) + 1;
        let max_size = 63 - rem.leading_zeros();
        let host_bits = max_align.min(max_size);
        let prefix = 32 - host_bits;
        f(Ipv4Addr::from(first), prefix);
        let next = u64::from(first) + (1u64 << host_bits);
        if next > u64::from(last) {
            break;
        }
        let Ok(next_v4) = u32::try_from(next) else {
            break;
        };
        first = next_v4;
    }
}

/// Visits the minimal CIDR cover of an inclusive IPv6 range.
fn for_each_v6_cidr(mut first: u128, last: u128, mut f: impl FnMut(Ipv6Addr, u32)) {
    loop {
        if first == 0 && last == u128::MAX {
            f(Ipv6Addr::UNSPECIFIED, 0);
            break;
        }
        let max_align = if first == 0 {
            127
        } else {
            first.trailing_zeros().min(127)
        };
        let rem = (last - first) + 1;
        let max_size = 127 - rem.leading_zeros();
        let host_bits = max_align.min(max_size);
        let prefix = 128 - host_bits;
        f(Ipv6Addr::from(first), prefix);
        let span = 1u128 << host_bits;
        match first.checked_add(span) {
            Some(next) if next <= last => first = next,
            _ => break,
        }
    }
}

struct DomainProto {
    proto: &'static str,
    dst_net: &'static str,
    label: &'static str,
    flow_opt: &'static str,
    buf_kw: &'static str,
    lowercase: bool,
    sid_offset: u32,
}

// DNS uses `$HOME_NET any -> any any` so client queries to LAN resolvers (including Picket
// edge) and rogue external resolvers are both inspected, matching ET Open convention.
const DOMAIN_PROTOS: [DomainProto; 4] = [
    DomainProto {
        proto: "dns",
        dst_net: "any",
        label: "DNS",
        flow_opt: "",
        buf_kw: "dns.query;",
        lowercase: true,
        sid_offset: 0,
    },
    DomainProto {
        proto: "tls",
        dst_net: "$EXTERNAL_NET",
        label: "TLS SNI",
        flow_opt: "flow:to_server,established; ",
        buf_kw: "tls.sni;",
        lowercase: true,
        sid_offset: 3,
    },
    DomainProto {
        proto: "quic",
        dst_net: "$EXTERNAL_NET",
        label: "QUIC SNI",
        flow_opt: "flow:to_server; ",
        buf_kw: "quic.sni;",
        lowercase: true,
        sid_offset: 6,
    },
    DomainProto {
        proto: "http",
        dst_net: "$EXTERNAL_NET",
        label: "HTTP host",
        flow_opt: "flow:to_server,established; ",
        buf_kw: "http.host;",
        lowercase: false,
        sid_offset: 9,
    },
];

fn render_domain_rules(
    out: &mut String,
    bundle: &str,
    purpose: BundlePurpose,
    base_sid: u32,
    datasets: [(DatasetKind, DatasetMeta); 3],
) -> u64 {
    let is_allow = purpose == BundlePurpose::Allow;
    let verb = if is_allow { "allow" } else { "block" };
    let purpose_tag = purpose.as_str();
    let name_flowbit = if is_allow {
        "flowbits:set,picket.allow.name; flowbits:noalert;"
    } else {
        "flowbits:isnotset,picket.allow.name;"
    };
    let mut rules = 0u64;
    for p in &DOMAIN_PROTOS {
        let lc = if p.lowercase { "to_lowercase; " } else { "" };
        for (kind, meta) in datasets {
            if meta.count == 0 {
                continue;
            }
            let ds = dataset_name(bundle, kind.suffix());
            let file = format!("picket-{bundle}-{}.lst", kind.file_suffix());
            let memcap = dataset_memcap_mib(meta.count, meta.decoded_bytes);
            let hashsize = dataset_hashsize(meta.count);
            let sid = base_sid + p.sid_offset + kind.sid_offset();
            let dp = if kind == DatasetKind::Subs {
                "dotprefix; "
            } else {
                ""
            };
            let match_sub = if kind == DatasetKind::Exact {
                ""
            } else {
                ",match subdomain"
            };
            out.push_str(&format!(
                "alert {} $HOME_NET any -> {} any (msg:\"Picket [{bundle}] {} {verb} ({})\"; {}{} {lc}{dp}dataset:isset,{ds},type string{match_sub},load {file},memcap {memcap}mb,hashsize {hashsize}; {name_flowbit} metadata:picket_bundle {bundle}, picket_purpose {purpose_tag}; requires: version >= {MIN_SURICATA_VERSION}; sid:{sid}; rev:1;)\n",
                p.proto,
                p.dst_net,
                p.label,
                kind.label(),
                p.flow_opt,
                p.buf_kw,
            ));
            rules += 1;
        }
    }
    rules
}

fn render_ip_rules(
    out: &mut String,
    bundle: &str,
    purpose: BundlePurpose,
    base_sid: u32,
    v4_chunks: &[Vec<String>],
    v6_chunks: &[Vec<String>],
) -> u64 {
    let is_allow = purpose == BundlePurpose::Allow;
    let verb = if is_allow { "allow" } else { "block" };
    let purpose_tag = purpose.as_str();
    let ip_dedup_fb = dataset_name(bundle, "ip");
    let ip_flowbit = if is_allow {
        "flowbits:set,picket.allow.ip; flowbits:noalert;".to_string()
    } else {
        format!(
            "flowbits:isnotset,picket.allow.ip; flowbits:isnotset,{ip_dedup_fb}; flowbits:set,{ip_dedup_fb};"
        )
    };
    let mut rules = 0u64;
    let mut ip_idx = 0usize;
    for (fam_label, chunks) in [("IPv4", v4_chunks), ("IPv6", v6_chunks)] {
        for (chunk_no, chunk) in chunks.iter().enumerate() {
            let sid = base_sid + IP_SID_OFFSET + u32::try_from(ip_idx).unwrap_or(0);
            let addr_expr = if chunk.len() == 1 {
                chunk[0].clone()
            } else {
                format!("[{}]", chunk.join(","))
            };
            out.push_str(&format!(
                "alert ip $HOME_NET any <> {addr_expr} any (msg:\"Picket [{bundle}] {fam_label} {verb} ({})\"; {ip_flowbit} metadata:picket_bundle {bundle}, picket_purpose {purpose_tag}; requires: version >= {MIN_SURICATA_VERSION}; sid:{sid}; rev:1;)\n",
                chunk_no + 1,
            ));
            ip_idx += 1;
            rules += 1;
        }
    }
    rules
}

/// Renders `picket-<bundle>.rules` deterministically (no build timestamp) and returns the rule
/// text and total emitted rules.
fn render_rules_file(
    bundle: &str,
    purpose: BundlePurpose,
    base_sid: u32,
    datasets: [(DatasetKind, DatasetMeta); 3],
    v4_chunks: &[Vec<String>],
    v6_chunks: &[Vec<String>],
) -> (String, u64) {
    let mut out = String::new();
    out.push_str(&format!(
        "# Picket generated Suricata rules for bundle {bundle} ({})\n",
        purpose.as_str()
    ));
    out.push_str(&format!(
        "# Requires Suricata >= {MIN_SURICATA_VERSION} (dataset match subdomain)\n"
    ));
    out.push_str(&format!(
        "# SID block: {base_sid}..{}\n",
        base_sid + SID_BLOCK_SIZE - 1
    ));
    if purpose == BundlePurpose::Allow {
        out.push_str(
            "# Note: flowbits are flow-scoped (not transaction-scoped); an allow match on a\n\
             # multiplexed flow (e.g., TCP DNS or HTTP keep-alive) suppresses later Picket name\n\
             # alerts on that same flow until the flow expires.\n",
        );
    }
    let domain_rules = render_domain_rules(&mut out, bundle, purpose, base_sid, datasets);
    let ip_rules = render_ip_rules(&mut out, bundle, purpose, base_sid, v4_chunks, v6_chunks);
    (out, domain_rules + ip_rules)
}

/// Hashing `Write` adapter so `.tar.gz` bytes are hashed as they stream to disk (O(1) RAM).
struct HashingWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
        }
    }

    fn finish(mut self) -> io::Result<(W, String)> {
        self.inner.flush()?;
        Ok((self.inner, self.hasher.finalize().to_hex().to_string()))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Writes a deterministic POSIX USTAR `.tar.gz` (sorted names, zero mtime/uid/gid, mode 0644) to
/// `dest` and returns its BLAKE3 hex digest.
fn write_deterministic_tar_gz(
    dest: &Path,
    rules_name: &str,
    rules_text: &str,
    lst_files: &[(String, PathBuf)],
) -> Result<String> {
    let f = File::create(dest).with_context(|| format!("create {}", dest.display()))?;
    let hw = HashingWriter::new(BufWriter::with_capacity(64 * 1024, f));
    let mut gz = GzBuilder::new().mtime(0).write(hw, Compression::fast());

    // Build sorted entry list so archive byte order is strictly deterministic.
    enum EntrySrc<'a> {
        Mem(&'a [u8]),
        File(&'a Path),
    }
    let mut entries: Vec<(&str, EntrySrc<'_>)> = Vec::with_capacity(1 + lst_files.len());
    entries.push((rules_name, EntrySrc::Mem(rules_text.as_bytes())));
    for (name, path) in lst_files {
        entries.push((name.as_str(), EntrySrc::File(path.as_path())));
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));

    let zeros = [0u8; 512];
    for (name, src) in entries {
        match src {
            EntrySrc::Mem(bytes) => {
                let len = bytes.len() as u64;
                let hdr = crate::recovery::archive::ustar_header(name, len, 0o644)?;
                gz.write_all(&hdr)?;
                gz.write_all(bytes)?;
                let pad = crate::recovery::archive::ustar_padding(len);
                if pad > 0 {
                    gz.write_all(&zeros[..pad])?;
                }
            }
            EntrySrc::File(path) => {
                let mut src_f = File::open(path).with_context(|| format!("open {}", path.display()))?;
                let len = src_f.metadata()?.len();
                let hdr = crate::recovery::archive::ustar_header(name, len, 0o644)?;
                gz.write_all(&hdr)?;
                let copied = io::copy(&mut src_f, &mut gz)?;
                if copied != len {
                    bail!(
                        "temp dataset {} changed size while archiving ({copied} != {len})",
                        path.display()
                    );
                }
                let pad = crate::recovery::archive::ustar_padding(len);
                if pad > 0 {
                    gz.write_all(&zeros[..pad])?;
                }
            }
        }
    }

    // Standard tar end-of-archive marker: two 512-byte zero blocks.
    gz.write_all(&zeros)?;
    gz.write_all(&zeros)?;

    let hw = gz.finish()?;
    let (mut bw, digest) = hw.finish()?;
    bw.flush()?;
    bw.get_ref().sync_all()?;
    Ok(digest)
}

/// Allocates (or returns) `bundle`'s persistent 1,000-SID block inside `1,000,000–1,999,999`.
fn ensure_sid_block(tx: &rusqlite::Transaction<'_>, bundle: &str) -> Result<u32> {
    if let Some(base) = tx
        .query_row(
            "SELECT base_sid FROM suricata_sid_blocks WHERE bundle_id = ?1",
            [bundle],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
    {
        return u32::try_from(base).context("invalid base_sid in suricata_sid_blocks");
    }
    let mut used = HashSet::new();
    {
        let mut st = tx.prepare("SELECT base_sid FROM suricata_sid_blocks")?;
        let rows = st.query_map([], |r| r.get::<_, i64>(0))?;
        for r in rows {
            used.insert(r?);
        }
    }
    for slot in 0..MAX_SID_BLOCKS {
        let candidate = SID_RANGE_START + slot * SID_BLOCK_SIZE;
        if !used.contains(&i64::from(candidate)) {
            tx.execute(
                "INSERT INTO suricata_sid_blocks(bundle_id, base_sid) VALUES (?1, ?2)",
                params![bundle, i64::from(candidate)],
            )?;
            return Ok(candidate);
        }
    }
    bail!("all {MAX_SID_BLOCKS} Suricata SID blocks in 1,000,000–1,999,999 are allocated");
}

fn map_store_res<T>(reg: &KeyRegistry, view: &Arc<KeySetView>, r: crate::store::Result<T>) -> Result<T> {
    r.inspect_err(|e| {
        if e.is_damage() && Arc::ptr_eq(view, &reg.view(&view.bundle)) {
            reg.found_damage(&view.bundle, e);
        }
    })
    .with_context(|| format!("Suricata key set read for bundle {}", view.bundle))
}

/// Removes a bundle's generated Suricata archive and metadata row (and optionally its SID block
/// when `delete_sid` is true, i.e., when the bundle itself was deleted).
pub async fn remove_archive(state: &SharedState, bundle: &str, delete_sid: bool) -> Result<()> {
    let b = bundle.to_string();
    let old_path: Option<String> = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let prev: Option<String> = tx
                .query_row(
                    "SELECT path FROM suricata_lists WHERE bundle_id = ?1",
                    [&b],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute("DELETE FROM suricata_lists WHERE bundle_id = ?1", [&b])?;
            suricata_coverage::clear_bundle_in(&tx, &b)?;
            if delete_sid {
                tx.execute("DELETE FROM suricata_sid_blocks WHERE bundle_id = ?1", [&b])?;
            }
            tx.commit()?;
            Ok::<_, anyhow::Error>(prev)
        })
        .await?;
    if let Some(rel) = old_path {
        let path = state.data_dir.join(rel);
        tokio::task::spawn_blocking(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort removal of stale archive"
            )]
            let _ = fs::remove_file(path);
        })
        .await?;
    }
    Ok(())
}

/// Loads live `suricata_lists` stats by bundle id (for `BundleStatus`), filtering out any stale
/// rows whose incarnation, purpose, or opt-in no longer matches `bundles`.
pub fn stats_by_bundle(c: &Connection) -> Result<std::collections::HashMap<String, SuricataStats>> {
    let mut st = c.prepare(
        "SELECT s.bundle_id, s.stats_json
         FROM suricata_lists s
         JOIN bundles b ON b.id = s.bundle_id
         WHERE b.incarnation = s.incarnation
           AND b.purpose = s.purpose
           AND b.suricata_rules != 0",
    )?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = std::collections::HashMap::new();
    for r in rows {
        let (id, raw) = r?;
        if let Ok(v) = serde_json::from_str::<SuricataStats>(&raw) {
            out.insert(id, v);
        }
    }
    Ok(out)
}

/// Relative paths currently referenced by `suricata_lists` (for startup archive sweeping).
pub fn referenced_paths(c: &Connection) -> Result<HashSet<String>> {
    let mut st = c.prepare("SELECT path FROM suricata_lists")?;
    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = HashSet::new();
    for r in rows {
        out.insert(r?);
    }
    Ok(out)
}

/// Returns true when an opted-in bundle's published Suricata archive is missing, stale relative
/// to its live `(incarnation, purpose, head_id)`, or missing its file on disk.
pub fn needs_build(c: &Connection, data_dir: &Path, def: &BundleDef) -> Result<bool> {
    if !enabled(def) {
        return Ok(false);
    }
    let Some(live_inc) = crate::compiler::store::incarnation(c, &def.id)? else {
        return Ok(false);
    };
    let cur_head: Option<String> = c
        .query_row(
            "SELECT head_id FROM bundle_builds WHERE bundle_id = ?1 AND incarnation = ?2",
            params![&def.id, live_inc],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let row: Option<(i64, String, Option<String>, String)> = c
        .query_row(
            "SELECT incarnation, purpose, head_id, path FROM suricata_lists WHERE bundle_id = ?1",
            [&def.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((row_inc, row_purpose, row_head, rel_path)) = row else {
        return Ok(true);
    };
    if row_inc != live_inc || row_purpose != def.purpose.as_str() || row_head != cur_head {
        return Ok(true);
    }
    Ok(!data_dir.join(rel_path).try_exists().unwrap_or(false))
}

/// Returns bundle ids that currently have a `suricata_lists` row but are deleted or disabled.
pub async fn stale_bundles(state: &SharedState, model: &crate::config::model::Model) -> Vec<String> {
    let rows: Vec<String> = state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT bundle_id FROM suricata_lists")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter(|b| model.bundles.get(b).is_none_or(|d| !enabled(d)))
        .collect()
}

/// One bundle's generated Suricata ruleset build, executed in bounded heavy-lane steps.
enum SPhase {
    Setup,
    WalkKeys {
        walk: KeyWalk,
        emitter: Box<DomainEmitter>,
        datasets: TempDatasets,
    },
    WalkRuns {
        /// Next IP shard index to open (`0..=255` = `IpShardId::V4(i)`, `256` = `IpShardId::V6`).
        next_shard: u16,
        active: Option<(IpShardId, ShardRunWalk)>,
        emitter: Box<DomainEmitter>,
        datasets: TempDatasets,
        ips: Box<BoundedIpCollector>,
    },
    Done,
}

struct PrevArchiveRow {
    incarnation: i64,
    purpose: String,
    path: String,
    blake3: String,
    written_at: String,
}

pub struct SuricataJob {
    state: SharedState,
    bundle: String,
    phase: SPhase,
    purpose: BundlePurpose,
    incarnation: i64,
    head_id: Option<String>,
    base_sid: u32,
    view: Option<Arc<KeySetView>>,
    has_ip_shards: bool,
    skip_ips: bool,
    feed_names: std::collections::HashMap<String, String>,
    version_info: Option<Arc<crate::logs::replay::VersionInfo>>,
    _entry_pin: Option<crate::entries::Pin>,
}

impl SuricataJob {
    pub fn new(state: SharedState, bundle: &str) -> Self {
        Self {
            state,
            bundle: bundle.to_string(),
            phase: SPhase::Setup,
            purpose: BundlePurpose::Block,
            incarnation: 0,
            head_id: None,
            base_sid: 0,
            view: None,
            has_ip_shards: false,
            skip_ips: false,
            feed_names: std::collections::HashMap::new(),
            version_info: None,
            _entry_pin: None,
        }
    }

    /// Runs every step to completion (tests and direct callers).
    pub async fn run(mut self) -> Result<()> {
        while self.run_step().await? == Step::More {}
        Ok(())
    }

    async fn record_build_state(&self, status: &str, error: Option<String>) {
        if self.incarnation == 0 {
            return;
        }
        let b = self.bundle.clone();
        let inc = self.incarnation;
        let purpose = self.purpose.as_str().to_string();
        let status = status.to_string();
        let now = crate::util::ts(&self.state.clock.now());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort build-state persistence"
        )]
        let _ = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let cur: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT incarnation, purpose FROM bundles WHERE id = ?1",
                        [&b],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if cur.as_ref().is_some_and(|(ci, cp)| *ci == inc && cp == &purpose) {
                    suricata_coverage::set_build_state_in(
                        &tx,
                        &b,
                        inc,
                        &purpose,
                        &status,
                        error.as_deref(),
                        &now,
                    )?;
                    tx.commit()?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await;
    }

    async fn run_step(&mut self) -> Result<Step> {
        let phase = std::mem::replace(&mut self.phase, SPhase::Done);
        let res = match phase {
            SPhase::Setup => self.setup().await,
            SPhase::WalkKeys {
                walk,
                emitter,
                datasets,
            } => self.step_keys(walk, *emitter, datasets).await,
            SPhase::WalkRuns {
                next_shard,
                active,
                emitter,
                datasets,
                ips,
            } => self.step_runs(next_shard, active, *emitter, datasets, *ips).await,
            SPhase::Done => Ok(SPhase::Done),
        };
        match res {
            Ok(next) => {
                self.phase = next;
                Ok(if matches!(self.phase, SPhase::Done) {
                    Step::Done
                } else {
                    Step::More
                })
            }
            Err(e) => {
                self.phase = SPhase::Done;
                self.record_build_state("failed", Some(format!("{e:#}"))).await;
                Err(e)
            }
        }
    }

    async fn setup(&mut self) -> Result<SPhase> {
        let model = self.state.config.model().await?;
        let Some(def) = model.bundles.get(&self.bundle).cloned() else {
            remove_archive(&self.state, &self.bundle, true).await?;
            return Ok(SPhase::Done);
        };
        if !enabled(&def) {
            remove_archive(&self.state, &self.bundle, false).await?;
            return Ok(SPhase::Done);
        }
        self.purpose = def.purpose;
        self.feed_names = model
            .feeds
            .values()
            .map(|f| (f.id.clone(), f.name.clone()))
            .collect();

        // If the bundle's keyset is damaged, preserve any previous published archive and coverage
        // rather than publishing a partial or empty replacement, and record build failure state.
        if let Some(why) = self.state.keys.damage(&self.bundle) {
            let b_inc = self.bundle.clone();
            if let Ok(Some(inc)) = self
                .state
                .db
                .read(move |c| crate::compiler::store::incarnation(c, &b_inc).map_err(anyhow::Error::from))
                .await
            {
                self.incarnation = inc;
            }
            self.record_build_state("failed", Some(format!("bundle key set damaged: {why}")))
                .await;
            tracing::warn!(
                bundle = %self.bundle,
                why = %why,
                "skipping Suricata ruleset build while bundle key set is damaged"
            );
            return Ok(SPhase::Done);
        }

        let b = self.bundle.clone();
        let meta = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let Some(incarnation) = crate::compiler::store::incarnation(&tx, &b)? else {
                    return Ok::<_, anyhow::Error>(None);
                };
                type HeadRow = (Option<String>, Option<String>, String, Option<String>);
                let head: Option<HeadRow> = tx
                    .query_row(
                        "SELECT b.head_id, v.heads_json, b.status, b.error
                         FROM bundle_builds b
                         LEFT JOIN bundle_versions v
                           ON v.bundle_id = b.bundle_id AND v.head_id = b.head_id
                         WHERE b.bundle_id = ?1 AND b.incarnation = ?2",
                        params![&b, incarnation],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let base_sid = ensure_sid_block(&tx, &b)?;
                tx.commit()?;
                Ok(Some((incarnation, head, base_sid)))
            })
            .await?;

        let Some((incarnation, head_row, base_sid)) = meta else {
            remove_archive(&self.state, &self.bundle, true).await?;
            return Ok(SPhase::Done);
        };
        self.incarnation = incarnation;
        self.base_sid = base_sid;
        let (head_id, heads_json, build_status, build_error) = match head_row {
            Some((hid, hj, st, err)) => (hid, hj, Some(st), err),
            None => (None, None, None, None),
        };
        self.head_id = head_id.clone();

        // If the bundle has source feeds whose first compile has not succeeded yet, stay in
        // `pending` while waiting — or record `failed` if the first compile failed — rather than
        // publishing a misleading empty archive; `bundle_built` triggers us once a compile commits.
        let Some(hid) = head_id else {
            let has_compiled_feeds =
                crate::compiler::spec::Spec::of(&def, &model).has_edge_bundle() && !def.feeds.is_empty();
            if has_compiled_feeds && build_status.as_deref() != Some("ok") {
                if build_status.as_deref() == Some("failed") {
                    let msg = build_error
                        .as_deref()
                        .unwrap_or("bundle build failed before a Suricata ruleset could be generated");
                    self.record_build_state("failed", Some(msg.to_string())).await;
                } else {
                    self.record_build_state("pending", None).await;
                }
                return Ok(SPhase::Done);
            }
            let datasets = TempDatasets::new(super::dir(&self.state.data_dir), &self.bundle);
            self.publish(
                SuricataStats::default(),
                CoverageCandidates::default(),
                datasets,
                BoundedIpCollector::new(&self.bundle),
            )
            .await?;
            return Ok(SPhase::Done);
        };

        // Load pinned version info so omitted/narrowed rules can be attributed to their exact
        // source feeds and literal lines without racing feed retention.
        {
            let b_ver = self.bundle.clone();
            let hid_ver = hid.clone();
            let model_ver = model.clone();
            let entries = self.state.entries.clone();
            if let Ok(Ok(vi)) = self
                .state
                .db
                .read(move |c| crate::logs::replay::load_version(c, &entries, &b_ver, &hid_ver, &model_ver))
                .await
            {
                self._entry_pin = Some(crate::compiler::spec::snapshot(&self.state.entries, &vi.spec).pin);
                self.version_info = Some(Arc::new(vi));
            }
        }

        let Some(raw_head) = heads_json else {
            bail!(
                "bundle {} committed head {hid} has no bundle_versions.heads_json",
                self.bundle
            );
        };
        let head: Head = serde_json::from_str(&raw_head)
            .with_context(|| format!("parse head.json for bundle {} head {hid}", self.bundle))?;

        // Never interpret a head compiled under an old purpose (e.g. a block bundle switched to
        // allow whose new build has not yet committed). `serve.rs` already withholds mismatched
        // archives until the new head compiles.
        let purpose_matches = matches!(
            (head.purpose, self.purpose),
            (picket_rules::matcher::BundlePurpose::Block, BundlePurpose::Block)
                | (picket_rules::matcher::BundlePurpose::Allow, BundlePurpose::Allow)
        );
        if !purpose_matches {
            tracing::warn!(
                bundle = %self.bundle,
                head_purpose = ?head.purpose,
                bundle_purpose = self.purpose.as_str(),
                "deferring Suricata ruleset build until bundle compiles for its current purpose"
            );
            self.record_build_state("pending", None).await;
            return Ok(SPhase::Done);
        }

        let has_key_shards = !head.shards.is_empty() || !head.cold_shards.is_empty();
        self.has_ip_shards = !head.ip_shards.is_empty();
        self.skip_ips = self.purpose == BundlePurpose::Block
            && head.ip_pattern_classes.iter().any(|cls| cls.defeats_set_hit());

        // Load compiled pattern metadata if the head has `patterns.bin`.
        let mut patterns: Option<Arc<PatternSegment>> = None;
        let mut has_override = false;
        let mut omitted_patterns = 0u64;
        if let Some(pat_blob) = head.segments.get("patterns.bin").cloned() {
            let dd = self.state.data_dir.clone();
            let budget = head.pattern_budget;
            let parsed = tokio::task::spawn_blocking(move || -> Result<PatternSegment> {
                let blob_path = crate::blobs::path(&dd, &pat_blob)?;
                let bytes = fs::read(&blob_path).with_context(|| format!("read {}", blob_path.display()))?;
                verify_blob(&bytes, &pat_blob)?;
                PatternSegment::from_bytes(&bytes, budget).map_err(|e| anyhow!("patterns.bin: {e:?}"))
            })
            .await??;
            omitted_patterns = parsed.len() as u64;
            if self.purpose == BundlePurpose::Block {
                has_override = has_overriding_pattern(&parsed);
            }
            patterns = Some(Arc::new(parsed));
        }

        let rich = match head.segment(RICH) {
            Some(id) if self.purpose == BundlePurpose::Block => {
                let (dd, id) = (self.state.data_dir.clone(), id.to_string());
                let parsed = tokio::task::spawn_blocking(move || -> Result<Arc<RichSegment>> {
                    let bytes = fs::read(crate::blobs::path(&dd, &id)?).context("read rich.json")?;
                    load_rich(&id, &bytes).map_err(|e| anyhow!("rich.json: {e:?}"))
                })
                .await??;
                Some(parsed)
            }
            _ => None,
        };

        // Pin one immutable key-set view for the entire walk.
        let reg = self.state.keys.registry().clone();
        let view = reg.view(&self.bundle);
        let emitter = DomainEmitter::new(self.purpose, patterns, rich, has_override, omitted_patterns);
        let datasets = TempDatasets::new(super::dir(&self.state.data_dir), &self.bundle);

        if has_key_shards {
            let walk = map_store_res(&reg, &view, view.walk(""))?;
            self.view = Some(view);
            Ok(SPhase::WalkKeys {
                walk,
                emitter: Box::new(emitter),
                datasets,
            })
        } else if self.has_ip_shards {
            self.view = Some(view);
            Ok(SPhase::WalkRuns {
                next_shard: 0,
                active: None,
                emitter: Box::new(emitter),
                datasets,
                ips: Box::new(BoundedIpCollector::new(&self.bundle)),
            })
        } else {
            self.publish(
                emitter.stats,
                emitter.coverage,
                datasets,
                BoundedIpCollector::new(&self.bundle),
            )
            .await?;
            Ok(SPhase::Done)
        }
    }

    async fn step_keys(
        &mut self,
        mut walk: KeyWalk,
        mut emitter: DomainEmitter,
        mut datasets: TempDatasets,
    ) -> Result<SPhase> {
        let reg = self.state.keys.registry().clone();
        let view = self
            .view
            .clone()
            .ok_or_else(|| anyhow!("missing pinned key-set view"))?;
        let (walk, emitter, datasets, done) = tokio::task::spawn_blocking(move || {
            let mut n = 0usize;
            while n < KEYS_PER_STEP {
                match map_store_res(&reg, &view, walk.pull())? {
                    Some((rev_key, rec)) => {
                        emitter.push(rev_key, Value::from_stored(rec.value), &mut datasets)?;
                        n += 1;
                    }
                    None => {
                        emitter.finish(&mut datasets)?;
                        datasets.flush_all()?;
                        return Ok::<_, anyhow::Error>((walk, emitter, datasets, true));
                    }
                }
            }
            Ok((walk, emitter, datasets, false))
        })
        .await??;

        if !done {
            return Ok(SPhase::WalkKeys {
                walk,
                emitter: Box::new(emitter),
                datasets,
            });
        }
        if !self.has_ip_shards {
            self.publish(
                emitter.stats,
                emitter.coverage,
                datasets,
                BoundedIpCollector::new(&self.bundle),
            )
            .await?;
            return Ok(SPhase::Done);
        }
        Ok(SPhase::WalkRuns {
            next_shard: 0,
            active: None,
            emitter: Box::new(emitter),
            datasets,
            ips: Box::new(BoundedIpCollector::new(&self.bundle)),
        })
    }

    async fn step_runs(
        &mut self,
        mut next_shard: u16,
        mut active: Option<(IpShardId, ShardRunWalk)>,
        mut emitter: DomainEmitter,
        datasets: TempDatasets,
        mut ips: BoundedIpCollector,
    ) -> Result<SPhase> {
        let reg = self.state.keys.registry().clone();
        let view = self
            .view
            .clone()
            .ok_or_else(|| anyhow!("missing pinned key-set view"))?;
        let purpose = self.purpose;
        let skip_ips = self.skip_ips;

        let (next_shard, active, emitter, ips, done) = tokio::task::spawn_blocking(move || {
            let mut processed = 0usize;
            while processed < IP_RUNS_PER_STEP {
                if active.is_none() {
                    if next_shard > 256 {
                        return Ok::<_, anyhow::Error>((next_shard, None, emitter, ips, true));
                    }
                    let shard = if let Ok(octet) = u8::try_from(next_shard) {
                        IpShardId::V4(octet)
                    } else {
                        IpShardId::V6
                    };
                    next_shard += 1;
                    let walk = map_store_res(&reg, &view, view.walk_runs_of(shard))?;
                    active = Some((shard, walk));
                }
                if let Some((shard, ref mut walk)) = active {
                    match map_store_res(&reg, &view, walk.pull())? {
                        Some(run) => {
                            classify_run(
                                shard,
                                run,
                                purpose,
                                skip_ips,
                                &mut ips,
                                &mut emitter.stats,
                                &mut emitter.coverage,
                            );
                            processed += 1;
                        }
                        None => {
                            active = None;
                        }
                    }
                }
            }
            Ok((next_shard, active, emitter, ips, false))
        })
        .await??;

        if !done {
            return Ok(SPhase::WalkRuns {
                next_shard,
                active,
                emitter: Box::new(emitter),
                datasets,
                ips: Box::new(ips),
            });
        }

        self.publish(emitter.stats, emitter.coverage, datasets, ips)
            .await?;
        Ok(SPhase::Done)
    }

    async fn publish(
        &self,
        mut stats: SuricataStats,
        mut candidates: CoverageCandidates,
        datasets: TempDatasets,
        ips: BoundedIpCollector,
    ) -> Result<()> {
        let bundle = self.bundle.clone();
        let purpose = self.purpose;
        let base_sid = self.base_sid;
        let inc = self.incarnation;
        let purpose_str = purpose.as_str().to_string();
        let data_dir = self.state.data_dir.clone();

        let prev_row: Option<PrevArchiveRow> = {
            let b = bundle.clone();
            self.state
                .db
                .read(move |c| {
                    c.query_row(
                        "SELECT incarnation, purpose, path, blake3, written_at
                         FROM suricata_lists WHERE bundle_id = ?1",
                        [&b],
                        |r| {
                            Ok(PrevArchiveRow {
                                incarnation: r.get(0)?,
                                purpose: r.get(1)?,
                                path: r.get(2)?,
                                blake3: r.get(3)?,
                                written_at: r.get(4)?,
                            })
                        },
                    )
                    .optional()
                    .map_err(anyhow::Error::from)
                })
                .await?
        };

        let ds_metas = [
            (DatasetKind::Exact, datasets.meta(DatasetKind::Exact)),
            (DatasetKind::Subs, datasets.meta(DatasetKind::Subs)),
            (DatasetKind::SubsOnly, datasets.meta(DatasetKind::SubsOnly)),
        ];
        let lst_files: Vec<(String, PathBuf)> = ds_metas
            .iter()
            .filter(|(_, m)| m.count > 0)
            .map(|(k, _)| {
                (
                    format!("picket-{bundle}-{}.lst", k.file_suffix()),
                    datasets.path(*k),
                )
            })
            .collect();
        let rules_name = format!("picket-{bundle}.rules");
        let bundle_bg = bundle.clone();
        let dd_bg = data_dir.clone();

        // Render rules, assemble deterministic `.tar.gz`, and publish to its immutable
        // content-addressed path off the async runtime.
        let (stats, rel_path, blake3, wrote_new_file, omitted_cidr_samples) = tokio::task::spawn_blocking(
            move || -> Result<(SuricataStats, String, String, bool, Vec<String>)> {
                let finished = ips.finish();
                stats.ipv4_cidrs = finished.emitted_v4;
                stats.ipv6_cidrs = finished.emitted_v6;
                stats.omitted_ip_cidrs = finished.omitted_cidrs;
                stats.base_sid = base_sid;
                stats.end_sid = base_sid + SID_BLOCK_SIZE - 1;

                let (rules_text, rule_count) = render_rules_file(
                    &bundle_bg,
                    purpose,
                    base_sid,
                    ds_metas,
                    &finished.v4_chunks,
                    &finished.v6_chunks,
                );
                stats.rules = rule_count;

                let dir = archive_dir(&dd_bg);
                crate::util::ensure_dir(&dir)?;
                let temp_path = dir.join(format!(
                    ".suricata-{bundle_bg}-{}.tar.gz.tmp",
                    crate::util::random_hex(8)
                ));
                let mut guard = TempFileGuard::new(temp_path.clone());
                let digest = write_deterministic_tar_gz(&temp_path, &rules_name, &rules_text, &lst_files)?;
                // Hold `datasets` alive until tar assembly finishes.
                drop(datasets);

                let rel = archive_rel_path(&bundle_bg, &digest);
                let final_path = dd_bg.join(&rel);
                let already_present = File::open(&final_path)
                    .ok()
                    .and_then(|f| super::stream_blake3(io::BufReader::new(f)).ok())
                    .as_deref()
                    == Some(digest.as_str());
                if already_present {
                    return Ok((stats, rel, digest, false, finished.omitted_cidr_samples));
                }
                fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o640))?;
                fs::rename(&temp_path, &final_path).with_context(|| {
                    format!("replace {} with {}", final_path.display(), temp_path.display())
                })?;
                crate::util::fsync_dir(&dir)?;
                guard.disarm();
                Ok((stats, rel, digest, true, finished.omitted_cidr_samples))
            },
        )
        .await??;

        let sampled_sid_cap = omitted_cidr_samples.len() as u64;
        for cidr in omitted_cidr_samples {
            candidates.push_sid_cap_cidr(cidr);
        }
        candidates.omitted_sid_cap_dropped = candidates
            .omitted_sid_cap_dropped
            .saturating_add(stats.omitted_ip_cidrs.saturating_sub(sampled_sid_cap));

        let omitted_patterns = stats.omitted_patterns;
        let has_any_coverage = omitted_patterns > 0 || candidates.has_any();

        let resolved = if has_any_coverage {
            let entries = self.state.entries.clone();
            let vi = self.version_info.clone();
            let feed_names = self.feed_names.clone();
            let archive_b3 = blake3.clone();
            self.state
                .db
                .read(move |c| {
                    let view = vi
                        .as_ref()
                        .map(|v| crate::compiler::source::View::new(&entries, &v.spec, &v.runs));
                    Ok::<_, anyhow::Error>(suricata_coverage::resolve_coverage(
                        c,
                        view.as_ref(),
                        &feed_names,
                        purpose,
                        &candidates,
                        omitted_patterns,
                        &archive_b3,
                    ))
                })
                .await?
        } else {
            suricata_coverage::empty_resolved_coverage(&blake3)
        };
        let coverage_rows = resolved.rows;
        let coverage_revision = resolved.revision;
        let coverage_totals_json = serde_json::to_string(&resolved.totals)?;

        let stats_json = serde_json::to_string(&stats)?;
        let now = crate::util::ts(&self.state.clock.now());
        let same_published_archive = prev_row.as_ref().is_some_and(|r| {
            r.incarnation == inc
                && r.purpose == purpose_str
                && r.blake3 == blake3
                && r.path == rel_path
                && !wrote_new_file
        });
        let written_at = if same_published_archive {
            prev_row
                .as_ref()
                .map(|r| r.written_at.clone())
                .unwrap_or_else(|| now.clone())
        } else {
            now.clone()
        };

        let b = self.bundle.clone();
        let head_id = self.head_id.clone();
        let rel_db = rel_path.clone();
        let blake3_db = blake3.clone();
        let (committed, replaced_path) = self
            .state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                let still_live: Option<(i64, String, i64)> = tx
                    .query_row(
                        "SELECT incarnation, purpose, suricata_rules FROM bundles WHERE id = ?1",
                        [&b],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let active = still_live.is_some_and(|(cur_inc, cur_purpose, cur_enabled)| {
                    cur_inc == inc && cur_purpose == purpose_str && cur_enabled != 0
                });
                if !active {
                    return Ok::<_, anyhow::Error>((false, None));
                }
                let prev_tx: Option<(i64, String, String, String)> = tx
                    .query_row(
                        "SELECT incarnation, purpose, path, coverage_revision
                         FROM suricata_lists WHERE bundle_id = ?1",
                        [&b],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let same_coverage = prev_tx.as_ref().is_some_and(|(p_inc, p_purp, _, p_rev)| {
                    *p_inc == inc && *p_purp == purpose_str && *p_rev == coverage_revision
                });
                let prev_path = prev_tx.map(|(_, _, p, _)| p);
                tx.execute(
                    "INSERT INTO suricata_lists(
                        bundle_id, incarnation, path, purpose, head_id, blake3,
                        coverage_revision, coverage_totals_json, written_at, stats_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(bundle_id) DO UPDATE SET incarnation = ?2, path = ?3, purpose = ?4,
                       head_id = ?5, blake3 = ?6, coverage_revision = ?7,
                       coverage_totals_json = ?8, written_at = ?9, stats_json = ?10",
                    params![
                        b,
                        inc,
                        rel_db,
                        purpose_str,
                        head_id,
                        blake3_db,
                        coverage_revision,
                        coverage_totals_json,
                        written_at,
                        stats_json,
                    ],
                )?;
                if !same_coverage {
                    suricata_coverage::write_coverage_in(&tx, &b, inc, &coverage_revision, &coverage_rows)?;
                }
                suricata_coverage::set_build_state_in(&tx, &b, inc, &purpose_str, "ready", None, &now)?;
                tx.commit()?;
                let old = prev_path.filter(|p| p != &rel_db);
                Ok((true, old))
            })
            .await?;

        if committed {
            if let Some(old_rel) = replaced_path {
                let old_path = data_dir.join(old_rel);
                let cleanup = tokio::task::spawn_blocking(move || {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort removal of superseded immutable archive"
                    )]
                    let _ = fs::remove_file(old_path);
                })
                .await;
                #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup task join")]
                let _ = cleanup;
            }
        } else if wrote_new_file {
            // The bundle was deleted, recreated, changed purpose, or turned off while building:
            // remove the newly written immutable archive if no row references it.
            let rel_chk = rel_path.clone();
            let referenced: bool = self
                .state
                .db
                .read(move |c| {
                    let n: i64 = c.query_row(
                        "SELECT count(*) FROM suricata_lists WHERE path = ?1",
                        [&rel_chk],
                        |r| r.get(0),
                    )?;
                    Ok::<_, anyhow::Error>(n > 0)
                })
                .await
                .unwrap_or(true);
            if !referenced {
                let orphan = data_dir.join(rel_path);
                let cleanup = tokio::task::spawn_blocking(move || {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup of unreferenced archive"
                    )]
                    let _ = fs::remove_file(orphan);
                })
                .await;
                #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup task join")]
                let _ = cleanup;
            }
        }
        Ok(())
    }
}

fn classify_run(
    shard: IpShardId,
    run: Run,
    purpose: BundlePurpose,
    skip_ips: bool,
    ips: &mut BoundedIpCollector,
    stats: &mut SuricataStats,
    coverage: &mut CoverageCandidates,
) {
    let flags = run.value.flags();
    let is_v4 = matches!(shard, IpShardId::V4(_));
    if flags.contains(Flags::HAS_RICH) {
        stats.omitted_rich_ips = stats.omitted_rich_ips.saturating_add(1);
        if let Some(range) = ip_range_from_run(is_v4, run.first, run.last) {
            coverage.push_rich_ip(range);
        }
        return;
    }
    let emit = match purpose {
        BundlePurpose::Block => decide_keys(flags, Flags::NONE).is_some_and(|d| !d.level.is_allow()),
        BundlePurpose::Allow => !flags.and(Flags::ALL_LEVELS).is_empty(),
        _ => false,
    };
    if !emit {
        return;
    }
    if skip_ips {
        stats.omitted_ip_runs = stats.omitted_ip_runs.saturating_add(1);
        if let Some(range) = ip_range_from_run(is_v4, run.first, run.last) {
            coverage.push_pattern_ip(range);
        }
        return;
    }
    match shard {
        IpShardId::V4(_) => {
            if let (Ok(f), Ok(l)) = (u32::try_from(run.first), u32::try_from(run.last)) {
                ips.push_v4(f, l);
            }
        }
        IpShardId::V6 => {
            ips.push_v6(run.first, run.last);
        }
    }
}

impl HeavyJob for SuricataJob {
    fn kind(&self) -> &str {
        "suricata_list"
    }

    fn target(&self) -> &str {
        &self.bundle
    }

    fn step(&mut self) -> BoxFuture<'_, Result<Step>> {
        Box::pin(self.run_step())
    }

    fn supersedable(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemSink {
        exact: Vec<String>,
        subs: Vec<String>,
        subs_only: Vec<String>,
    }

    impl DomainSink for MemSink {
        fn emit(&mut self, kind: DatasetKind, value: &str) -> Result<()> {
            match kind {
                DatasetKind::Exact => self.exact.push(value.to_string()),
                DatasetKind::Subs => self.subs.push(value.to_string()),
                DatasetKind::SubsOnly => self.subs_only.push(value.to_string()),
            }
            Ok(())
        }
    }

    #[test]
    fn laminar_stack_handles_hyphens_exceptions_subdomains_and_rich() {
        let mut emitter = DomainEmitter::new(BundlePurpose::Block, None, None, false, 0);
        let mut sink = MemSink::default();
        // Input in strict ASCII reversed-domain order (note '-' (45) < '.' (46)).
        let keys = [
            ("com.apexonly", Flags::B_EXACT | Flags::B_SUBS | Flags::A_EXACT),
            ("com.example", Flags::B_EXACT | Flags::B_SUBS),
            ("com.example-bad", Flags::B_EXACT),
            ("com.example.good", Flags::A_EXACT | Flags::A_SUBS),
            ("com.example.good.evil", Flags::IMP_B_EXACT | Flags::IMP_B_SUBS),
            ("com.example.onlysubs", Flags::B_SUBS),
            ("com.plain", Flags::B_EXACT | Flags::B_SUBS),
            ("com.rich", Flags::B_EXACT | Flags::B_SUBS | Flags::HAS_RICH),
            ("com.subonly", Flags::B_SUBS),
            ("4.3.2.1", Flags::B_EXACT),
        ];
        for (k, f) in keys {
            emitter.push(k.to_string(), Value::new(f, 0), &mut sink).unwrap();
        }
        emitter.finish(&mut sink).unwrap();

        assert_eq!(sink.exact, vec!["example-bad.com", "example.com"]);
        assert_eq!(
            sink.subs,
            vec![".evil.good.example.com", ".onlysubs.example.com", ".plain.com",]
        );
        assert_eq!(sink.subs_only, vec![".apexonly.com", ".subonly.com"]);
        assert_eq!(emitter.stats.narrowed_subtrees, 1);
        assert_eq!(emitter.stats.omitted_rich, 1);
    }

    #[test]
    fn allow_bundle_emits_any_level_flags() {
        let mut emitter = DomainEmitter::new(BundlePurpose::Allow, None, None, false, 0);
        let mut sink = MemSink::default();
        for (k, f) in [
            ("com.both", Flags::B_EXACT | Flags::B_SUBS),
            ("com.exact", Flags::A_EXACT),
            ("com.rich", Flags::B_EXACT | Flags::HAS_RICH),
            ("com.subs", Flags::B_SUBS),
        ] {
            emitter.push(k.to_string(), Value::new(f, 0), &mut sink).unwrap();
        }
        emitter.finish(&mut sink).unwrap();
        assert_eq!(sink.exact, vec!["exact.com"]);
        assert_eq!(sink.subs, vec![".both.com"]);
        assert_eq!(sink.subs_only, vec![".subs.com"]);
        assert_eq!(emitter.stats.omitted_rich, 1);
    }

    #[test]
    fn dataset_names_fit_suricata_63_byte_limit() {
        let long = "a".repeat(128);
        for suffix in ["exact", "subs", "subonly"] {
            let name = dataset_name(&long, suffix);
            assert!(name.len() <= 63, "{name} ({})", name.len());
        }
        assert_ne!(
            dataset_name("my-bundle", "subs"),
            dataset_name("my_bundle", "subs"),
            "distinct bundle ids with punctuation must not collide"
        );
    }

    #[test]
    fn cidr_cover_and_coalescing_are_exact_and_bounded() {
        let mut c = BoundedIpCollector::new("sec");
        // 192.0.2.0..=192.0.2.3 + adjacent 192.0.2.4..=192.0.2.7 => 192.0.2.0/29
        c.push_v4(
            u32::from(Ipv4Addr::new(192, 0, 2, 0)),
            u32::from(Ipv4Addr::new(192, 0, 2, 3)),
        );
        c.push_v4(
            u32::from(Ipv4Addr::new(192, 0, 2, 4)),
            u32::from(Ipv4Addr::new(192, 0, 2, 7)),
        );
        // Non-aligned 198.51.100.1..=198.51.100.6 => /32, /31, /31, /32
        c.push_v4(
            u32::from(Ipv4Addr::new(198, 51, 100, 1)),
            u32::from(Ipv4Addr::new(198, 51, 100, 6)),
        );
        // IPv6 single + /126
        let v6a = u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap());
        let v6b = u128::from("2001:db8::3".parse::<Ipv6Addr>().unwrap());
        c.push_v6(v6a, v6b);
        let fin = c.finish();
        assert_eq!(fin.emitted_v4, 5);
        assert_eq!(fin.emitted_v6, 1);
        assert_eq!(fin.omitted_cidrs, 0);
        assert_eq!(
            fin.v4_chunks,
            vec![vec![
                "192.0.2.0/29",
                "198.51.100.1",
                "198.51.100.2/31",
                "198.51.100.4/31",
                "198.51.100.6",
            ]]
        );
        assert_eq!(fin.v6_chunks, vec![vec!["2001:db8::/126"]]);

        // Cap enforcement: at max_rules=1 and small byte headroom, excess CIDRs are counted and
        // omitted without allocating additional chunks.
        let mut capped = BoundedIpCollector::with_limits(MAX_IP_RULE_LINE_BYTES - 25, 1);
        for i in 0u32..5 {
            let ip = u32::from(Ipv4Addr::new(10, 0, i as u8 * 2, 1));
            capped.push_v4(ip, ip);
        }
        let fin = capped.finish();
        assert_eq!(fin.v4_chunks.len(), 1);
        assert_eq!(fin.emitted_v4, fin.v4_chunks[0].len() as u64);
        assert_eq!(fin.emitted_v4 + fin.omitted_cidrs, 5);
        assert!(fin.omitted_cidrs > 0);
    }

    #[test]
    fn rendered_rules_use_flowbits_http_host_without_to_lowercase_and_requires() {
        let ds = [
            (
                DatasetKind::Exact,
                DatasetMeta {
                    count: 5,
                    decoded_bytes: 60,
                },
            ),
            (
                DatasetKind::Subs,
                DatasetMeta {
                    count: 10,
                    decoded_bytes: 140,
                },
            ),
            (DatasetKind::SubsOnly, DatasetMeta::default()),
        ];
        let (block_rules, block_count) = render_rules_file(
            "sec",
            BundlePurpose::Block,
            1_000_000,
            ds,
            &[vec!["192.0.2.1".into(), "198.51.100.0/24".into()]],
            &[],
        );
        // 4 buffers * 2 non-empty datasets + 1 IPv4 rule = 9 rules
        assert_eq!(block_count, 9);
        assert!(block_rules.contains("requires: version >= 8.0.7;"));
        assert!(block_rules.contains("alert dns $HOME_NET any -> any any "));
        assert!(block_rules.contains("alert tls $HOME_NET any -> $EXTERNAL_NET any "));
        assert!(block_rules.contains("flowbits:isnotset,picket.allow.name;"));
        let ip_dedup = dataset_name("sec", "ip");
        assert!(block_rules.contains(&format!(
            "flowbits:isnotset,picket.allow.ip; flowbits:isnotset,{ip_dedup}; flowbits:set,{ip_dedup};"
        )));
        assert!(block_rules.contains("dns.query; to_lowercase; dotprefix; dataset:isset,"));
        assert!(block_rules.contains("http.host; dotprefix; dataset:isset,"));
        assert!(!block_rules.contains("http.host; to_lowercase;"));
        assert!(block_rules.contains("alert ip $HOME_NET any <> [192.0.2.1,198.51.100.0/24] any"));
        assert!(block_rules.contains("requires: version >= 8.0.7; sid:1000100;"));

        let (allow_rules, allow_count) = render_rules_file(
            "allow-common",
            BundlePurpose::Allow,
            1_001_000,
            ds,
            &[vec!["10.0.0.1".into()]],
            &[],
        );
        assert_eq!(allow_count, 9);
        assert!(allow_rules.contains("flowbits:set,picket.allow.name; flowbits:noalert;"));
        assert!(allow_rules.contains("flowbits:set,picket.allow.ip; flowbits:noalert;"));
        assert!(allow_rules.contains("alert ip $HOME_NET any <> 10.0.0.1 any"));
        assert!(allow_rules.contains("flowbits are flow-scoped"));
    }
}
