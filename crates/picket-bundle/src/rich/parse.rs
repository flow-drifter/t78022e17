//! Streaming, memory-bounded JSON parser for `rich.json` and cross-update [`EntityCache`].
//!
//! Rules stream directly into compact flat byte storage ([`super::codec`]) via a single reusable
//! [`RuleDraft`] scratch buffer, avoiding per-rule struct, `Vec` and `String` heap allocations.
//! Entities stream into a single reusable [`PslTrieBuilder`], deduplicate identical rule sets by
//! BLAKE3 hash within a segment, and optionally reuse live [`PublicSuffixList`] tries across
//! `rich.json` updates via [`EntityCache`].

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};

use picket_rules::Flags;
use picket_rules::entity::{
    EntityExpansion, EntityTable, MAX_ENTITIES_PER_BUNDLE, MAX_EXPANSION_RULES, list_memory_usage,
};
use picket_rules::mem::{string_bytes, vec_bytes};
use picket_rules::name::RuleName;
use picket_rules::order::MatchOrder;
use picket_rules::psl::{PslTrieBuilder, PublicSuffixList, SuffixRule};
use picket_rules::rewrite::DnsRewrite;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use smallvec::SmallVec;

use super::codec::{
    BIT_CLIENT, BIT_CTAG, BIT_DENYALLOW, BIT_DNSREWRITE, BIT_DNSTYPE, BIT_ENTITIES, BIT_HOSTS_V4,
    BIT_HOSTS_V6, BIT_ORDER, BIT_UNEXPANDED_OWN, BIT_UNEXPANDED_UNLESS, BIT_UNLESS, EntitySlot,
    SUPP_DENYALLOW, SUPP_DNSTYPE, SUPP_ENTITIES, UNLINKED_SLOT, encode_dnsrewrite, put_str, put_varint,
    relink_out_of_order, remap_entity_slots_in_place,
};
use super::{
    FORMAT, MAX_RICH_BYTES, MAX_RICH_MEMORY, MAX_RULES, MAX_SET_ELEMENTS, MAX_SET_LEN, MAX_SETS,
    MAX_SUFFIX_RULE, RichError, RichSegment,
};
use crate::charge::{Budget, Charge, LIMITS};

/// Canonical prefix written by `RichFileOut` when `entities` precedes `rules`.
const RAW_ENTITIES_PREFIX: &[u8] = b"{\"format\":1,\"entities\":";
/// Same prefix with the opening `[` of the entities array.
const RAW_ENTITIES_ARRAY_PREFIX: &[u8] = b"{\"format\":1,\"entities\":[";
/// Cap on cached weak entries so adversarial churn cannot grow metadata unboundedly.
const MAX_CACHE_ENTRIES: usize = 256;
/// Scratch buffers in `RuleDraft` larger than this after one rule are shrunk back down.
const DRAFT_RETAIN_CAP: usize = 4096;

/// Weak cache of compiled [`PublicSuffixList`] lookup tries shared across `rich.json` updates.
///
/// Entries hold only [`Weak`] pointers: once every [`RichSegment`] referencing an entity drops,
/// its trie is freed immediately and the stale cache entry is pruned on the next insert.
#[derive(Debug, Default)]
pub struct EntityCache {
    inner: Mutex<EntityCacheInner>,
}

type CachedSection = Vec<(String, Weak<PublicSuffixList>)>;

#[derive(Debug, Default)]
struct EntityCacheInner {
    /// Per-entity tries keyed by BLAKE3 of the canonical `(icann, rule)` stream.
    by_rules_hash: HashMap<[u8; 32], Weak<PublicSuffixList>>,
    /// Validated raw `"entities":[...]` JSON array slices keyed by `(byte_len, blake3(slice))`.
    by_raw_section: HashMap<(usize, [u8; 32]), CachedSection>,
}

impl EntityCache {
    pub fn new() -> EntityCache {
        EntityCache::default()
    }

    fn get_list(&self, hash: &[u8; 32]) -> Option<Arc<PublicSuffixList>> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.by_rules_hash.get(hash).and_then(Weak::upgrade)
    }

    fn insert_list(&self, hash: [u8; 32], list: &Arc<PublicSuffixList>) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.by_rules_hash.retain(|_, w| w.strong_count() > 0);
        if g.by_rules_hash.len() >= MAX_CACHE_ENTRIES {
            g.by_rules_hash.clear();
        }
        g.by_rules_hash.insert(hash, Arc::downgrade(list));
    }

    /// Checks whether `data` starts with `{"format":1,"entities":[...]` whose raw `[...]` slice
    /// was already fully validated and whose live tries are still resident.
    fn lookup_raw_section(&self, data: &[u8]) -> Option<(usize, Vec<EntitySlot>)> {
        if !data.starts_with(RAW_ENTITIES_ARRAY_PREFIX) {
            return None;
        }
        let start = RAW_ENTITIES_PREFIX.len();
        // Copy only candidate lengths under the lock; hash outside the lock.
        let mut lengths: SmallVec<[usize; 8]> = SmallVec::new();
        {
            let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            for &(len, _) in g.by_raw_section.keys() {
                if !lengths.contains(&len) {
                    lengths.push(len);
                }
            }
        }
        for len in lengths {
            let Some(end) = start.checked_add(len) else {
                continue;
            };
            let Some(&next) = data.get(end) else {
                continue;
            };
            if next != b',' && next != b'}' {
                continue;
            }
            let Some(slice) = data.get(start..end) else {
                continue;
            };
            let hash = *blake3::hash(slice).as_bytes();
            let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entries) = g.by_raw_section.get(&(len, hash)) {
                let mut slots = Vec::with_capacity(entries.len());
                let mut all_live = true;
                for (prefix, weak) in entries {
                    match weak.upgrade() {
                        Some(list) => slots.push(EntitySlot {
                            prefix: prefix.clone(),
                            list,
                        }),
                        None => {
                            all_live = false;
                            break;
                        }
                    }
                }
                if all_live {
                    return Some((end, slots));
                }
            }
        }
        None
    }

    fn insert_raw_section(&self, len: usize, hash: [u8; 32], slots: &[EntitySlot]) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.by_raw_section
            .retain(|_, v| v.iter().all(|(_, w)| w.strong_count() > 0));
        if g.by_raw_section.len() >= MAX_CACHE_ENTRIES {
            g.by_raw_section.clear();
        }
        let entries = slots
            .iter()
            .map(|e| (e.prefix.clone(), Arc::downgrade(&e.list)))
            .collect();
        g.by_raw_section.insert((len, hash), entries);
    }
}

/// Finds the byte index right after the matching `]` for a JSON array starting at `start` in an
/// already `serde_json`-validated byte slice.
fn find_validated_array_end(data: &[u8], start: usize) -> Option<usize> {
    if data.get(start) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut i = start;
    while let Some(&b) = data.get(i) {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' => depth = depth.saturating_add(1),
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i.saturating_add(1));
                    }
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    None
}

pub(super) struct LoadOutcome {
    pub(super) segment: RichSegment,
    pub(super) table: Option<EntityTable>,
    pub(super) peak_memory: usize,
}

fn limits<E: de::Error>() -> E {
    E::custom(LIMITS)
}

/// Reserves room for `extra` items with 1.5× growth past 16 KiB, charging the new allocation
/// BEFORE reserving so `Budget` enforces the limit and records the realloc peak accurately.
fn reserve_charged<T, E: de::Error>(v: &mut Vec<T>, extra: usize, b: &Budget) -> Result<(), E> {
    if v.capacity().saturating_sub(v.len()) >= extra {
        return Ok(());
    }
    let before = vec_bytes::<T>(v.capacity());
    let needed = v.len().saturating_add(extra);
    let elem = std::mem::size_of::<T>().max(1);
    let cur = v.capacity();
    let next_cap = if cur == 0 {
        needed
    } else if cur.saturating_mul(elem) < 16 * 1024 {
        cur.saturating_mul(2).max(needed)
    } else {
        cur.saturating_add(cur / 2).max(needed)
    };
    let next_bytes = vec_bytes::<T>(next_cap);
    b.charge::<E>(next_bytes)?;
    v.reserve_exact(next_cap.saturating_sub(v.len()));
    let actual = vec_bytes::<T>(v.capacity());
    if actual > next_bytes {
        b.charge::<E>(actual.saturating_sub(next_bytes))?;
    } else {
        b.refund(next_bytes.saturating_sub(actual));
    }
    b.refund(before);
    Ok(())
}

fn push_charged<T, E: de::Error>(v: &mut Vec<T>, x: T, b: &Budget) -> Result<(), E> {
    reserve_charged(v, 1, b)?;
    v.push(x);
    Ok(())
}

/// Ensures `v` can hold `extra` more items, charging incremental capacity growth into `charged`.
fn grow_scratch<T, E: de::Error>(
    v: &mut Vec<T>,
    extra: usize,
    b: &Budget,
    charged: &mut usize,
) -> Result<(), E> {
    if v.capacity().saturating_sub(v.len()) >= extra {
        return Ok(());
    }
    let before = vec_bytes::<T>(v.capacity());
    let needed = v.len().saturating_add(extra);
    let elem = std::mem::size_of::<T>().max(1);
    let cur = v.capacity();
    let target = if cur == 0 {
        needed.max(4)
    } else if cur.saturating_mul(elem) < 16 * 1024 {
        cur.saturating_mul(2).max(needed)
    } else {
        cur.saturating_add(cur / 2).max(needed)
    };
    let delta = vec_bytes::<T>(target).saturating_sub(before);
    b.charge::<E>(delta)?;
    *charged = charged.saturating_add(delta);
    v.reserve_exact(target.saturating_sub(v.len()));
    Ok(())
}

fn shrink_charged<T>(v: &mut Vec<T>, b: &Budget) {
    let before = vec_bytes::<T>(v.capacity());
    let exact = vec_bytes::<T>(v.len());
    if exact >= before {
        return;
    }
    // Only shrink if the brief copy fits inside the budget limit.
    let copy_peak = b.used().saturating_add(exact);
    if copy_peak > b.limit() {
        return;
    }
    b.note_peak(copy_peak);
    v.shrink_to_fit();
    let after = vec_bytes::<T>(v.capacity());
    b.refund(before.saturating_sub(after));
}

fn entity_slots_memory(slots: &[EntitySlot], cap: usize) -> usize {
    let mut total = vec_bytes::<EntitySlot>(cap);
    let mut seen: SmallVec<[*const PublicSuffixList; 8]> = SmallVec::new();
    for e in slots {
        total = total.saturating_add(string_bytes(&e.prefix, e.prefix.capacity()));
        let ptr = Arc::as_ptr(&e.list);
        if !seen.contains(&ptr) {
            seen.push(ptr);
            total = total.saturating_add(list_memory_usage(&e.list));
        }
    }
    total
}

/// Parses, checks, links and measures a `rich.json` segment.
pub(super) fn load(
    data: &[u8],
    limit: usize,
    cache: Option<&EntityCache>,
    keep_rules: bool,
) -> Result<LoadOutcome, RichError> {
    if data.len() > MAX_RICH_BYTES {
        return Err(RichError::TooLarge);
    }
    let budget = Budget::new(limit.min(MAX_RICH_MEMORY));
    let mut raw_cache_hit = false;
    let parsed = if !keep_rules
        && let Some(c) = cache
        && let Some((end, preloaded)) = c.lookup_raw_section(data)
    {
        raw_cache_hit = true;
        let pre_mem = entity_slots_memory(&preloaded, preloaded.capacity());
        budget
            .charge::<serde_json::Error>(pre_mem)
            .map_err(|_| RichError::Limits)?;
        let tail = data.get(end..).unwrap_or(&[]);
        const SYNTH_PREFIX: &[u8] = b"{\"format\":1,\"entities\":[]";
        const MAX_SLICE_COPY: usize = 1024 * 1024;
        let synth_len = SYNTH_PREFIX.len().saturating_add(tail.len());
        let headroom_ok = synth_len <= MAX_SLICE_COPY
            && budget.used().saturating_add(synth_len.saturating_mul(2)) <= budget.limit();
        if headroom_ok && budget.charge::<serde_json::Error>(synth_len).is_ok() {
            let mut buf = Vec::with_capacity(synth_len);
            buf.extend_from_slice(SYNTH_PREFIX);
            buf.extend_from_slice(tail);
            let mut de = serde_json::Deserializer::from_slice(&buf);
            let res = FileSeed {
                budget: &budget,
                cache: Some(c),
                keep_rules: false,
                preloaded: Some(preloaded),
            }
            .deserialize(&mut de)
            .and_then(|o| de.end().map(|()| o));
            drop(buf);
            budget.refund(synth_len);
            res?
        } else {
            let reader = SYNTH_PREFIX.chain(tail);
            let mut de = serde_json::Deserializer::from_reader(reader);
            let out = FileSeed {
                budget: &budget,
                cache: Some(c),
                keep_rules: false,
                preloaded: Some(preloaded),
            }
            .deserialize(&mut de)?;
            de.end()?;
            out
        }
    } else {
        let mut de = serde_json::Deserializer::from_slice(data);
        let out = FileSeed {
            budget: &budget,
            cache,
            keep_rules,
            preloaded: None,
        }
        .deserialize(&mut de)?;
        de.end()?;
        out
    };

    if parsed.format != FORMAT {
        return Err(RichError::Format(parsed.format));
    }
    check_set_indices(
        parsed.set_count,
        &parsed.set_ends,
        &parsed.set_elems,
        parsed.rule_count,
    )?;

    let mut rule_offsets = parsed.rule_offsets;
    let mut rule_data = parsed.rule_data;
    let mut entities = parsed.entities;
    let mut unlinked = parsed.unlinked;
    let mut used = parsed.entity_used;

    if parsed.needs_relink && !entities.is_empty() {
        let (relinked_unlinked, relinked_used) =
            relink_out_of_order(&mut rule_offsets, &mut rule_data, parsed.rule_count, &entities);
        unlinked = relinked_unlinked;
        used = relinked_used;
    }

    // Record the raw entities section in the cache BEFORE pruning unused entries (all entries must
    // stay live for a later raw-section hit; unused ones naturally become dead Weak pointers).
    if !raw_cache_hit
        && !keep_rules
        && !entities.is_empty()
        && let Some(c) = cache
        && data.starts_with(RAW_ENTITIES_ARRAY_PREFIX)
        && let Some(end) = find_validated_array_end(data, RAW_ENTITIES_PREFIX.len())
        && let Some(slice) = data.get(RAW_ENTITIES_PREFIX.len()..end)
    {
        let hash = *blake3::hash(slice).as_bytes();
        c.insert_raw_section(slice.len(), hash, &entities);
    }

    // Drop any entity no rule referenced so steady-state RAM holds only linked entities.
    if !entities.is_empty() && used.iter().any(|&u| !u) {
        if used.iter().all(|&u| !u) {
            entities.clear();
            entities.shrink_to_fit();
        } else {
            let mut remap = vec![UNLINKED_SLOT; entities.len()];
            let mut kept = Vec::with_capacity(used.iter().filter(|&&u| u).count());
            for (old, (slot, &is_used)) in entities.into_iter().zip(&used).enumerate() {
                if is_used {
                    let new_idx = u16::try_from(kept.len()).unwrap_or(UNLINKED_SLOT);
                    if let Some(r) = remap.get_mut(old) {
                        *r = new_idx;
                    }
                    kept.push(slot);
                }
            }
            remap_entity_slots_in_place(&mut rule_data, &rule_offsets, parsed.rule_count, &remap);
            entities = kept;
        }
    }

    shrink_charged(&mut rule_offsets, &budget);
    shrink_charged(&mut rule_data, &budget);
    let mut set_ends = parsed.set_ends;
    let mut set_elems = parsed.set_elems;
    shrink_charged(&mut set_ends, &budget);
    shrink_charged(&mut set_elems, &budget);

    let mut seg = RichSegment {
        rule_count: parsed.rule_count,
        rule_offsets,
        rule_data,
        set_count: parsed.set_count,
        set_ends,
        set_elems,
        entities,
        unlinked,
        memory: 0,
    };
    seg.memory = seg.compute_memory();
    let peak_memory = budget.peak().max(seg.memory);
    Ok(LoadOutcome {
        segment: seg,
        table: parsed.table,
        peak_memory,
    })
}

fn check_set_indices(
    set_count: usize,
    set_ends: &[u32],
    set_elems: &[u32],
    rule_count: usize,
) -> Result<(), RichError> {
    let mut start = 0usize;
    for i in 0..set_count {
        let end = if i.saturating_add(1) < set_count {
            usize::try_from(set_ends.get(i).copied().unwrap_or(0)).unwrap_or(set_elems.len())
        } else {
            set_elems.len()
        };
        let slice = set_elems.get(start..end).unwrap_or(&[]);
        if slice
            .iter()
            .any(|&r| usize::try_from(r).map_or(true, |idx| idx >= rule_count))
        {
            return Err(RichError::Index(i));
        }
        start = end;
    }
    Ok(())
}

struct ParsedFile {
    format: u32,
    entities: Vec<EntitySlot>,
    table: Option<EntityTable>,
    rule_count: usize,
    rule_offsets: Vec<u32>,
    rule_data: Vec<u8>,
    set_count: usize,
    set_ends: Vec<u32>,
    set_elems: Vec<u32>,
    unlinked: usize,
    entity_used: Vec<bool>,
    needs_relink: bool,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum FileField {
    Format,
    Entities,
    Rules,
    Sets,
    #[serde(other)]
    Other,
}

struct FileSeed<'b> {
    budget: &'b Budget,
    cache: Option<&'b EntityCache>,
    keep_rules: bool,
    preloaded: Option<Vec<EntitySlot>>,
}

impl<'de> DeserializeSeed<'de> for FileSeed<'_> {
    type Value = ParsedFile;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<ParsedFile, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FileSeed<'_> {
    type Value = ParsedFile;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rich.json object")
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<ParsedFile, A::Error> {
        let b = self.budget;
        let mut format = None;
        let mut entities: Option<Vec<EntitySlot>> = None;
        let mut table: Option<EntityTable> = None;
        let mut rules: Option<ParsedRules> = None;
        let mut sets: Option<(usize, Vec<u32>, Vec<u32>)> = None;
        let mut entity_used: Vec<bool> = Vec::new();
        let mut needs_relink = false;

        while let Some(k) = map.next_key::<FileField>()? {
            match k {
                FileField::Format if format.is_none() => format = Some(map.next_value::<u32>()?),
                FileField::Entities if entities.is_none() => {
                    if let Some(pre) = self.preloaded.take() {
                        // Consume the synthetic `[]` from the fast-path prefix.
                        let _ = map.next_value::<de::IgnoredAny>()?;
                        entity_used = vec![false; pre.len()];
                        entities = Some(pre);
                    } else {
                        let (slots, tbl) = map.next_value_seed(EntitiesSeed {
                            budget: b,
                            cache: self.cache,
                            keep_rules: self.keep_rules,
                        })?;
                        entity_used = vec![false; slots.len()];
                        entities = Some(slots);
                        table = tbl;
                    }
                }
                FileField::Rules if rules.is_none() => {
                    let known_entities = entities.as_deref().unwrap_or(&[]);
                    if entities.is_none() {
                        needs_relink = true;
                    }
                    rules = Some(map.next_value_seed(RulesSeed {
                        budget: b,
                        entities: known_entities,
                        entity_used: &mut entity_used,
                    })?);
                }
                FileField::Sets if sets.is_none() => {
                    sets = Some(map.next_value_seed(SetsSeed(b))?);
                }
                FileField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("rich.json repeats a field")),
            }
        }
        let format = format.ok_or_else(|| de::Error::missing_field("format"))?;
        let pr = rules.unwrap_or_default();
        let (set_count, set_ends, set_elems) = sets.unwrap_or((0, Vec::new(), Vec::new()));
        Ok(ParsedFile {
            format,
            entities: entities.unwrap_or_default(),
            table: if self.keep_rules {
                Some(table.unwrap_or_default())
            } else {
                None
            },
            rule_count: pr.count,
            rule_offsets: pr.offsets,
            rule_data: pr.data,
            set_count,
            set_ends,
            set_elems,
            unlinked: pr.unlinked,
            entity_used,
            needs_relink,
        })
    }
}

// ============================================================================
// Entities streaming parser
// ============================================================================

struct EntitiesSeed<'b> {
    budget: &'b Budget,
    cache: Option<&'b EntityCache>,
    keep_rules: bool,
}

impl<'de> DeserializeSeed<'de> for EntitiesSeed<'_> {
    type Value = (Vec<EntitySlot>, Option<EntityTable>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

#[derive(Default)]
struct RawRulesScratch {
    bytes: Vec<u8>,
    meta: Vec<(u32, u16, bool)>,
    charged: usize,
}

impl RawRulesScratch {
    fn clear(&mut self) {
        self.bytes.clear();
        self.meta.clear();
    }

    fn current_bytes(&self) -> usize {
        vec_bytes::<u8>(self.bytes.capacity())
            .saturating_add(vec_bytes::<(u32, u16, bool)>(self.meta.capacity()))
    }

    fn sync_charge<E: de::Error>(&mut self, b: &Budget) -> Result<(), E> {
        let now = self.current_bytes();
        if now > self.charged {
            b.charge::<E>(now.saturating_sub(self.charged))?;
        } else {
            b.refund(self.charged.saturating_sub(now));
        }
        self.charged = now;
        Ok(())
    }

    fn refund_all(&mut self, b: &Budget) {
        b.refund(self.charged);
        self.charged = 0;
    }

    fn iter(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
        self.meta.iter().map(|&(off, len, icann)| {
            let s = usize::try_from(off).unwrap_or(0);
            let e = s.saturating_add(usize::from(len));
            let text = self
                .bytes
                .get(s..e)
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .unwrap_or("");
            (text, icann)
        })
    }
}

impl<'de> Visitor<'de> for EntitiesSeed<'_> {
    type Value = (Vec<EntitySlot>, Option<EntityTable>);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of entities")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let b = self.budget;
        let mut slots: Vec<EntitySlot> = Vec::new();
        let mut table = self.keep_rules.then(EntityTable::default);
        let mut seen_lists: HashMap<[u8; 32], Arc<PublicSuffixList>> = HashMap::new();
        let mut raw = RawRulesScratch::default();
        let mut builder = PslTrieBuilder::new();
        let mut builder_charged = 0usize;

        while let Some((prefix, rules_hash)) = seq.next_element_seed(EntitySeed {
            budget: b,
            raw: &mut raw,
        })? {
            if slots.len() >= MAX_ENTITIES_PER_BUNDLE {
                raw.refund_all(b);
                b.refund(builder_charged);
                return Err(de::Error::custom(format!(
                    "more than {MAX_ENTITIES_PER_BUNDLE} entities"
                )));
            }
            if slots.iter().any(|e| e.prefix == prefix) {
                raw.refund_all(b);
                b.refund(builder_charged);
                return Err(de::Error::custom(format!("entity {prefix:?} listed twice")));
            }
            let list = if self.keep_rules {
                let rules: Vec<SuffixRule> = raw
                    .iter()
                    .map(|(r, icann)| SuffixRule {
                        rule: r.to_owned(),
                        icann,
                    })
                    .collect();
                let list = Arc::new(PublicSuffixList::from_rules(rules));
                let mem = list_memory_usage(&list);
                b.charge::<A::Error>(mem)?;
                if let Some(t) = table.as_mut() {
                    t.insert(&EntityExpansion::from_list(prefix.clone(), Arc::clone(&list)));
                }
                list
            } else if let Some(shared) = seen_lists.get(&rules_hash) {
                Arc::clone(shared)
            } else if let Some(cached) = self.cache.and_then(|c| c.get_list(&rules_hash)) {
                let mem = list_memory_usage(&cached);
                b.charge::<A::Error>(mem)?;
                seen_lists.insert(rules_hash, Arc::clone(&cached));
                cached
            } else {
                // Upper bound for the flat trie + any additional builder scratch before building.
                let est_trie = raw.meta.len().saturating_mul(24).saturating_add(raw.bytes.len());
                let est_builder = raw.meta.len().saturating_mul(64).saturating_add(raw.bytes.len());
                let est = est_trie.saturating_add(est_builder.saturating_sub(builder_charged));
                b.charge::<A::Error>(est)?;
                for (r, icann) in raw.iter() {
                    builder.push(r, icann);
                }
                let built = Arc::new(builder.finish(None));
                let mem = list_memory_usage(&built);
                let b_now = builder.scratch_bytes();
                b.refund(est);
                if b_now > builder_charged {
                    b.charge::<A::Error>(b_now.saturating_sub(builder_charged))?;
                    builder_charged = b_now;
                }
                b.charge::<A::Error>(mem)?;
                seen_lists.insert(rules_hash, Arc::clone(&built));
                if let Some(c) = self.cache {
                    c.insert_list(rules_hash, &built);
                }
                built
            };
            push_charged(&mut slots, EntitySlot { prefix, list }, b)?;
        }
        raw.refund_all(b);
        b.refund(builder_charged);
        Ok((slots, table))
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntityField {
    Prefix,
    Rules,
    #[serde(other)]
    Other,
}

struct EntitySeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
}

impl<'de> DeserializeSeed<'de> for EntitySeed<'_, '_> {
    type Value = (String, [u8; 32]);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EntitySeed<'_, '_> {
    type Value = (String, [u8; 32]);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let b = self.budget;
        let (mut prefix, mut rules_hash) = (None, None);
        while let Some(k) = map.next_key::<EntityField>()? {
            match k {
                EntityField::Prefix if prefix.is_none() => {
                    prefix = Some(map.next_value_seed(Charge::<String>::new(b))?);
                }
                EntityField::Rules if rules_hash.is_none() => {
                    self.raw.clear();
                    rules_hash = Some(map.next_value_seed(SuffixRulesSeed {
                        budget: b,
                        raw: self.raw,
                    })?);
                }
                EntityField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("an entity repeats a field")),
            }
        }
        let prefix = prefix.ok_or_else(|| de::Error::missing_field("prefix"))?;
        let rules_hash = rules_hash.ok_or_else(|| de::Error::missing_field("rules"))?;
        Ok((prefix, rules_hash))
    }
}

struct SuffixRulesSeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
}

impl<'de> DeserializeSeed<'de> for SuffixRulesSeed<'_, '_> {
    type Value = [u8; 32];
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<[u8; 32], D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SuffixRulesSeed<'_, '_> {
    type Value = [u8; 32];
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of suffix rules")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; 32], A::Error> {
        let mut hasher = blake3::Hasher::new();
        while seq
            .next_element_seed(SuffixRuleItemSeed {
                budget: self.budget,
                raw: self.raw,
                hasher: &mut hasher,
            })?
            .is_some()
        {}
        Ok(*hasher.finalize().as_bytes())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum SuffixRuleField {
    Rule,
    Icann,
    #[serde(other)]
    Other,
}

struct SuffixRuleItemSeed<'a, 'b> {
    budget: &'b Budget,
    raw: &'a mut RawRulesScratch,
    hasher: &'a mut blake3::Hasher,
}

impl<'de> DeserializeSeed<'de> for SuffixRuleItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SuffixRuleItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suffix rule")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.raw.meta.len() >= MAX_EXPANSION_RULES {
            return Err(de::Error::custom(format!(
                "an entity carries more than {MAX_EXPANSION_RULES} suffix rules"
            )));
        }
        let mut rule_span: Option<(u32, u16)> = None;
        let mut icann: Option<bool> = None;
        while let Some(k) = map.next_key::<SuffixRuleField>()? {
            match k {
                SuffixRuleField::Rule if rule_span.is_none() => {
                    let off = u32::try_from(self.raw.bytes.len()).map_err(|_| limits::<A::Error>())?;
                    let len = map.next_value_seed(AppendSuffixStrSeed {
                        out: &mut self.raw.bytes,
                    })?;
                    rule_span = Some((off, len));
                }
                SuffixRuleField::Icann if icann.is_none() => {
                    icann = Some(map.next_value::<bool>()?);
                }
                SuffixRuleField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("a suffix rule repeats a field")),
            }
        }
        let (off, len) = rule_span.ok_or_else(|| de::Error::missing_field("rule"))?;
        let icann = icann.unwrap_or(false);
        self.raw.meta.push((off, len, icann));
        self.raw.sync_charge::<A::Error>(self.budget)?;
        let s = usize::try_from(off).unwrap_or(0);
        let e = s.saturating_add(usize::from(len));
        let text = self.raw.bytes.get(s..e).unwrap_or(&[]);
        self.hasher.update(&[u8::from(icann)]);
        self.hasher.update(&len.to_le_bytes());
        self.hasher.update(text);
        Ok(())
    }
}

struct AppendSuffixStrSeed<'a> {
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for AppendSuffixStrSeed<'_> {
    type Value = u16;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<u16, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for AppendSuffixStrSeed<'_> {
    type Value = u16;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suffix rule string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<u16, E> {
        if v.is_empty() || v.len() > MAX_SUFFIX_RULE {
            return Err(E::custom("a suffix rule is empty or too long"));
        }
        self.out.extend_from_slice(v.as_bytes());
        u16::try_from(v.len()).map_err(|_| E::custom("a suffix rule is empty or too long"))
    }
}

// ============================================================================
// Rules streaming parser (zero per-rule heap allocations)
// ============================================================================

#[derive(Default)]
struct ParsedRules {
    count: usize,
    offsets: Vec<u32>,
    data: Vec<u8>,
    unlinked: usize,
}

#[derive(Default)]
struct StrListBuf {
    count: usize,
    bytes: Vec<u8>,
}

impl StrListBuf {
    fn clear(&mut self) {
        self.count = 0;
        self.bytes.clear();
    }

    fn shrink_if_large(&mut self) {
        if self.bytes.capacity() > DRAFT_RETAIN_CAP {
            self.bytes = Vec::new();
        }
    }

    fn mem(&self) -> usize {
        vec_bytes::<u8>(self.bytes.capacity())
    }
}

#[derive(Default)]
struct RuleDraft {
    flags: Option<Flags>,
    present: u16,
    hosts_ip: Option<IpAddr>,
    order: Option<MatchOrder>,
    dnstype_perm: Vec<u16>,
    dnstype_rest: Vec<u16>,
    ctag_perm: StrListBuf,
    ctag_rest: StrListBuf,
    client_perm_names: StrListBuf,
    client_perm_nets: StrListBuf,
    client_rest_names: StrListBuf,
    client_rest_nets: StrListBuf,
    denyallow: StrListBuf,
    entities_count: usize,
    entities_bytes: Vec<u8>,
    unless_count: usize,
    unless_bytes: Vec<u8>,
    dnsrewrite_bytes: Vec<u8>,
    charged: usize,
}

impl RuleDraft {
    fn clear(&mut self) {
        self.flags = None;
        self.present = 0;
        self.hosts_ip = None;
        self.order = None;
        self.dnstype_perm.clear();
        self.dnstype_rest.clear();
        self.ctag_perm.clear();
        self.ctag_rest.clear();
        self.client_perm_names.clear();
        self.client_perm_nets.clear();
        self.client_rest_names.clear();
        self.client_rest_nets.clear();
        self.denyallow.clear();
        self.entities_count = 0;
        self.entities_bytes.clear();
        self.unless_count = 0;
        self.unless_bytes.clear();
        self.dnsrewrite_bytes.clear();
    }

    fn trim_large_buffers(&mut self, b: &Budget) {
        if self.dnstype_perm.capacity().saturating_mul(2) > DRAFT_RETAIN_CAP {
            self.dnstype_perm = Vec::new();
        }
        if self.dnstype_rest.capacity().saturating_mul(2) > DRAFT_RETAIN_CAP {
            self.dnstype_rest = Vec::new();
        }
        self.ctag_perm.shrink_if_large();
        self.ctag_rest.shrink_if_large();
        self.client_perm_names.shrink_if_large();
        self.client_perm_nets.shrink_if_large();
        self.client_rest_names.shrink_if_large();
        self.client_rest_nets.shrink_if_large();
        self.denyallow.shrink_if_large();
        if self.entities_bytes.capacity() > DRAFT_RETAIN_CAP {
            self.entities_bytes = Vec::new();
        }
        if self.unless_bytes.capacity() > DRAFT_RETAIN_CAP {
            self.unless_bytes = Vec::new();
        }
        if self.dnsrewrite_bytes.capacity() > DRAFT_RETAIN_CAP {
            self.dnsrewrite_bytes = Vec::new();
        }
        let now = self.scratch_bytes();
        if now < self.charged {
            b.refund(self.charged.saturating_sub(now));
            self.charged = now;
        }
    }

    fn scratch_bytes(&self) -> usize {
        vec_bytes::<u16>(self.dnstype_perm.capacity())
            .saturating_add(vec_bytes::<u16>(self.dnstype_rest.capacity()))
            .saturating_add(self.ctag_perm.mem())
            .saturating_add(self.ctag_rest.mem())
            .saturating_add(self.client_perm_names.mem())
            .saturating_add(self.client_perm_nets.mem())
            .saturating_add(self.client_rest_names.mem())
            .saturating_add(self.client_rest_nets.mem())
            .saturating_add(self.denyallow.mem())
            .saturating_add(vec_bytes::<u8>(self.entities_bytes.capacity()))
            .saturating_add(vec_bytes::<u8>(self.unless_bytes.capacity()))
            .saturating_add(vec_bytes::<u8>(self.dnsrewrite_bytes.capacity()))
    }

    fn sync_charge<E: de::Error>(&mut self, b: &Budget) -> Result<(), E> {
        let now = self.scratch_bytes();
        if now > self.charged {
            b.charge::<E>(now.saturating_sub(self.charged))?;
        } else {
            b.refund(self.charged.saturating_sub(now));
        }
        self.charged = now;
        Ok(())
    }

    fn refund_all(&mut self, b: &Budget) {
        b.refund(self.charged);
        self.charged = 0;
    }

    fn write_to<E: de::Error>(&self, out: &mut Vec<u8>, b: &Budget) -> Result<(), E> {
        let flags = self.flags.ok_or_else(|| de::Error::missing_field("flags"))?;
        let mut present = self.present;
        if let Some(ip) = self.hosts_ip {
            match ip {
                IpAddr::V4(_) => present |= BIT_HOSTS_V4,
                IpAddr::V6(_) => present |= BIT_HOSTS_V6,
            }
        }
        if self.order.is_some() {
            present |= BIT_ORDER;
        }
        if self.denyallow.count > 0 {
            present |= BIT_DENYALLOW;
        }
        if self.entities_count > 0 {
            present |= BIT_ENTITIES;
        }
        if self.unless_count > 0 {
            present |= BIT_UNLESS;
        }
        let est = 64usize
            .saturating_add(self.dnstype_perm.len().saturating_mul(2))
            .saturating_add(self.dnstype_rest.len().saturating_mul(2))
            .saturating_add(self.ctag_perm.bytes.len())
            .saturating_add(self.ctag_rest.bytes.len())
            .saturating_add(self.client_perm_names.bytes.len())
            .saturating_add(self.client_perm_nets.bytes.len())
            .saturating_add(self.client_rest_names.bytes.len())
            .saturating_add(self.client_rest_nets.bytes.len())
            .saturating_add(self.denyallow.bytes.len())
            .saturating_add(self.entities_bytes.len())
            .saturating_add(self.unless_bytes.len())
            .saturating_add(self.dnsrewrite_bytes.len());
        reserve_charged(out, est, b)?;

        out.extend_from_slice(&flags.bits().to_le_bytes());
        out.extend_from_slice(&present.to_le_bytes());
        if let Some(ip) = self.hosts_ip {
            match ip {
                IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
            }
        }
        if let Some(o) = self.order {
            match o.gram {
                Some(g) => {
                    out.push(1);
                    out.extend_from_slice(&g);
                }
                None => out.push(0),
            }
            out.extend_from_slice(&o.seq.to_le_bytes());
        }
        if present & BIT_DNSTYPE != 0 {
            put_varint(out, self.dnstype_perm.len());
            put_varint(out, self.dnstype_rest.len());
            for &t in &self.dnstype_perm {
                out.extend_from_slice(&t.to_le_bytes());
            }
            for &t in &self.dnstype_rest {
                out.extend_from_slice(&t.to_le_bytes());
            }
        }
        if present & BIT_CTAG != 0 {
            put_varint(out, self.ctag_perm.count);
            put_varint(out, self.ctag_rest.count);
            out.extend_from_slice(&self.ctag_perm.bytes);
            out.extend_from_slice(&self.ctag_rest.bytes);
        }
        if present & BIT_CLIENT != 0 {
            put_varint(out, self.client_perm_names.count);
            put_varint(out, self.client_perm_nets.count);
            put_varint(out, self.client_rest_names.count);
            put_varint(out, self.client_rest_nets.count);
            out.extend_from_slice(&self.client_perm_names.bytes);
            out.extend_from_slice(&self.client_perm_nets.bytes);
            out.extend_from_slice(&self.client_rest_names.bytes);
            out.extend_from_slice(&self.client_rest_nets.bytes);
        }
        if present & BIT_DENYALLOW != 0 {
            put_varint(out, self.denyallow.count);
            out.extend_from_slice(&self.denyallow.bytes);
        }
        if present & BIT_ENTITIES != 0 {
            put_varint(out, self.entities_count);
            out.extend_from_slice(&self.entities_bytes);
        }
        if present & BIT_UNLESS != 0 {
            put_varint(out, self.unless_count);
            out.extend_from_slice(&self.unless_bytes);
        }
        if present & BIT_DNSREWRITE != 0 {
            out.extend_from_slice(&self.dnsrewrite_bytes);
        }
        Ok(())
    }
}

struct RulesSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
}

impl<'de> DeserializeSeed<'de> for RulesSeed<'_, '_> {
    type Value = ParsedRules;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<ParsedRules, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for RulesSeed<'_, '_> {
    type Value = ParsedRules;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of rules")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ParsedRules, A::Error> {
        let b = self.budget;
        let mut out = ParsedRules::default();
        let mut draft = RuleDraft::default();
        let mut supp_scratch = SuppScratch::default();

        while seq
            .next_element_seed(RuleItemSeed {
                budget: b,
                entities: self.entities,
                entity_used: self.entity_used,
                draft: &mut draft,
                supp_scratch: &mut supp_scratch,
            })?
            .is_some()
        {
            if out.count >= MAX_RULES {
                draft.refund_all(b);
                supp_scratch.refund_all(b);
                return Err(limits());
            }
            if out.count > 0 {
                let off = u32::try_from(out.data.len()).map_err(|_| limits::<A::Error>())?;
                push_charged(&mut out.offsets, off, b)?;
            }
            draft.write_to::<A::Error>(&mut out.data, b)?;
            if draft.present & (BIT_UNEXPANDED_OWN | BIT_UNEXPANDED_UNLESS) != 0 {
                out.unlinked = out.unlinked.saturating_add(1);
            }
            out.count = out.count.saturating_add(1);
            draft.clear();
            draft.trim_large_buffers(b);
            supp_scratch.trim_large_buffers(b);
        }
        draft.refund_all(b);
        supp_scratch.refund_all(b);
        Ok(out)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum RuleField {
    Flags,
    Dnstype,
    Client,
    Ctag,
    Denyallow,
    DenyallowEntities,
    Dnsrewrite,
    HostsIp,
    Order,
    Unless,
    #[serde(other)]
    Other,
}

struct RuleItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    draft: &'a mut RuleDraft,
    supp_scratch: &'a mut SuppScratch,
}

impl<'de> DeserializeSeed<'de> for RuleItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for RuleItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rich rule")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.draft.clear();
        let b = self.budget;
        let mut seen_dnstype = false;
        let mut seen_client = false;
        let mut seen_ctag = false;
        let mut seen_denyallow = false;
        let mut seen_entities = false;
        let mut seen_dnsrewrite = false;
        let mut seen_hosts_ip = false;
        let mut seen_order = false;
        let mut seen_unless = false;

        while let Some(k) = map.next_key::<RuleField>()? {
            match k {
                RuleField::Flags if self.draft.flags.is_none() => {
                    self.draft.flags = Some(map.next_value::<Flags>()?);
                }
                RuleField::Dnstype if !seen_dnstype => {
                    seen_dnstype = true;
                    if map
                        .next_value_seed(OptSeed(DnsTypeSeed {
                            budget: b,
                            perm: &mut self.draft.dnstype_perm,
                            rest: &mut self.draft.dnstype_rest,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_DNSTYPE;
                    }
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::Client if !seen_client => {
                    seen_client = true;
                    if map
                        .next_value_seed(OptSeed(ClientSeed {
                            budget: b,
                            perm_names: &mut self.draft.client_perm_names,
                            perm_nets: &mut self.draft.client_perm_nets,
                            rest_names: &mut self.draft.client_rest_names,
                            rest_nets: &mut self.draft.client_rest_nets,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_CLIENT;
                    }
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::Ctag if !seen_ctag => {
                    seen_ctag = true;
                    if map
                        .next_value_seed(OptSeed(TagSeed {
                            budget: b,
                            perm: &mut self.draft.ctag_perm,
                            rest: &mut self.draft.ctag_rest,
                        }))?
                        .is_some()
                    {
                        self.draft.present |= BIT_CTAG;
                    }
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::Denyallow if !seen_denyallow => {
                    seen_denyallow = true;
                    map.next_value_seed(DenyallowSeed {
                        budget: b,
                        out: &mut self.draft.denyallow,
                    })?;
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::DenyallowEntities if !seen_entities => {
                    seen_entities = true;
                    let (count, unexp) = map.next_value_seed(EntityRefsSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.draft.entities_bytes,
                    })?;
                    self.draft.entities_count = count;
                    if unexp {
                        self.draft.present |= BIT_UNEXPANDED_OWN;
                    }
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::Dnsrewrite if !seen_dnsrewrite => {
                    seen_dnsrewrite = true;
                    let before = b.used();
                    let rw = map.next_value_seed(Charge::<Option<DnsRewrite>>::new(b))?;
                    if let Some(rw) = rw {
                        self.draft.present |= BIT_DNSREWRITE;
                        encode_dnsrewrite(&mut self.draft.dnsrewrite_bytes, &rw);
                    }
                    b.refund(b.used().saturating_sub(before));
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::HostsIp if !seen_hosts_ip => {
                    seen_hosts_ip = true;
                    self.draft.hosts_ip = map.next_value::<Option<IpAddr>>()?;
                }
                RuleField::Order if !seen_order => {
                    seen_order = true;
                    self.draft.order = map.next_value::<Option<MatchOrder>>()?;
                }
                RuleField::Unless if !seen_unless => {
                    seen_unless = true;
                    let (count, unexp) = map.next_value_seed(UnlessSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.draft.unless_bytes,
                        scratch: self.supp_scratch,
                    })?;
                    self.draft.unless_count = count;
                    if unexp {
                        self.draft.present |= BIT_UNEXPANDED_UNLESS;
                    }
                    self.draft.sync_charge::<A::Error>(b)?;
                }
                RuleField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("a rich rule repeats a field")),
            }
        }
        if self.draft.flags.is_none() {
            return Err(de::Error::missing_field("flags"));
        }
        Ok(())
    }
}

/// Deserializes `Option<T>` using a seed for `T` so JSON `null` produces `None`.
struct OptSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Option<S::Value>, D::Error> {
        d.deserialize_option(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for OptSeed<S> {
    type Value = Option<S::Value>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an optional value")
    }
    fn visit_none<E: de::Error>(self) -> Result<Option<S::Value>, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Option<S::Value>, E> {
        Ok(None)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<S::Value>, D::Error> {
        self.0.deserialize(d).map(Some)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum SideField {
    Permitted,
    Restricted,
    #[serde(other)]
    Other,
}

struct U16ListSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut Vec<u16>,
}

impl<'de> DeserializeSeed<'de> for U16ListSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for U16ListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of u16")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut charged = 0usize;
        while let Some(v) = seq.next_element::<u16>()? {
            grow_scratch::<u16, A::Error>(self.out, 1, self.budget, &mut charged)?;
            self.out.push(v);
        }
        // Caller's `sync_charge` accounts for the buffer; refund our incremental guard charge.
        self.budget.refund(charged);
        Ok(())
    }
}

struct DnsTypeSeed<'a, 'b> {
    budget: &'b Budget,
    perm: &'a mut Vec<u16>,
    rest: &'a mut Vec<u16>,
}

impl<'de> DeserializeSeed<'de> for DnsTypeSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for DnsTypeSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a dnstype condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(U16ListSeed {
                        budget: self.budget,
                        out: self.perm,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(U16ListSeed {
                        budget: self.budget,
                        out: self.rest,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("dnstype repeats a field")),
            }
        }
        Ok(())
    }
}

struct StrListSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for StrListSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for StrListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of strings")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut charged = 0usize;
        while seq
            .next_element_seed(AppendStrSeed {
                budget: self.budget,
                out: self.out,
                charged: &mut charged,
            })?
            .is_some()
        {}
        self.budget.refund(charged);
        Ok(())
    }
}

struct AppendStrSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
    charged: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for AppendStrSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for AppendStrSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a string")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        let need = v.len().saturating_add(10);
        grow_scratch::<u8, E>(&mut self.out.bytes, need, self.budget, self.charged)?;
        put_str(&mut self.out.bytes, v);
        self.out.count = self.out.count.saturating_add(1);
        Ok(())
    }
}

struct TagSeed<'a, 'b> {
    budget: &'b Budget,
    perm: &'a mut StrListBuf,
    rest: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for TagSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for TagSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a ctag condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.perm,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.rest,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("ctag repeats a field")),
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum ClientSetField {
    Names,
    Nets,
    #[serde(other)]
    Other,
}

struct ClientSetSeed<'a, 'b> {
    budget: &'b Budget,
    names: &'a mut StrListBuf,
    nets: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for ClientSetSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ClientSetSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a client set")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sn, mut sr) = (false, false);
        while let Some(k) = map.next_key::<ClientSetField>()? {
            match k {
                ClientSetField::Names if !sn => {
                    sn = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.names,
                    })?;
                }
                ClientSetField::Nets if !sr => {
                    sr = true;
                    map.next_value_seed(StrListSeed {
                        budget: self.budget,
                        out: self.nets,
                    })?;
                }
                ClientSetField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("client set repeats a field")),
            }
        }
        Ok(())
    }
}

struct ClientSeed<'a, 'b> {
    budget: &'b Budget,
    perm_names: &'a mut StrListBuf,
    perm_nets: &'a mut StrListBuf,
    rest_names: &'a mut StrListBuf,
    rest_nets: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for ClientSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ClientSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a client condition")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let (mut sp, mut sr) = (false, false);
        while let Some(k) = map.next_key::<SideField>()? {
            match k {
                SideField::Permitted if !sp => {
                    sp = true;
                    map.next_value_seed(ClientSetSeed {
                        budget: self.budget,
                        names: self.perm_names,
                        nets: self.perm_nets,
                    })?;
                }
                SideField::Restricted if !sr => {
                    sr = true;
                    map.next_value_seed(ClientSetSeed {
                        budget: self.budget,
                        names: self.rest_names,
                        nets: self.rest_nets,
                    })?;
                }
                SideField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("client repeats a field")),
            }
        }
        Ok(())
    }
}

struct DenyallowSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
}

impl<'de> DeserializeSeed<'de> for DenyallowSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for DenyallowSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of denyallow names")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut charged = 0usize;
        while seq
            .next_element_seed(RuleNameItemSeed {
                budget: self.budget,
                out: self.out,
                charged: &mut charged,
            })?
            .is_some()
        {}
        self.budget.refund(charged);
        Ok(())
    }
}

struct RuleNameItemSeed<'a, 'b> {
    budget: &'b Budget,
    out: &'a mut StrListBuf,
    charged: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for RuleNameItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for RuleNameItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rule name")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        let norm = RuleName::parse_cow(v).map_err(de::Error::custom)?;
        let need = norm.len().saturating_add(10);
        grow_scratch::<u8, E>(&mut self.out.bytes, need, self.budget, self.charged)?;
        put_str(&mut self.out.bytes, &norm);
        self.out.count = self.out.count.saturating_add(1);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntityRefField {
    Prefix,
    #[serde(other)]
    Other,
}

struct EntityRefsSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    out: &'a mut Vec<u8>,
}

impl<'de> DeserializeSeed<'de> for EntityRefsSeed<'_, '_> {
    type Value = (usize, bool);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(usize, bool), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EntityRefsSeed<'_, '_> {
    type Value = (usize, bool);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of entity references")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(usize, bool), A::Error> {
        let mut count = 0usize;
        let mut any_unexpanded = false;
        let mut charged = 0usize;
        while let Some(unexp) = seq.next_element_seed(EntityRefItemSeed {
            budget: self.budget,
            entities: self.entities,
            entity_used: self.entity_used,
            out: self.out,
            charged: &mut charged,
        })? {
            count = count.saturating_add(1);
            any_unexpanded |= unexp;
        }
        self.budget.refund(charged);
        Ok((count, any_unexpanded))
    }
}

struct EntityRefItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    out: &'a mut Vec<u8>,
    charged: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for EntityRefItemSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for EntityRefItemSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity reference")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut unexp: Option<bool> = None;
        while let Some(k) = map.next_key::<EntityRefField>()? {
            match k {
                EntityRefField::Prefix if unexp.is_none() => {
                    unexp = Some(map.next_value_seed(EntityPrefixResolveSeed {
                        budget: self.budget,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: self.out,
                        charged: self.charged,
                    })?);
                }
                EntityRefField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("entity reference repeats prefix")),
            }
        }
        unexp.ok_or_else(|| de::Error::missing_field("prefix"))
    }
}

struct EntityPrefixResolveSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    out: &'a mut Vec<u8>,
    charged: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for EntityPrefixResolveSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for EntityPrefixResolveSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an entity prefix")
    }
    fn visit_str<E: de::Error>(self, prefix: &str) -> Result<bool, E> {
        let found = self.entities.iter().position(|e| e.prefix == prefix);
        let need = match found {
            Some(_) => 2,
            None => 2usize.saturating_add(10).saturating_add(prefix.len()),
        };
        grow_scratch::<u8, E>(self.out, need, self.budget, self.charged)?;
        match found {
            Some(idx) => {
                if let Some(u) = self.entity_used.get_mut(idx) {
                    *u = true;
                }
                let slot = u16::try_from(idx).unwrap_or(UNLINKED_SLOT);
                self.out.extend_from_slice(&slot.to_le_bytes());
                Ok(false)
            }
            None => {
                self.out.extend_from_slice(&UNLINKED_SLOT.to_le_bytes());
                put_str(self.out, prefix);
                Ok(true)
            }
        }
    }
}

// ============================================================================
// Suppressors (`unless`) streaming parser
// ============================================================================

#[derive(Default)]
struct SuppScratch {
    dnstype_perm: Vec<u16>,
    dnstype_rest: Vec<u16>,
    denyallow: StrListBuf,
    entities_count: usize,
    entities_bytes: Vec<u8>,
    charged: usize,
}

impl SuppScratch {
    fn clear(&mut self) {
        self.dnstype_perm.clear();
        self.dnstype_rest.clear();
        self.denyallow.clear();
        self.entities_count = 0;
        self.entities_bytes.clear();
    }

    fn mem(&self) -> usize {
        vec_bytes::<u16>(self.dnstype_perm.capacity())
            .saturating_add(vec_bytes::<u16>(self.dnstype_rest.capacity()))
            .saturating_add(self.denyallow.mem())
            .saturating_add(vec_bytes::<u8>(self.entities_bytes.capacity()))
    }

    fn sync_charge<E: de::Error>(&mut self, b: &Budget) -> Result<(), E> {
        let now = self.mem();
        if now > self.charged {
            b.charge::<E>(now.saturating_sub(self.charged))?;
        } else {
            b.refund(self.charged.saturating_sub(now));
        }
        self.charged = now;
        Ok(())
    }

    fn trim_large_buffers(&mut self, b: &Budget) {
        if self.dnstype_perm.capacity().saturating_mul(2) > DRAFT_RETAIN_CAP {
            self.dnstype_perm = Vec::new();
        }
        if self.dnstype_rest.capacity().saturating_mul(2) > DRAFT_RETAIN_CAP {
            self.dnstype_rest = Vec::new();
        }
        self.denyallow.shrink_if_large();
        if self.entities_bytes.capacity() > DRAFT_RETAIN_CAP {
            self.entities_bytes = Vec::new();
        }
        let now = self.mem();
        if now < self.charged {
            b.refund(self.charged.saturating_sub(now));
            self.charged = now;
        }
    }

    fn refund_all(&mut self, b: &Budget) {
        b.refund(self.charged);
        self.charged = 0;
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum SuppField {
    Dnstype,
    Denyallow,
    DenyallowEntities,
    #[serde(other)]
    Other,
}

struct UnlessSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    out: &'a mut Vec<u8>,
    scratch: &'a mut SuppScratch,
}

impl<'de> DeserializeSeed<'de> for UnlessSeed<'_, '_> {
    type Value = (usize, bool);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(usize, bool), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for UnlessSeed<'_, '_> {
    type Value = (usize, bool);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of suppressors")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(usize, bool), A::Error> {
        let mut count = 0usize;
        let mut any_unexp = false;
        let mut charged = 0usize;
        while let Some(unexp) = seq.next_element_seed(SuppItemSeed {
            budget: self.budget,
            entities: self.entities,
            entity_used: self.entity_used,
            out: self.out,
            scratch: self.scratch,
            out_charged: &mut charged,
        })? {
            count = count.saturating_add(1);
            any_unexp |= unexp;
        }
        self.budget.refund(charged);
        Ok((count, any_unexp))
    }
}

struct SuppItemSeed<'a, 'b> {
    budget: &'b Budget,
    entities: &'a [EntitySlot],
    entity_used: &'a mut [bool],
    out: &'a mut Vec<u8>,
    scratch: &'a mut SuppScratch,
    out_charged: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for SuppItemSeed<'_, '_> {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for SuppItemSeed<'_, '_> {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a suppressor")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        self.scratch.clear();
        let b = self.budget;
        let (mut seen_dt, mut seen_da, mut seen_ent) = (false, false, false);
        let mut mask = 0u8;
        let mut unexp = false;
        while let Some(k) = map.next_key::<SuppField>()? {
            match k {
                SuppField::Dnstype if !seen_dt => {
                    seen_dt = true;
                    if map
                        .next_value_seed(OptSeed(DnsTypeSeed {
                            budget: b,
                            perm: &mut self.scratch.dnstype_perm,
                            rest: &mut self.scratch.dnstype_rest,
                        }))?
                        .is_some()
                    {
                        mask |= SUPP_DNSTYPE;
                    }
                    self.scratch.sync_charge::<A::Error>(b)?;
                }
                SuppField::Denyallow if !seen_da => {
                    seen_da = true;
                    map.next_value_seed(DenyallowSeed {
                        budget: b,
                        out: &mut self.scratch.denyallow,
                    })?;
                    self.scratch.sync_charge::<A::Error>(b)?;
                }
                SuppField::DenyallowEntities if !seen_ent => {
                    seen_ent = true;
                    let (count, u) = map.next_value_seed(EntityRefsSeed {
                        budget: b,
                        entities: self.entities,
                        entity_used: self.entity_used,
                        out: &mut self.scratch.entities_bytes,
                    })?;
                    self.scratch.entities_count = count;
                    unexp = u;
                    self.scratch.sync_charge::<A::Error>(b)?;
                }
                SuppField::Other => {
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
                _ => return Err(de::Error::custom("suppressor repeats a field")),
            }
        }
        if self.scratch.denyallow.count > 0 {
            mask |= SUPP_DENYALLOW;
        }
        if self.scratch.entities_count > 0 {
            mask |= SUPP_ENTITIES;
        }
        let need = 32usize
            .saturating_add(self.scratch.dnstype_perm.len().saturating_mul(2))
            .saturating_add(self.scratch.dnstype_rest.len().saturating_mul(2))
            .saturating_add(self.scratch.denyallow.bytes.len())
            .saturating_add(self.scratch.entities_bytes.len());
        grow_scratch::<u8, A::Error>(self.out, need, b, self.out_charged)?;
        self.out.push(mask);
        if mask & SUPP_DNSTYPE != 0 {
            put_varint(self.out, self.scratch.dnstype_perm.len());
            put_varint(self.out, self.scratch.dnstype_rest.len());
            for &t in &self.scratch.dnstype_perm {
                self.out.extend_from_slice(&t.to_le_bytes());
            }
            for &t in &self.scratch.dnstype_rest {
                self.out.extend_from_slice(&t.to_le_bytes());
            }
        }
        if mask & SUPP_DENYALLOW != 0 {
            put_varint(self.out, self.scratch.denyallow.count);
            self.out.extend_from_slice(&self.scratch.denyallow.bytes);
        }
        if mask & SUPP_ENTITIES != 0 {
            put_varint(self.out, self.scratch.entities_count);
            self.out.extend_from_slice(&self.scratch.entities_bytes);
        }
        Ok(unexp)
    }
}

// ============================================================================
// Sets streaming parser (flat CSR)
// ============================================================================

struct SetsSeed<'b>(&'b Budget);

impl<'de> DeserializeSeed<'de> for SetsSeed<'_> {
    type Value = (usize, Vec<u32>, Vec<u32>);
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SetsSeed<'_> {
    type Value = (usize, Vec<u32>, Vec<u32>);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of sets")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let b = self.0;
        let mut left = MAX_SET_ELEMENTS;
        let mut count = 0usize;
        let mut ends: Vec<u32> = Vec::new();
        let mut elems: Vec<u32> = Vec::new();
        while seq
            .next_element_seed(SetItemSeed {
                left: &mut left,
                budget: b,
                elems: &mut elems,
                first: count == 0,
                ends: &mut ends,
            })?
            .is_some()
        {
            if count >= MAX_SETS {
                return Err(limits());
            }
            count = count.saturating_add(1);
        }
        Ok((count, ends, elems))
    }
}

struct SetItemSeed<'a, 'b> {
    left: &'a mut usize,
    budget: &'b Budget,
    elems: &'a mut Vec<u32>,
    first: bool,
    ends: &'a mut Vec<u32>,
}

impl<'de> DeserializeSeed<'de> for SetItemSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SetItemSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a set of rule indices")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if !self.first {
            let prev_end = u32::try_from(self.elems.len()).map_err(|_| limits::<A::Error>())?;
            push_charged(self.ends, prev_end, self.budget)?;
        }
        let mut len = 0usize;
        while let Some(x) = seq.next_element::<u32>()? {
            if len >= MAX_SET_LEN || *self.left == 0 {
                return Err(limits());
            }
            len = len.saturating_add(1);
            *self.left = self.left.saturating_sub(1);
            push_charged(self.elems, x, self.budget)?;
        }
        Ok(())
    }
}
