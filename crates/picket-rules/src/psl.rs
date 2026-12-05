//! The public suffix list, read the way urlfilter reads it (review round 1, R3): `$denyallow`
//! entities (`tracker.*`) match `tracker.` followed by the name's public suffix, which urlfilter
//! takes from `golang.org/x/net/publicsuffix`. [`PublicSuffixList::public_suffix`] is a port of that
//! package's `PublicSuffix`, quirks included: the longest matching rule wins, `*.d` makes every
//! label below `d` a suffix, `!e.d` is an exception, a name no rule covers has its last label as
//! suffix, and `icann` reports the section of the deciding trie node (a node only implied by a
//! longer rule counts as ICANN).
//!
//! Core reads its bundled list (`apps/picket-core/data/public_suffix_list.dat`) with
//! [`PublicSuffixList::parse`]; the edge never needs it (entities are expanded at compile time,
//! [`crate::entity`]).

use serde::{Deserialize, Serialize};

/// One rule of the list: its text as listed (A-labels, `*.` and `!` prefixes kept) and section.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SuffixRule {
    pub rule: String,
    /// In the ICANN section (as opposed to the private one).
    #[serde(default, skip_serializing_if = "is_false")]
    pub icann: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum NodeType {
    ParentOnly = 0,
    Normal = 1,
    Exception = 2,
}

const CHILD_COUNT_MASK: u32 = 0x00FF_FFFF;
const NODE_TYPE_SHIFT: u32 = 24;
const NODE_TYPE_MASK: u32 = 0b11 << NODE_TYPE_SHIFT;
const ICANN_BIT: u32 = 1 << 26;
const WILDCARD_BIT: u32 = 1 << 27;

const BUILD_ICANN_BIT: u8 = 1 << 2;
const BUILD_WILDCARD_BIT: u8 = 1 << 3;
const BUILD_TYPE_MASK: u8 = 0b11;

/// One node of the compact flat lookup trie (12 bytes; no per-node heap allocations).
///
/// Children of each node occupy a contiguous slice `nodes[child_start..child_start + child_count]`
/// sorted ascending by their label bytes in `labels`. Each node's label is the slice
/// `labels[label_off..next_label_off]` (with `labels.len()` for the last node).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlatNode {
    label_off: u32,
    child_start: u32,
    meta: u32,
}

impl FlatNode {
    fn new(label_off: u32, child_start: u32, child_count: u32, build_flags: u8) -> FlatNode {
        let nt = u32::from(build_flags & BUILD_TYPE_MASK) << NODE_TYPE_SHIFT;
        let icann = if build_flags & BUILD_ICANN_BIT != 0 {
            ICANN_BIT
        } else {
            0
        };
        let wildcard = if build_flags & BUILD_WILDCARD_BIT != 0 {
            WILDCARD_BIT
        } else {
            0
        };
        FlatNode {
            label_off,
            child_start,
            meta: (child_count & CHILD_COUNT_MASK) | nt | icann | wildcard,
        }
    }

    fn child_count(self) -> usize {
        usize::try_from(self.meta & CHILD_COUNT_MASK).unwrap_or(0)
    }

    fn node_type(self) -> NodeType {
        match (self.meta & NODE_TYPE_MASK) >> NODE_TYPE_SHIFT {
            1 => NodeType::Normal,
            2 => NodeType::Exception,
            _ => NodeType::ParentOnly,
        }
    }

    fn icann(self) -> bool {
        self.meta & ICANN_BIT != 0
    }

    fn wildcard(self) -> bool {
        self.meta & WILDCARD_BIT != 0
    }
}

#[derive(Clone, Copy, Debug)]
struct BuildNode {
    parent: u32,
    label_off: u32,
    label_len: u32,
    flags: u8,
}

impl BuildNode {
    fn new(parent: u32, label_off: u32, label_len: u32) -> BuildNode {
        BuildNode {
            parent,
            label_off,
            label_len,
            // ParentOnly (0), icann = true, wildcard = false (matches x/net's implied nodes).
            flags: BUILD_ICANN_BIT,
        }
    }

    fn node_type(self) -> NodeType {
        match self.flags & BUILD_TYPE_MASK {
            1 => NodeType::Normal,
            2 => NodeType::Exception,
            _ => NodeType::ParentOnly,
        }
    }

    fn set_node_type(&mut self, nt: NodeType) {
        self.flags = (self.flags & !BUILD_TYPE_MASK) | (nt as u8);
    }

    fn set_icann(&mut self, icann: bool) {
        if icann {
            self.flags |= BUILD_ICANN_BIT;
        } else {
            self.flags &= !BUILD_ICANN_BIT;
        }
    }

    fn set_wildcard(&mut self, wildcard: bool) {
        if wildcard {
            self.flags |= BUILD_WILDCARD_BIT;
        } else {
            self.flags &= !BUILD_WILDCARD_BIT;
        }
    }
}

fn label_hash(parent: u32, label: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(parent);
    h = h.wrapping_mul(0x0000_0100_0000_01b3);
    for &b in label {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

fn trie_digest(nodes: &[FlatNode], labels: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(&u64::try_from(nodes.len()).unwrap_or(u64::MAX).to_le_bytes());
    for n in nodes {
        mix(&n.label_off.to_le_bytes());
        mix(&n.child_start.to_le_bytes());
        mix(&n.meta.to_le_bytes());
    }
    mix(&u64::try_from(labels.len()).unwrap_or(u64::MAX).to_le_bytes());
    mix(labels);
    h
}

/// Reusable scratch builder for a flat [`PublicSuffixList`] lookup trie: avoids per-node
/// `HashMap`s and per-rule allocations when streaming entities from `rich.json`.
#[derive(Debug, Default)]
pub struct PslTrieBuilder {
    nodes: Vec<BuildNode>,
    labels: Vec<u8>,
    /// Open-addressing index from `(parent, label)` to child node index (`0` = empty slot, since
    /// the root is always index `0` and never a child).
    table: Vec<u32>,
    rule_count: u32,
    counts: Vec<u32>,
    starts: Vec<u32>,
    cursor: Vec<u32>,
    order: Vec<u32>,
}

impl PslTrieBuilder {
    pub fn new() -> PslTrieBuilder {
        PslTrieBuilder::default()
    }

    /// Resets the builder for another list while retaining its scratch buffers.
    pub fn reset(&mut self) {
        self.nodes.clear();
        self.nodes.push(BuildNode::new(0, 0, 0));
        self.labels.clear();
        self.table.fill(0);
        self.rule_count = 0;
    }

    /// Heap bytes currently held by the builder's scratch buffers.
    pub fn scratch_bytes(&self) -> usize {
        use crate::mem::vec_bytes;
        vec_bytes::<BuildNode>(self.nodes.capacity())
            .saturating_add(vec_bytes::<u8>(self.labels.capacity()))
            .saturating_add(vec_bytes::<u32>(self.table.capacity()))
            .saturating_add(vec_bytes::<u32>(self.counts.capacity()))
            .saturating_add(vec_bytes::<u32>(self.starts.capacity()))
            .saturating_add(vec_bytes::<u32>(self.cursor.capacity()))
            .saturating_add(vec_bytes::<u32>(self.order.capacity()))
    }

    fn node_label(&self, idx: usize) -> &[u8] {
        let Some(node) = self.nodes.get(idx) else {
            return &[];
        };
        let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
        let len = usize::try_from(node.label_len).unwrap_or(0);
        self.labels.get(start..start.saturating_add(len)).unwrap_or(&[])
    }

    fn ensure_table_capacity(&mut self) {
        let needed = self.nodes.len();
        if !self.table.is_empty() && needed.saturating_mul(4) < self.table.len().saturating_mul(3) {
            return;
        }
        let new_cap = if self.table.is_empty() {
            64usize
        } else {
            self.table.len().saturating_mul(2)
        };
        let mut table = vec![0u32; new_cap];
        let mask = new_cap.saturating_sub(1);
        for idx in 1..self.nodes.len() {
            let Some(node) = self.nodes.get(idx) else {
                continue;
            };
            let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
            let len = usize::try_from(node.label_len).unwrap_or(0);
            let label = self.labels.get(start..start.saturating_add(len)).unwrap_or(&[]);
            let mut slot = usize::try_from(label_hash(node.parent, label) & (mask as u64)).unwrap_or(0);
            while let Some(entry) = table.get_mut(slot) {
                if *entry == 0 {
                    *entry = u32::try_from(idx).unwrap_or(u32::MAX);
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
        self.table = table;
    }

    fn get_or_insert_child(&mut self, parent: u32, label: &[u8]) -> u32 {
        self.ensure_table_capacity();
        let mask = self.table.len().saturating_sub(1);
        let h = label_hash(parent, label);
        let mut slot = usize::try_from(h & (mask as u64)).unwrap_or(0);
        loop {
            let existing = self.table.get(slot).copied().unwrap_or(0);
            if existing == 0 {
                let off = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
                let len = u32::try_from(label.len()).unwrap_or(u32::MAX);
                self.labels.extend_from_slice(label);
                let idx = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
                self.nodes.push(BuildNode::new(parent, off, len));
                if let Some(entry) = self.table.get_mut(slot) {
                    *entry = idx;
                }
                return idx;
            }
            let idx = usize::try_from(existing).unwrap_or(0);
            if self.nodes.get(idx).is_some_and(|n| n.parent == parent) && self.node_label(idx) == label {
                return existing;
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    /// Inserts one suffix rule into the trie under construction.
    pub fn push(&mut self, rule: &str, icann: bool) {
        if self.nodes.is_empty() {
            self.nodes.push(BuildNode::new(0, 0, 0));
        }
        self.rule_count = self.rule_count.saturating_add(1);
        let (body, nt, wildcard) = if let Some(b) = rule.strip_prefix("*.") {
            (b, NodeType::ParentOnly, true)
        } else if let Some(b) = rule.strip_prefix('!') {
            (b, NodeType::Exception, false)
        } else {
            (rule, NodeType::Normal, false)
        };
        let mut n = 0u32;
        let mut labels = body.rsplit('.').peekable();
        while let Some(label) = labels.next() {
            n = self.get_or_insert_child(n, label.as_bytes());
            if labels.peek().is_none()
                && let Some(node) = usize::try_from(n).ok().and_then(|i| self.nodes.get_mut(i))
            {
                if nt != NodeType::ParentOnly && node.node_type() == NodeType::ParentOnly {
                    node.set_node_type(nt);
                }
                node.set_icann(node.flags & BUILD_ICANN_BIT != 0 && icann);
                node.set_wildcard(node.flags & BUILD_WILDCARD_BIT != 0 || wildcard);
            }
        }
    }

    /// Finalises the trie into a compact [`PublicSuffixList`] and resets the builder for reuse.
    pub fn finish(&mut self, rules: Option<Vec<SuffixRule>>) -> PublicSuffixList {
        if self.nodes.is_empty() {
            self.nodes.push(BuildNode::new(0, 0, 0));
        }
        let n = self.nodes.len();
        self.counts.clear();
        self.counts.resize(n, 0);
        for node in self.nodes.iter().skip(1) {
            if let Some(c) = usize::try_from(node.parent)
                .ok()
                .and_then(|p| self.counts.get_mut(p))
            {
                *c = c.saturating_add(1);
            }
        }
        self.starts.clear();
        self.starts.resize(n, 0);
        let mut offset = 1u32;
        for (i, &c) in self.counts.iter().enumerate() {
            if let Some(s) = self.starts.get_mut(i) {
                *s = offset;
            }
            offset = offset.saturating_add(c);
        }
        self.cursor.clear();
        self.cursor.extend_from_slice(&self.starts);
        self.order.clear();
        self.order.resize(n, 0);
        for (idx, node) in self.nodes.iter().enumerate().skip(1) {
            if let Some(pos) = usize::try_from(node.parent)
                .ok()
                .and_then(|p| self.cursor.get_mut(p))
            {
                let dst = usize::try_from(*pos).unwrap_or(usize::MAX);
                if let Some(slot) = self.order.get_mut(dst) {
                    *slot = u32::try_from(idx).unwrap_or(u32::MAX);
                }
                *pos = pos.saturating_add(1);
            }
        }
        for p in 0..n {
            let count = usize::try_from(self.counts.get(p).copied().unwrap_or(0)).unwrap_or(0);
            if count <= 1 {
                continue;
            }
            let start = usize::try_from(self.starts.get(p).copied().unwrap_or(0)).unwrap_or(0);
            let end = start.saturating_add(count).min(self.order.len());
            if let Some(slice) = self.order.get_mut(start..end) {
                let nodes = &self.nodes;
                let labels = &self.labels;
                slice.sort_unstable_by(|&a, &b| {
                    let la = usize::try_from(a)
                        .ok()
                        .and_then(|i| nodes.get(i))
                        .and_then(|nd| {
                            let s = usize::try_from(nd.label_off).ok()?;
                            let l = usize::try_from(nd.label_len).ok()?;
                            labels.get(s..s.saturating_add(l))
                        })
                        .unwrap_or(&[]);
                    let lb = usize::try_from(b)
                        .ok()
                        .and_then(|i| nodes.get(i))
                        .and_then(|nd| {
                            let s = usize::try_from(nd.label_off).ok()?;
                            let l = usize::try_from(nd.label_len).ok()?;
                            labels.get(s..s.saturating_add(l))
                        })
                        .unwrap_or(&[]);
                    la.cmp(lb)
                });
            }
        }
        let mut final_nodes = Vec::with_capacity(n);
        let mut final_labels = Vec::with_capacity(self.labels.len());
        for &old_id in &self.order {
            let idx = usize::try_from(old_id).unwrap_or(0);
            let label_off = u32::try_from(final_labels.len()).unwrap_or(u32::MAX);
            final_labels.extend_from_slice(self.node_label(idx));
            let child_start = self.starts.get(idx).copied().unwrap_or(0);
            let child_count = self.counts.get(idx).copied().unwrap_or(0);
            let flags = self.nodes.get(idx).map_or(BUILD_ICANN_BIT, |nd| nd.flags);
            final_nodes.push(FlatNode::new(label_off, child_start, child_count, flags));
        }
        let digest = trie_digest(&final_nodes, &final_labels);
        let rule_count = self.rule_count;
        self.reset();
        PublicSuffixList {
            rules,
            rule_count,
            nodes: final_nodes,
            labels: final_labels,
            trie_digest: digest,
        }
    }
}

/// A public suffix list (all of it, or the part an entity needs, [`crate::entity`]).
#[derive(Clone, Debug)]
pub struct PublicSuffixList {
    /// Original rules when retained (core compiler and tests); `None` for edge lookup-only tries.
    rules: Option<Vec<SuffixRule>>,
    rule_count: u32,
    nodes: Vec<FlatNode>,
    labels: Vec<u8>,
    trie_digest: u64,
}

impl Default for PublicSuffixList {
    fn default() -> Self {
        PublicSuffixList::from_rules(Vec::new())
    }
}

impl PublicSuffixList {
    /// Reads `public_suffix_list.dat` text: rules between `===BEGIN ICANN DOMAINS===` and `===END
    /// ICANN DOMAINS===` are ICANN, the others private; `//` comments and blank lines are skipped;
    /// a rule is mapped to A-labels (UTS #46), and a line that doesn't map is skipped.
    pub fn parse(text: &str) -> PublicSuffixList {
        let mut icann = false;
        let mut rules = Vec::new();
        for line in text.lines() {
            let s = line.trim();
            if s.contains("BEGIN ICANN DOMAINS") {
                icann = true;
                continue;
            }
            if s.contains("END ICANN DOMAINS") {
                icann = false;
                continue;
            }
            if s.is_empty() || s.starts_with("//") {
                continue;
            }
            let (prefix, body) = if let Some(b) = s.strip_prefix("*.") {
                ("*.", b)
            } else if let Some(b) = s.strip_prefix('!') {
                ("!", b)
            } else {
                ("", s)
            };
            let ascii = if body.is_ascii() {
                body.to_ascii_lowercase()
            } else {
                match idna::domain_to_ascii(body) {
                    Ok(a) => a,
                    Err(_) => continue,
                }
            };
            if ascii.is_empty() || ascii.split('.').any(str::is_empty) {
                continue;
            }
            rules.push(SuffixRule {
                rule: format!("{prefix}{ascii}"),
                icann,
            });
        }
        PublicSuffixList::from_rules(rules)
    }

    /// Builds the list from rules (as [`PublicSuffixList::rules`] gives them), in order.
    pub fn from_rules(rules: Vec<SuffixRule>) -> PublicSuffixList {
        let mut b = PslTrieBuilder::new();
        for r in &rules {
            b.push(&r.rule, r.icann);
        }
        b.finish(Some(rules))
    }

    /// Builds a lookup-only list (no stored `SuffixRule` vector) from `(rule, icann)` pairs.
    pub fn from_rules_lookup_only<'a>(rules: impl IntoIterator<Item = (&'a str, bool)>) -> PublicSuffixList {
        let mut b = PslTrieBuilder::new();
        for (rule, icann) in rules {
            b.push(rule, icann);
        }
        b.finish(None)
    }

    /// The rules, in list order (empty for a lookup-only list).
    pub fn rules(&self) -> &[SuffixRule] {
        self.rules.as_deref().unwrap_or(&[])
    }

    /// Number of rules this list was built from.
    pub fn len(&self) -> usize {
        usize::try_from(self.rule_count).unwrap_or(0)
    }

    /// Deterministic 64-bit digest of the compiled lookup trie.
    pub fn trie_digest(&self) -> u64 {
        self.trie_digest
    }

    /// True when both lists compile to the exact same lookup trie.
    pub fn trie_eq(&self, other: &Self) -> bool {
        self.trie_digest == other.trie_digest && self.nodes == other.nodes && self.labels == other.labels
    }

    /// Heap bytes the list holds: its compact lookup trie (flat node array and label byte arena),
    /// plus its rules and their text when retained, each allocation as the allocator takes it
    /// ([`crate::mem`]).
    pub fn memory_usage(&self) -> usize {
        use crate::mem::{string_bytes, vec_bytes};
        let rules = self.rules.as_ref().map_or(0, |rs| {
            rs.iter().fold(vec_bytes::<SuffixRule>(rs.capacity()), |a, r| {
                a.saturating_add(string_bytes(&r.rule, r.rule.capacity()))
            })
        });
        vec_bytes::<FlatNode>(self.nodes.capacity())
            .saturating_add(vec_bytes::<u8>(self.labels.capacity()))
            .saturating_add(rules)
    }

    /// Nodes of the lookup trie (the root and one per distinct label path).
    pub fn trie_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// True for an empty list.
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    fn node_label(&self, idx: usize) -> &[u8] {
        let Some(node) = self.nodes.get(idx) else {
            return &[];
        };
        let start = usize::try_from(node.label_off).unwrap_or(self.labels.len());
        let end = self
            .nodes
            .get(idx.saturating_add(1))
            .map_or(self.labels.len(), |n| {
                usize::try_from(n.label_off).unwrap_or(self.labels.len())
            });
        self.labels.get(start..end).unwrap_or(&[])
    }

    fn find_child(&self, start: usize, count: usize, label: &[u8]) -> Option<usize> {
        let end = start.saturating_add(count).min(self.nodes.len());
        if start >= end {
            return None;
        }
        if end.saturating_sub(start) <= 8 {
            for idx in start..end {
                if self.node_label(idx) == label {
                    return Some(idx);
                }
            }
            return None;
        }
        let (mut lo, mut hi) = (start, end);
        while lo < hi {
            let mid = lo.midpoint(hi);
            match self.node_label(mid).cmp(label) {
                std::cmp::Ordering::Less => lo = mid.saturating_add(1),
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// `golang.org/x/net/publicsuffix.PublicSuffix` on a lowercased name (dotted text, as urlfilter
    /// passes the request host): the public suffix (a suffix of `domain`) and whether the deciding
    /// rule is in the ICANN section. An IP address is its own suffix, not ICANN.
    pub fn public_suffix<'a>(&self, domain: &'a str) -> (&'a str, bool) {
        if crate::ip::parse_go_ip(domain).is_some() && !domain.contains('%') {
            return (domain, false);
        }
        let mut s = domain;
        let mut suffix = domain.len();
        let mut icann_node = false;
        let mut wildcard = false;
        let mut icann = false;
        let mut node = 0usize;
        loop {
            let dot = s.rfind('.');
            let after_dot = dot.map_or(0, |d| d.saturating_add(1));
            if wildcard {
                icann = icann_node;
                suffix = after_dot;
            }
            let Some(&cur) = self.nodes.get(node) else { break };
            let child_count = cur.child_count();
            if child_count == 0 {
                break;
            }
            let label = s.get(after_dot..).unwrap_or("").as_bytes();
            let start = usize::try_from(cur.child_start).unwrap_or(self.nodes.len());
            let Some(f) = self.find_child(start, child_count, label) else {
                break;
            };
            let Some(&found) = self.nodes.get(f) else { break };
            icann_node = found.icann();
            match found.node_type() {
                NodeType::Normal => suffix = after_dot,
                NodeType::Exception => {
                    suffix = s.len().saturating_add(1);
                    break;
                }
                NodeType::ParentOnly => {}
            }
            wildcard = found.wildcard();
            if !wildcard {
                icann = icann_node;
            }
            node = f;
            match dot {
                None => break,
                Some(d) => s = s.get(..d).unwrap_or(""),
            }
        }
        if suffix == domain.len() {
            // No rule matched: the prevailing rule is "*".
            let start = domain.rfind('.').map_or(0, |d| d.saturating_add(1));
            return (domain.get(start..).unwrap_or(""), icann);
        }
        (domain.get(suffix.min(domain.len())..).unwrap_or(""), icann)
    }

    /// True when `name` (normalised, dotted) is a public suffix by the ICANN or private rules,
    /// private-section wildcards excluded: the compiler's guardrail (bundles.md §2).
    pub fn is_public_suffix(&self, name: &str) -> bool {
        let (ps, _) = self.public_suffix(name);
        if ps != name {
            return false;
        }
        // A private wildcard's children don't count.
        let parent = name.split_once('.').map(|(_, p)| p).unwrap_or("");
        let rules = self.rules();
        !rules
            .iter()
            .any(|r| !r.icann && r.rule.strip_prefix("*.") == Some(parent))
            || rules.iter().any(|r| r.rule == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "// ===BEGIN ICANN DOMAINS===\ncom\nnet\nuk\nco.uk\n*.ck\n!www.ck\njp\nkawasaki.jp\n*.kawasaki.jp\n!city.kawasaki.jp\nрф\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nblogspot.com\n*.compute.example.com\nq.r.blogspot.com\n// ===END PRIVATE DOMAINS===\n";

    #[test]
    fn as_x_net() {
        let l = PublicSuffixList::parse(LIST);
        let ps = |d: &'static str| l.public_suffix(d);
        assert_eq!(ps("example.com"), ("com", true));
        assert_eq!(ps("a.b.example.co.uk"), ("co.uk", true));
        assert_eq!(ps("foo.co.ck"), ("co.ck", true));
        assert_eq!(ps("www.ck"), ("ck", true));
        assert_eq!(ps("a.www.ck"), ("ck", true));
        assert_eq!(ps("x.blogspot.com"), ("blogspot.com", false));
        assert_eq!(ps("blogspot.com"), ("blogspot.com", false));
        assert_eq!(ps("tracker.zzz"), ("zzz", false));
        assert_eq!(ps("a.city.kawasaki.jp"), ("kawasaki.jp", true));
        assert_eq!(ps("a.b.kawasaki.jp"), ("b.kawasaki.jp", true));
        assert_eq!(ps("x.xn--p1ai"), ("xn--p1ai", true));
        assert_eq!(ps("1.2.3.4"), ("1.2.3.4", false));
        // x/net: a node only implied by a longer rule counts as ICANN.
        assert_eq!(ps("t.r.blogspot.com"), ("blogspot.com", true));
        assert_eq!(ps("a.b.compute.example.com"), ("b.compute.example.com", false));
        assert!(l.is_public_suffix("co.uk"));
        assert!(l.is_public_suffix("blogspot.com"));
        assert!(!l.is_public_suffix("example.com"));
        assert!(
            !l.is_public_suffix("b.compute.example.com"),
            "private wildcard child"
        );

        // Lookup-only mode matches full mode on every query, drops rules storage, and keeps trie equality.
        let lo =
            PublicSuffixList::from_rules_lookup_only(l.rules().iter().map(|r| (r.rule.as_str(), r.icann)));
        assert_eq!(lo.len(), l.len());
        assert!(lo.rules().is_empty());
        assert!(lo.trie_eq(&l));
        assert_eq!(lo.trie_digest(), l.trie_digest());
        assert!(lo.memory_usage() < l.memory_usage());
        for d in [
            "example.com",
            "a.b.example.co.uk",
            "foo.co.ck",
            "www.ck",
            "a.www.ck",
            "x.blogspot.com",
            "tracker.zzz",
            "a.city.kawasaki.jp",
            "a.b.kawasaki.jp",
            "x.xn--p1ai",
            "1.2.3.4",
            "t.r.blogspot.com",
            "a.b.compute.example.com",
        ] {
            assert_eq!(lo.public_suffix(d), l.public_suffix(d), "{d}");
        }

        // Builder reuse across lists produces identical tries.
        let mut b = PslTrieBuilder::new();
        for r in l.rules() {
            b.push(&r.rule, r.icann);
        }
        let first = b.finish(None);
        b.push("com", true);
        b.push("co.uk", true);
        let second = b.finish(None);
        assert!(first.trie_eq(&l));
        assert_eq!(second.len(), 2);
        assert_eq!(second.public_suffix("a.co.uk"), ("co.uk", true));
        assert_eq!(second.public_suffix("a.blogspot.com"), ("com", true));
    }
}
