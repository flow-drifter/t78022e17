//! Which of a bundle's rules with conditions `rich.json` holds.
//!
//! [`super::RichBuilder::to_bytes`] refuses a segment past its limits, which would stop the whole bundle
//! for one list. The compiler therefore asks [`RichAdmission`] first: it holds the distinct rules in
//! bundle order while they fit, and leaves out every rule from the first that doesn't
//! ([`RichAdmission::cut`]), as pattern admission does. The cut depends on the bundle's rules alone,
//! not on the order they are offered in, so whoever decides from those rules finds the same one.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use picket_rules::mem::{alloc_bytes, vec_bytes};
use picket_rules::order::MatchOrder;
use picket_rules::rule::RichRule;

use super::{MAX_RICH_MEMORY, MAX_RULES, MAX_SET_ELEMENTS, MAX_SETS, RichBuilder, rich_rule_heap_bytes};

/// What is kept free for the entity table: more than eight entities of the whole public suffix list
/// take.
const ENTITY_RESERVE: usize = 12 * 1024 * 1024;

/// The most rules a bundle holds that name a `$denyallow` entity. Core holds them all to expand them.
pub const MAX_ENTITY_RULES: usize = 100_000;

/// True for a rule whose conditions name a `$denyallow` entity.
pub fn names_entity(r: &RichRule) -> bool {
    !r.denyallow_entities.is_empty() || r.unless.iter().any(|s| !s.denyallow_entities.is_empty())
}

/// The most rules at one name that are compared to tell sets apart.
const MAX_NOTED: usize = 1024;

/// False for a rule that is one only for its exclusions.
pub fn is_conditional(r: &RichRule) -> bool {
    let exclusions = RichRule {
        flags: r.flags,
        except: r.except.clone(),
        ..RichRule::default()
    };
    exclusions != *r
}

/// Bytes of a hash table with room for `n` entries of `entry` bytes.
fn table_bytes(n: usize, entry: usize) -> usize {
    let buckets = n.saturating_mul(8).div_ceil(7).next_power_of_two();
    alloc_bytes(buckets.saturating_mul(entry.saturating_add(1)))
}

/// True when a segment of `rules` distinct rules, whose heap takes `heap` bytes in all, is sure to be
/// within the reader's and [`RichBuilder::from_previous`]'s limits. Each rule is a set of its own, and
/// there are `shared` sets of several.
///
/// The builder holds every rule twice, in a list and as a key of a table, and so every set. A table's
/// old half is still there while it grows. The encoded rules take less than their heap.
///
/// [`RichBuilder::from_previous`]: super::RichBuilder::from_previous
fn fits(rules: usize, heap: usize, shared: usize) -> bool {
    let sets = rules.saturating_add(shared);
    let entry = std::mem::size_of::<(RichRule, u32)>();
    let table = table_bytes(rules, entry);
    let set_table = table_bytes(sets, 32);
    let set_bytes = vec_bytes::<[usize; 12]>(sets).saturating_add(set_table);
    // Growing the sets' table counts once there are more of them than rules.
    let growth = if shared == 0 { 0 } else { set_table / 2 };
    let bytes = vec_bytes::<RichRule>(rules)
        .saturating_add(table)
        .saturating_add(set_bytes.saturating_add(growth).max(table / 2))
        .saturating_add(vec_bytes::<[usize; 4]>(sets))
        .saturating_add(heap.saturating_mul(3))
        .saturating_add(ENTITY_RESERVE);
    rules <= MAX_RULES && sets <= MAX_SETS && bytes <= MAX_RICH_MEMORY
}

/// A rule's place in bundle order. A rule on an address has two forms, for the address's name and for
/// its range (`true`).
type Place<K> = (K, bool);

/// Sets that a bundle may have beside those noted: how many at most, the rules in them all, and the most
/// in one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MoreSets {
    pub sets: usize,
    pub elements: usize,
    pub largest: usize,
}

impl MoreSets {
    /// `sets` of up to `each` rules.
    pub fn of(sets: usize, each: usize) -> MoreSets {
        MoreSets {
            sets,
            elements: sets.saturating_mul(each),
            largest: each,
        }
    }

    /// The most sets that `n` different rules can make, whatever names they are at.
    pub fn of_any(n: usize) -> MoreSets {
        let sets = u32::try_from(n).ok().and_then(|n| 1usize.checked_shl(n));
        MoreSets::of(sets.unwrap_or(usize::MAX), n)
    }

    pub fn and(self, other: MoreSets) -> MoreSets {
        MoreSets {
            sets: self.sets.saturating_add(other.sets),
            elements: self.elements.saturating_add(other.elements),
            largest: self.largest.max(other.largest),
        }
    }
}

/// Marks the place of a list in [`Noted::at`]. No [`rule_hash`] has it.
const LIST: u64 = 1 << 63;

fn rule_hash(rule: &RichRule) -> u64 {
    hash_of(rule) & !LIST
}

/// The place of the list that `at` marks.
fn list_at(at: u64) -> Option<usize> {
    usize::try_from(at ^ LIST).ok().filter(|_| at & LIST != 0)
}

/// The different rules noted at each name, by [`rule_hash`]. There can be many millions of names, and nearly
/// every one has a single rule, which is held without a list.
#[derive(Debug, Default)]
struct Noted {
    /// A name's single rule, or [`LIST`] and the place of its rules in `lists`.
    at: HashMap<u64, u64>,
    /// The rules of a name with several, in order.
    lists: Vec<Vec<u64>>,
}

impl Noted {
    /// Notes `rule` at `name`. False when it has no room there.
    fn add(&mut self, name: u64, rule: u64) -> bool {
        let at = self.at.entry(name).or_insert(rule);
        let Some(rules) = list_at(*at).and_then(|i| self.lists.get_mut(i)) else {
            if *at != rule {
                let rules = vec![rule.min(*at), rule.max(*at)];
                *at = LIST | self.lists.len() as u64;
                self.lists.push(rules);
            }
            return true;
        };
        match rules.binary_search(&rule) {
            Err(_) if rules.len() >= MAX_NOTED => return false,
            Err(i) => rules.insert(i, rule),
            Ok(_) => {}
        }
        true
    }

    fn get(&self, name: u64) -> &[u64] {
        let Some(at) = self.at.get(&name) else { return &[] };
        let list = list_at(*at).and_then(|i| self.lists.get(i));
        list.map_or(std::slice::from_ref(at), Vec::as_slice)
    }

    fn all(&self) -> impl Iterator<Item = &[u64]> {
        let one = self.at.values().filter(|at| *at & LIST == 0);
        one.map(std::slice::from_ref)
            .chain(self.lists.iter().map(Vec::as_slice))
    }
}

/// The rules with conditions a bundle holds. `K` is a rule's place in bundle order.
#[derive(Debug)]
pub struct RichAdmission<K> {
    /// Each distinct rule held, at the first place it is found.
    held: BTreeMap<Place<K>, Arc<RichRule>>,
    first: HashMap<Arc<RichRule>, Place<K>>,
    heap: usize,
    /// The rules held of names with several different ones.
    shared: BTreeSet<Place<K>>,
    /// The rules held that name a `$denyallow` entity.
    entities: BTreeSet<K>,
    names: Noted,
    /// Some name has more than [`MAX_NOTED`]: its sets aren't told apart.
    crowded: bool,
    cut: Option<K>,
}

impl<K> Default for RichAdmission<K> {
    fn default() -> Self {
        RichAdmission {
            held: BTreeMap::new(),
            first: HashMap::new(),
            heap: 0,
            shared: BTreeSet::new(),
            entities: BTreeSet::new(),
            names: Noted::default(),
            crowded: false,
            cut: None,
        }
    }
}

fn hash_of(x: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

impl<K: Ord + Clone> RichAdmission<K> {
    /// Takes in `rule` as the rule at `at` compiles to it (`by_address`: for its address range).
    /// Rules can come in any order. A `$dnsrewrite` rule must carry an `order` of its own.
    pub fn offer(&mut self, at: &K, by_address: bool, rule: &RichRule) {
        if self.is_past(at) {
            return;
        }
        let place = (at.clone(), by_address);
        let known = self
            .first
            .get_key_value(rule)
            .map(|(r, first)| (r.clone(), first.clone()));
        let rule = match known {
            Some((_, first)) if first <= place => None,
            Some((r, first)) => {
                self.held.remove(&first);
                Some(r)
            }
            None => {
                // A clone's buffers are as long as what they hold, so equal rules cost the same.
                let r = Arc::new(rule.clone());
                self.heap = self.heap.saturating_add(rich_rule_heap_bytes(&r));
                Some(r)
            }
        };
        if let Some(rule) = rule {
            self.first.insert(rule.clone(), place.clone());
            self.held.insert(place, rule);
        }
        self.make_fit();
    }

    /// Takes in that the rule at `at` names a `$denyallow` entity, also where its feed's exceptions
    /// leave nothing of it.
    pub fn offer_entity(&mut self, at: &K) {
        if !self.is_past(at) {
            self.entities.insert(at.clone());
            self.make_fit();
        }
    }

    /// Notes `rule` as one at `name`, for the set it is in. A block that is a rule only for its
    /// exclusions is noted at a name with a rule that has conditions of its own
    /// ([`crate::compile::exclusions_at`]), and with [`Self::note_set`] at any other.
    pub fn note(&mut self, name: &str, by_address: bool, rule: &RichRule) {
        self.crowded |= !self.names.add(hash_of((name, by_address)), rule_hash(rule));
    }

    /// Notes the set `rules` of a name whose only rules are blocks with exclusions: once, however many
    /// names have it.
    pub fn note_set<'a>(&mut self, rules: impl Iterator<Item = &'a RichRule>) {
        let mut set: Vec<u64> = rules.map(rule_hash).collect();
        set.sort_unstable();
        set.dedup();
        self.crowded |= set.len() > MAX_NOTED;
        set.truncate(MAX_NOTED);
        let name = hash_of(&set);
        set.into_iter().for_each(|rule| _ = self.names.add(name, rule));
    }

    /// The sets at `names`, should each have up to `each` rules more than are noted there.
    pub fn grown<'a>(&self, names: impl Iterator<Item = &'a String>, each: usize) -> MoreSets {
        let noted = names.map(|name| self.names.get(hash_of((name.as_str(), false))).len());
        noted
            .map(|n| MoreSets::of(1, n.saturating_add(each)))
            .fold(MoreSets::default(), MoreSets::and)
    }

    /// The sets of several rules, and the rules in them all.
    fn sets(&self) -> (usize, usize) {
        let mut seen: HashSet<&[u64]> = HashSet::new();
        let several = self.names.all().filter(|r| r.len() > 1 && seen.insert(r));
        several.fold((0, 0), |(sets, all), rules| {
            (sets.saturating_add(1), all.saturating_add(rules.len()))
        })
    }

    /// True when the sets of the rules noted may not all fit, or some rule doesn't. Each rule noted is
    /// then to be offered again with [`Self::offer_shared`].
    pub fn needs_shared(&self) -> bool {
        self.cut.is_some() || !self.has_room_for(std::iter::empty(), MoreSets::default())
    }

    /// Takes in that the rule at `at` is one of those noted at `name`. One of a set of several takes
    /// room for one more: the rules before it may be the ones left.
    pub fn offer_shared(&mut self, at: &K, name: &str, by_address: bool) {
        let name = hash_of((name, by_address));
        if self.names.get(name).len() > 1 {
            self.offer_several(at, by_address);
        }
    }

    /// [`Self::offer_shared`] for a rule of a set of several noted with [`Self::note_set`].
    pub fn offer_several(&mut self, at: &K, by_address: bool) {
        if !self.is_past(at) {
            self.shared.insert((at.clone(), by_address));
            self.make_fit();
        }
    }

    /// True when `rich.json` can't be written with the rules and sets noted, though none of the rest is in
    /// it: [`Self::needs_shared`] leaves room to spare, so a bundle past that may still build. An entity's
    /// names aren't known here, so rules that name one don't count. Nor does a name with as many rules as are
    /// noted: which ones those are depends on the order they came in.
    pub fn is_refused(&self) -> bool {
        let noted: HashSet<u64> = self.names.all().flatten().copied().collect();
        let mut out = RichBuilder::new();
        let mut ids: HashMap<u64, u32> = HashMap::new();
        let held = self.held.values().map(|r| (rule_hash(r), r));
        for (hash, r) in held.filter(|(hash, r)| noted.contains(hash) && !names_entity(r)) {
            let id = u32::try_from(out.rules.len()).unwrap_or(u32::MAX);
            // An order that whoever asks gives a rewrite alike, whatever its own.
            let order = r.order.map(|_| MatchOrder { gram: None, seq: id });
            out.rules.push(RichRule {
                order,
                ..RichRule::clone(r)
            });
            ids.insert(hash, id);
        }
        let mut sets: BTreeSet<Vec<u32>> = BTreeSet::new();
        let mut elements = 0usize;
        for rules in self.names.all().filter(|rules| rules.len() < MAX_NOTED) {
            let mut set: Vec<u32> = rules.iter().filter_map(|r| ids.get(r).copied()).collect();
            set.sort_unstable();
            let len = set.len();
            if len > 0 && sets.insert(set) {
                elements = elements.saturating_add(len);
            }
            if sets.len() > MAX_SETS || elements > MAX_SET_ELEMENTS {
                return true;
            }
        }
        out.sets = sets.into_iter().collect();
        out.to_bytes().is_err()
    }

    /// True when some rule is left out.
    pub fn is_cut(&self) -> bool {
        self.cut.is_some()
    }

    fn is_past(&self, at: &K) -> bool {
        self.cut.as_ref().is_some_and(|c| at >= c)
    }

    /// Leaves out the last rules until the others fit.
    fn make_fit(&mut self) {
        while !fits(self.held.len(), self.heap, self.shared.len()) || self.entities.len() > MAX_ENTITY_RULES {
            let last = [
                self.held.last_key_value().map(|(p, _)| &p.0),
                self.shared.last().map(|p| &p.0),
                self.entities.last(),
            ];
            let Some(at) = last.into_iter().flatten().max().cloned() else {
                return;
            };
            while let Some(e) = self.held.last_entry().filter(|e| e.key().0 >= at) {
                let rule = e.remove();
                self.first.remove(&rule);
                self.heap = self.heap.saturating_sub(rich_rule_heap_bytes(&rule));
            }
            while self.shared.last().is_some_and(|p| p.0 >= at) {
                self.shared.pop_last();
            }
            while self.entities.last().is_some_and(|p| *p >= at) {
                self.entities.pop_last();
            }
            self.cut = Some(at);
        }
    }

    /// True when everything fits as it is with the sets of the rules noted, and `rules` would too,
    /// wherever they are, with `more` sets.
    pub fn has_room_for(&self, rules: impl Iterator<Item = RichRule>, more: MoreSets) -> bool {
        let (sets, elements) = self.sets();
        let sets = sets.saturating_add(more.sets);
        let elements = elements.saturating_add(more.elements);
        let (mut n, mut heap) = (self.held.len(), self.heap);
        self.cut.is_none()
            && !self.crowded
            && more.largest <= MAX_NOTED
            && elements <= MAX_SET_ELEMENTS / 2
            && fits(n, heap, sets)
            && rules.into_iter().all(|r| {
                n = n.saturating_add(1);
                heap = heap.saturating_add(rich_rule_heap_bytes(&r));
                fits(n, heap, sets)
            })
    }

    /// The place of the first rule that doesn't fit: that rule and every later one with conditions, or
    /// with exclusions, is left out. `None`: they all fit.
    pub fn cut(self) -> Option<K> {
        self.cut
    }
}

#[cfg(test)]
mod tests {
    use super::super::RichError;
    use super::*;
    use picket_rules::Flags;
    use picket_rules::entity::{EntityExpander, EntityExpansion};
    use picket_rules::name::RuleName;
    use picket_rules::psl::PublicSuffixList;
    use picket_rules::rule::Suppressor;

    /// Rule `i` of a list of rewrites (`names` 0), or of blocks with `names` exclusions each.
    fn rule(i: u32, names: usize) -> RichRule {
        let mut r = RichRule {
            flags: Flags::B_EXACT,
            ..RichRule::default()
        };
        if names == 0 {
            r.order = Some(MatchOrder { gram: None, seq: i });
        }
        for n in 0..names {
            let name = format!("{}.a{n}.n{i}.example", "x".repeat(50));
            r.except.exact.push(RuleName::parse(&name).unwrap());
        }
        r
    }

    fn cut_of(rules: u32, names: usize) -> u32 {
        let mut a = RichAdmission::default();
        for i in 0..rules {
            a.offer(&i, false, &rule(i, names));
        }
        a.cut().expect("more than fits")
    }

    /// However rules are spread over names, they make no more sets than [`MoreSets::of_any`] says.
    #[test]
    fn of_any_covers_every_spread() {
        for n in 0..5u32 {
            let rules: Vec<RichRule> = (0..n).map(|i| rule(i, 0)).collect();
            let mut a = RichAdmission::default();
            // Each combination at a name of its own, for its name and for its address.
            for set in 0..1u32 << n {
                for by_address in [false, true] {
                    for (i, r) in (0..n).zip(&rules).filter(|(i, _)| set >> i & 1 == 1) {
                        a.offer(&i, by_address, r);
                        a.note(&format!("n{set}"), by_address, r);
                    }
                }
            }
            let ((sets, elements), most) = (a.sets(), MoreSets::of_any(n as usize));
            assert!(sets <= most.sets && elements <= most.elements, "{n}");
        }
        // Few enough make no more than fit.
        let mut a = RichAdmission::default();
        (0..15).for_each(|i| a.offer(&i, false, &rule(i, 0)));
        assert!(a.has_room_for(std::iter::empty(), MoreSets::of_any(15)));
        assert!(!a.has_room_for(std::iter::empty(), MoreSets::of_any(100)));
    }

    /// Whatever is admitted can be written, beside the largest entity table; and most of what can be
    /// written is admitted.
    #[test]
    fn admitted_rules_are_within_the_writers_limits() {
        let psl = PublicSuffixList::parse(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../apps/picket-core/data/public_suffix_list.dat"
            ))
            .unwrap(),
        );
        for names in [0, 20] {
            let cut = cut_of(if names == 0 { 60_000 } else { 12_000 }, names);
            let write = |rules: u32, entities: usize| {
                let mut b = RichBuilder::new();
                let mut x = EntityExpander::new(&psl, entities);
                for i in 0..rules {
                    let mut r = rule(i, names);
                    if usize::try_from(i).unwrap() < entities {
                        r.denyallow_entities = vec![picket_rules::entity::EntityExpansion::unexpanded(
                            &format!("tracker{i}"),
                        )];
                        assert!(x.expand(&mut r));
                    }
                    b.set(&[r]);
                }
                b.set_entities(x.table());
                b.to_bytes().map(|_| ())
            };
            write(cut, 8).unwrap();
            assert!(matches!(write(cut * 3 / 2, 0), Err(RichError::Limits)), "{names}");
        }
    }

    #[test]
    fn the_cut_does_not_depend_on_the_order_rules_come_in() {
        // Each rule twice, the second time far later in the list.
        let places: Vec<(u32, u32)> = (0..70_000).flat_map(|i| [(i, i), (100_000 + i, i)]).collect();
        let cut = |step: usize| {
            let mut a = RichAdmission::default();
            for s in 0..step {
                for (at, i) in places.iter().skip(s).step_by(step) {
                    a.offer(at, false, &rule(*i, 0));
                }
            }
            a.cut()
        };
        let one = cut(1);
        assert!(one.is_some_and(|c| c < 70_000), "{one:?}");
        assert_eq!(cut(7), one);
        let mut a = RichAdmission::default();
        for (at, i) in places.iter().rev() {
            a.offer(at, false, &rule(*i, 0));
        }
        assert_eq!(a.cut(), one);
    }

    /// A name's rules are the same in whatever order they come, and a full name takes no other.
    #[test]
    fn a_name_has_each_rule_noted_once() {
        let mut noted = Noted::default();
        for rule in [7, 7] {
            assert!(noted.add(1, rule));
            assert_eq!(noted.get(1), [7]);
        }
        for rule in [9, 3, 7, 9, 5] {
            assert!(noted.add(1, rule));
        }
        assert!(noted.add(2, 4));
        assert_eq!(noted.get(1), [3, 5, 7, 9]);
        assert_eq!(noted.get(2), [4]);
        assert!(noted.get(3).is_empty());
        let mut all: Vec<&[u64]> = noted.all().collect();
        all.sort_unstable();
        assert_eq!(all, [&[3, 5, 7, 9][..], &[4]]);

        let full = u64::try_from(MAX_NOTED).unwrap();
        assert!((0..full).all(|rule| noted.add(3, rule)));
        assert!(!noted.add(3, full));
        assert!(noted.add(3, 0), "it is there already");
        assert_eq!(noted.get(3).len(), MAX_NOTED);
        assert_eq!(noted.get(1), [3, 5, 7, 9]);
    }

    /// Few rules, a different two for each name: their sets fill the segment.
    #[test]
    fn combinations_are_within_the_writers_limits() {
        let rules = |i: u32| [rule(i / 520, 0), rule(1_000 + i % 520, 0)];
        let cut = |names: &[u32]| {
            let mut a = RichAdmission::default();
            for &i in names {
                for (at, r) in (2 * i..).zip(rules(i)) {
                    a.offer(&at, false, &r);
                    a.note(&i.to_string(), false, &r);
                }
            }
            if a.needs_shared() {
                for &i in names {
                    a.offer_shared(&(2 * i), &i.to_string(), false);
                    a.offer_shared(&(2 * i + 1), &i.to_string(), false);
                }
            }
            a.cut()
        };
        let write = |names: u32| {
            let mut b = RichBuilder::new();
            for i in 0..names {
                b.set(&rules(i));
            }
            b.to_bytes().map(|_| ())
        };
        let mut names: Vec<u32> = (0..270_000).collect();
        assert_eq!(cut(&names[..135_000]), None);
        write(135_000).unwrap();
        assert!(matches!(write(270_000), Err(RichError::Limits)));
        let one = cut(&names).expect("more than fits");
        assert!((200_000..270_000).contains(&one), "{one}");
        write(one / 2).unwrap();
        names.reverse();
        assert_eq!(cut(&names), Some(one));
    }

    /// The same rules at every name make one set, whatever number of names there are.
    #[test]
    fn equal_combinations_take_one_place() {
        let mut a = RichAdmission::default();
        for i in 0..300_000u32 {
            for (at, r) in [(i, 0), (300_000 + i, 1)] {
                a.offer(&at, false, &rule(r, 0));
                a.note(&i.to_string(), false, &rule(r, 0));
            }
        }
        assert!(!a.needs_shared());
        assert_eq!(a.cut(), None);
    }

    /// A bundle filled to its last set is written, whatever the order of the rules at two names with the
    /// same ones, more than are noted. One set more is refused.
    #[test]
    fn a_crowded_name_refuses_nothing() {
        let rules: Vec<RichRule> = (0..1_025).map(|i| rule(i, 0)).collect();
        let mut a = RichAdmission::<u32>::default();
        for (at, r) in (0..).zip(&rules) {
            a.offer(&at, false, r);
        }
        let pairs = (0..512).flat_map(|i| (512..1_024).map(move |j| [i, j]));
        for (n, pair) in pairs.take(MAX_SETS - 1).enumerate() {
            pair.iter()
                .for_each(|&i| a.note(&n.to_string(), false, &rules[i]));
        }
        rules.iter().for_each(|r| a.note("one", false, r));
        rules.iter().rev().for_each(|r| a.note("other", false, r));
        assert!(!a.is_refused());
        for i in 0..2 {
            rules[i..i + 3]
                .iter()
                .for_each(|r| a.note(&format!("more{i}"), false, r));
        }
        assert!(a.is_refused());
    }

    /// A name that more rules may make crowded has no room for them.
    #[test]
    fn a_name_nearly_crowded_has_no_room() {
        let mut a = RichAdmission::<u32>::default();
        for i in 0..1_024 {
            a.note("crowd", false, &rule(i, 0));
        }
        assert!(!a.needs_shared());
        let names = ["crowd".to_string()];
        assert!(a.has_room_for(std::iter::empty(), a.grown(names.iter(), 0)));
        assert!(!a.has_room_for(std::iter::empty(), a.grown(names.iter(), 1)));
        // What is noted at other names takes no more room.
        for i in 0..600_000 {
            a.note(&i.to_string(), false, &rule(0, 0));
        }
        assert!(a.has_room_for(std::iter::empty(), MoreSets::of(8, 2)));
    }

    /// Once a name has more rules than are noted, room for its sets isn't certain any more, whatever is noted
    /// after it.
    #[test]
    fn a_crowded_name_stays_so() {
        let rules: Vec<RichRule> = (0..1_025).map(|i| rule(i, 0)).collect();
        let as_set = |a: &mut RichAdmission<u32>, rules: &[RichRule]| a.note_set(rules.iter());
        let at_name = |a: &mut RichAdmission<u32>, rules: &[RichRule]| {
            rules.iter().for_each(|r| a.note("one", false, r));
        };
        for note in [as_set, at_name] {
            let mut a = RichAdmission::default();
            note(&mut a, &rules[..1_024]);
            assert!(!a.needs_shared(), "as many as are noted");
            note(&mut a, &rules);
            assert!(a.needs_shared());
            a.note("other", false, &rules[0]);
            a.note_set(rules[..2].iter());
            assert!(a.needs_shared());
        }
    }

    /// An entity counts in a rule's own conditions and in those of its exceptions.
    #[test]
    fn a_rule_names_an_entity_in_any_of_its_conditions() {
        let entity = || vec![EntityExpansion::unexpanded("tracker")];
        assert!(!names_entity(&rule(0, 2)));
        let own = RichRule {
            denyallow_entities: entity(),
            ..rule(0, 2)
        };
        assert!(names_entity(&own));
        let mut excepted = rule(0, 2);
        excepted.unless = vec![Suppressor::default()];
        assert!(!names_entity(&excepted));
        excepted.unless.push(Suppressor {
            denyallow_entities: entity(),
            ..Suppressor::default()
        });
        assert!(names_entity(&excepted));
    }

    #[test]
    fn rules_that_name_an_entity_are_counted_each() {
        let mut a = RichAdmission::default();
        for i in (0..MAX_ENTITY_RULES + 5).rev() {
            a.offer_entity(&i);
        }
        assert_eq!(a.cut(), Some(MAX_ENTITY_RULES));
    }

    #[test]
    fn equal_rules_take_one_place() {
        let mut a = RichAdmission::default();
        for i in 0..300_000u32 {
            a.offer(&i, false, &rule(i % 1000, 0));
        }
        assert_eq!(a.cut(), None);
    }
}
