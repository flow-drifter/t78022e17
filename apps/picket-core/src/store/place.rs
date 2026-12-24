//! The places of a feed's `$dnsrewrite` entries: where each stands among the feed's rules when
//! the order decides which rewrite answers.
//!
//! An entry that stays in a feed keeps the line it was first read on, so its place is out of date
//! once the file puts it elsewhere. Correcting every entry would write most of a long list for one
//! line inserted at its top. Only rewrites need their order, so a run compares theirs with the
//! file's and moves the fewest that put them right ([`moves`]); the others keep the places they
//! have. A moved entry is closed and added again, so a reader of an earlier run still sees the
//! earlier order.

use std::collections::HashMap;
use std::sync::Arc;

use super::Result;
use super::record::{Ident, Sect, feature, has_dnsrewrite, line_place};
use super::run::Staged;
use super::segment::Segment;
use super::view::Merge;

/// Rewrites of one file whose order is kept: its first. No build reads more.
const MAX_REWRITES: usize = crate::compiler::build::MAX_WIDE_RULES;
/// The distance between the places of two lines that follow each other.
const LINE: i64 = line_place(Some(1));

/// What makes two lines one entry, hashed: a rule's text can be long.
pub(super) type Key = [u8; 32];

pub(super) fn key_of(ident: &Ident<'_>) -> Key {
    let mut h = blake3::Hasher::new();
    h.update(&[ident.rule_type, ident.kind]);
    h.update(&ident.flags.to_le_bytes());
    h.update(&(ident.key.len() as u64).to_le_bytes());
    h.update(ident.key);
    h.update(ident.value);
    h.finalize().into()
}

/// The rewrites of a file, each with the first line that gives it.
#[derive(Debug, Default)]
pub(super) struct Listed(HashMap<Key, u64>);

impl Listed {
    /// Takes the next entry of a run.
    pub(super) fn note(&mut self, s: &Staged) {
        let Some(line) = s.line_no else { return };
        if self.0.len() >= MAX_REWRITES
            || !matches!(s.sect(), Sect::Other | Sect::Addr)
            || !has_dnsrewrite(&s.value_json)
            // A line kept from an earlier file has no place in this one.
            || s.observed.is_some_and(|o| !o.in_file)
        {
            return;
        }
        self.0.entry(key_of(&s.ident())).or_insert(line);
    }
}

/// The places that put the rewrites of a file in its order: those of the open entries of `segs` to
/// move, and of new entries that can't stand at their line. Entries the file doesn't list keep
/// theirs.
pub(super) fn moves(segs: &[Arc<Segment>], listed: &Listed) -> Result<HashMap<Key, i64>> {
    if listed.0.is_empty() {
        return Ok(HashMap::new());
    }
    let mut open: HashMap<Key, i64> = HashMap::new();
    for sect in [Sect::Other, Sect::Addr] {
        let mut entries = Merge::streaming_with_features(segs, sect, feature::CONDITION);
        while let Some(rec) = entries.pull()? {
            if rec.is_open() && has_dnsrewrite(&rec.value_json) {
                let key = key_of(&rec.ident());
                if listed.0.contains_key(&key) {
                    open.insert(key, rec.place());
                }
            }
        }
    }
    let mut items: Vec<Item> = listed
        .0
        .iter()
        .map(|(key, line)| Item {
            line: line_place(Some(*line)),
            key: *key,
            now: open.get(key).copied(),
        })
        .collect();
    items.sort_by_key(|item| (item.line, item.key));
    let places = arrange(&items);
    Ok(items
        .iter()
        .zip(places)
        .filter(|(item, place)| *place != item.now.unwrap_or(item.line))
        .map(|(item, place)| (item.key, place))
        .collect())
}

/// One rewrite of the file.
struct Item {
    /// The place of its line.
    line: i64,
    key: Key,
    /// The place it has, when the feed has it open.
    now: Option<i64>,
}

/// Rising places for `items`, which are in file order, changing the fewest they have.
fn arrange(items: &[Item]) -> Vec<i64> {
    let mut places: Vec<i64> = Vec::with_capacity(items.len());
    let mut from = 0;
    for kept in in_order(items).into_iter().map(Some).chain([None]) {
        let to = kept.unwrap_or(items.len());
        let gap = items.get(from..to).unwrap_or_default();
        let above = places.last().copied();
        let below = kept.and_then(|i| items.get(i)).and_then(|item| item.now);
        let Some(between) = spread(gap, above, below) else {
            // Many entries have gone to the same spot: every one takes its line again.
            return items.iter().map(|item| item.line).collect();
        };
        places.extend(between);
        places.extend(below);
        from = to + 1;
    }
    places
}

/// Places for `gap` between those of its neighbours: its lines, when they fit. `None` when there
/// is no room.
fn spread(gap: &[Item], above: Option<i64>, below: Option<i64>) -> Option<Vec<i64>> {
    let (Some(first), Some(last)) = (gap.first(), gap.last()) else {
        return Some(Vec::new());
    };
    if above.is_none_or(|p| p < first.line) && below.is_none_or(|p| last.line < p) {
        return Some(gap.iter().map(|item| item.line).collect());
    }
    let n = i64::try_from(gap.len()).ok()?;
    let (start, step) = match (above, below) {
        (Some(a), Some(b)) => (a, b.checked_sub(a)? / (n + 1)),
        (Some(a), None) => (a, LINE),
        (None, Some(b)) => (b.checked_sub(LINE.checked_mul(n + 1)?)?, LINE),
        (None, None) => return None,
    };
    start.checked_add(step.checked_mul(n)?)?;
    (step > 0).then(|| (1..=n).map(|i| start + step * i).collect())
}

/// The most entries whose places already rise in file order: a longest increasing subsequence.
fn in_order(items: &[Item]) -> Vec<usize> {
    // `ends[n]`: the lowest end of a rising run of n + 1 entries, and its index.
    let mut ends: Vec<(i64, usize)> = Vec::new();
    let mut before: Vec<Option<usize>> = vec![None; items.len()];
    for (i, item) in items.iter().enumerate() {
        let Some(place) = item.now else { continue };
        let n = ends.partition_point(|(end, _)| *end < place);
        before[i] = n.checked_sub(1).map(|n| ends[n].1);
        match ends.get_mut(n) {
            Some(end) => *end = (place, i),
            None => ends.push((place, i)),
        }
    }
    let mut out = Vec::with_capacity(ends.len());
    let mut at = ends.last().map(|(_, i)| *i);
    while let Some(i) = at {
        out.push(i);
        at = before[i];
    }
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::view::tests::Rng;

    /// The places a file's entries have, by entry, and one run after another.
    #[derive(Default)]
    struct Feed(HashMap<u64, i64>);

    impl Feed {
        /// Reads a file with `entries` on the lines from 1; the places it changed.
        fn read(&mut self, entries: &[u64]) -> usize {
            let items: Vec<Item> = entries
                .iter()
                .zip(1..)
                .map(|(n, line)| Item {
                    line: line_place(Some(line)),
                    key: [0; 32],
                    now: self.0.get(n).copied(),
                })
                .collect();
            let places = arrange(&items);
            assert!(places.is_sorted_by(|a, b| a < b), "{places:?}");
            let moved = items
                .iter()
                .zip(&places)
                .filter(|(i, p)| i.now.is_some_and(|now| now != **p));
            let moved = moved.count();
            self.0 = entries.iter().copied().zip(places).collect();
            moved
        }
    }

    #[test]
    fn the_fewest_entries_move() {
        for (from, to, moved) in [
            (vec![1, 2, 3, 4], vec![1, 2, 3, 4], 0),
            (vec![1, 2], vec![2, 1], 1),
            (vec![2, 1], vec![1, 2], 1),
            // A new entry above, in between and below.
            (vec![1, 2, 3], vec![4, 1, 2, 3], 0),
            (vec![1, 2, 3], vec![1, 2, 4, 5, 3], 0),
            (vec![1, 2, 3], vec![1, 2, 3, 4], 0),
            // One entry goes to the top, and one to the bottom.
            (vec![1, 2, 3, 4], vec![4, 1, 2, 3], 1),
            (vec![1, 2, 3, 4], vec![2, 3, 4, 1], 1),
            (vec![1, 2, 3, 4], vec![2, 4], 0),
            (vec![], vec![2, 1], 0),
        ] {
            let mut feed = Feed::default();
            feed.read(&from);
            assert_eq!(feed.read(&to), moved, "{from:?} to {to:?}");
            assert_eq!(feed.read(&to), 0, "read again");
        }
    }

    #[test]
    fn a_list_turned_around_moves_each_entry_once() {
        let mut list: Vec<u64> = (0..20_000).collect();
        let mut feed = Feed::default();
        feed.read(&list);
        list.reverse();
        assert_eq!(feed.read(&list), list.len() - 1);
    }

    /// The order holds however often a file changes, also once a spot has no room left.
    #[test]
    fn places_follow_any_history() {
        let mut feed = Feed::default();
        let mut list = vec![0, 1];
        feed.read(&list);
        let mut renumbered = false;
        for n in 2..80 {
            list.insert(1, n);
            renumbered |= feed.read(&list) > 0;
        }
        assert!(renumbered, "one spot took every entry");
        let mut rng = Rng(7);
        for _ in 0..300 {
            for _ in 0..rng.below(4) {
                let at = |rng: &mut Rng, len: usize| usize::try_from(rng.below(len as u64)).unwrap();
                let entry = list.remove(at(&mut rng, list.len()));
                let to = at(&mut rng, list.len());
                list.insert(to, entry);
            }
            feed.read(&list);
        }
    }

    /// Past the most a build reads, the first ones still follow their file.
    #[test]
    fn the_first_rewrites_of_a_very_long_file_are_ordered() {
        let mut listed = Listed::default();
        let mut s = Staged {
            rule_type: picket_rules::RuleType::Dns,
            kind: picket_rules::Kind::Name,
            key: String::new(),
            flags: 3,
            value_json: "{\"dnsrewrite\":\"192.0.2.1\"}".into(),
            raw: String::new(),
            line_no: None,
            first_seen: 0,
            addr: None,
            redirect: true,
            seq: 0,
            observed: None,
        };
        for line in 1..=MAX_REWRITES as u64 + 5 {
            s.key = format!("example.h{line}");
            s.line_no = Some(line);
            listed.note(&s);
        }
        assert_eq!(listed.0.len(), MAX_REWRITES);
        assert_eq!(listed.0.values().max(), Some(&(MAX_REWRITES as u64)));
    }
}
