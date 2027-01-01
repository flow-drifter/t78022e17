//! The names of a reference or allow bundle, for the warning checks ([`super::warn`]): looked up in
//! its feeds' stored entries at one snapshot, never held in memory. A check asks for keys mostly in
//! order: a run of the bundle's own keys, read ahead, tells that most aren't there ([`Run`]), however
//! many feeds it has. The others are looked up in each feed, where a key filter says no or the reader
//! steps forward in a block already decoded ([`OrderedEntries`]).

use std::collections::HashSet;
use std::ops::ControlFlow;

use anyhow::Result;
use picket_rules::name::MAX_NAME_LEN;
use picket_rules::{Flags, Kind, RuleType};
use rusqlite::Connection;

use super::compile::LeftOutRules;
use super::source::View;
use super::spec::{Runs, Spec};
use crate::entries::seg::OrderedEntries;
use crate::entries::{Entries, EntrySource, Special};
use crate::store::filter::key_hash;

/// Keys read ahead for [`Names::after`].
const AHEAD: usize = 2_000;
/// Patterns and `$badfilter` rules read to tell their keys from names while counting.
const MAX_OTHERS: usize = 200_000;
/// After every key.
const END: &str = "\u{10ffff}";

/// Keys in one [`Run`].
const RUN: usize = 512;
/// Fewer keys asked about than this in a run, and looking them up would have cost less.
const WORTH: usize = 16;
/// The most keys looked up before another run is tried.
const MAX_WAIT: usize = 4_096;

/// What the rules at one name give: the union of their level flags, and the first feed with one.
type Named = Option<(Flags, usize)>;

/// A bundle's keyed rules.
pub struct Names {
    entries: Entries,
    /// The members read, and their runs.
    spec: Spec,
    runs: Runs,
    left_out: LeftOutRules,
    /// The members whose `dns` rules the bundle takes, in bundle order.
    feeds: Vec<String>,
    reader: OrderedEntries,
    run: Run,
    /// Reads the keys ahead, apart from `reader`: each goes on from where it is.
    walker: OrderedEntries,
    /// The key last asked about below the names above it, shortest first, with what each gives.
    path: Vec<(String, Named)>,
    /// Keys after the one last asked for, in order.
    ahead: Vec<String>,
}

/// All the bundle's keys in a range, for keys asked about in order.
#[derive(Default)]
struct Run {
    /// Those from `from` on, up to the last of `keys`, or all that follow when `last`.
    from: String,
    keys: Vec<String>,
    last: bool,
    /// How many keys were asked about in it.
    asked: usize,
    /// Keys to look up before the next run, and how many that was the last time runs didn't pay.
    wait: usize,
    waited: usize,
    /// Keys asked about in a row that are before `from`.
    behind: usize,
}

impl Run {
    fn covers(&self, key: &str) -> bool {
        key >= self.from.as_str() && (self.last || self.keys.last().is_some_and(|k| key <= k.as_str()))
    }

    /// True when `key` is known not to be among the bundle's keys.
    fn lacks(&mut self, reader: &mut OrderedEntries, key: &str) -> Result<bool> {
        if !self.covers(key) && !self.read(reader, key)? {
            return Ok(false);
        }
        self.asked += 1;
        self.behind = 0;
        Ok(self.keys.binary_search_by(|k| k.as_str().cmp(key)).is_err())
    }

    /// Reads the run that starts at `key`, unless `key` is behind this one or runs don't pay.
    fn read(&mut self, reader: &mut OrderedEntries, key: &str) -> Result<bool> {
        if key < self.from.as_str() {
            // A name above the last ones is asked about again now and then; many mean a new start.
            self.behind += 1;
            if self.behind > WORTH {
                *self = Run::default();
            }
            return Ok(false);
        }
        if self.wait > 0 {
            self.wait -= 1;
            return Ok(false);
        }
        if !self.keys.is_empty() && self.asked < WORTH {
            self.waited = (self.waited * 2).clamp(WORTH, MAX_WAIT);
            self.wait = self.waited;
            self.keys.clear();
            self.last = false;
            return Ok(false);
        }
        if self.asked >= WORTH {
            self.waited = 0;
        }
        // The last text before `key`: keys are read after one.
        let Some((end, byte)) = key.len().checked_sub(1).zip(key.bytes().next_back()) else {
            return Ok(false);
        };
        let Some(before) = byte.checked_sub(1).filter(|_| byte.is_ascii()) else {
            return Ok(false);
        };
        let before = format!("{}{}{END}", &key[..end], char::from(before));
        self.keys = reader.keys_between(&before, END, RUN)?;
        self.last = self.keys.len() < RUN;
        self.from = key.to_string();
        self.asked = 0;
        // Other keys may stand between that text and `key`, enough to fill the run.
        Ok(self.covers(key))
    }
}

/// Where counting a bundle's names stands ([`Names::count_step`]).
#[derive(Default)]
pub struct Count {
    /// The keys, hashed, that hold rules other than names, once read; `None` within for more than
    /// [`MAX_OTHERS`] such rules: each key is then looked at.
    others: Option<Option<HashSet<u64>>>,
    after: String,
    pub names: u64,
}

impl Names {
    /// `feeds`: the members whose `dns` rules are read, with their runs. `spec` and `runs` are what
    /// `left_out` leaves rules out of.
    pub fn open(
        entries: &Entries,
        spec: &Spec,
        runs: &Runs,
        feeds: &[(String, i64)],
        left_out: LeftOutRules,
    ) -> Result<Names> {
        let pairs: Vec<(&str, i64)> = feeds.iter().map(|(f, run)| (f.as_str(), *run)).collect();
        Ok(Names {
            entries: entries.clone(),
            spec: spec.clone(),
            runs: runs.clone(),
            left_out,
            feeds: feeds.iter().map(|(f, _)| f.clone()).collect(),
            reader: entries.open_ordered(&pairs)?,
            run: Run::default(),
            walker: entries.open_ordered(&pairs)?,
            path: Vec::new(),
            ahead: Vec::new(),
        })
    }

    pub fn feed(&self, i: usize) -> Option<&str> {
        self.feeds.get(i).map(String::as_str)
    }

    /// The rules at `key` (a reversed name) itself.
    fn read(&mut self, key: &str) -> Result<Named> {
        let mut out: Named = None;
        let left_out = &self.left_out;
        let view = match left_out.cuts() {
            true => Some(View::new(&self.entries, &self.spec, &self.runs)?),
            false => None,
        };
        self.reader.at_key(key, false, &mut |feed, e| {
            if e.rule_type != RuleType::Dns || !matches!(e.kind, Kind::Name | Kind::HostMapping) {
                return ControlFlow::Continue(());
            }
            let flags = Flags(e.flags).and(Flags::ALL_LEVELS);
            if let Some(view) = &view
                && let Some(row) = view.row_of(e, &mut 0)
                && !left_out.left_out(view.spec.purpose, &[row]).is_empty()
            {
                return ControlFlow::Continue(());
            }
            let (all, first) = out.unwrap_or((Flags::NONE, feed));
            out = Some((all.union(flags), first.min(feed)));
            ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// The rules at `key` and at each name above it, `key`'s own last.
    pub fn path(&mut self, key: &str) -> Result<&[(String, Named)]> {
        let on_path = |at: &str| {
            key.strip_prefix(at)
                .is_some_and(|r| r.is_empty() || r.starts_with('.'))
        };
        while self.path.last().is_some_and(|(at, _)| !on_path(at)) {
            self.path.pop();
        }
        let known = self.path.last().map_or(0, |(at, _)| at.len());
        let ends = key.match_indices('.').map(|(i, _)| i).chain([key.len()]);
        for end in ends.filter(|end| *end > known && *end <= MAX_NAME_LEN) {
            let at = &key[..end];
            let named = match self.run.lacks(&mut self.reader, at)? {
                true => None,
                false => self.read(at)?,
            };
            self.path.push((at.to_string(), named));
        }
        Ok(&self.path)
    }

    /// The first key after `after`, and the flags of its rules: `None` for a pattern's, or where the
    /// bundle leaves them out.
    pub fn after(&mut self, after: &str) -> Result<Option<(String, Option<Flags>)>> {
        loop {
            let at = self.ahead.partition_point(|k| k.as_str() <= after);
            // The keys read ahead go on from one before them only.
            let next = (at > 0).then(|| self.ahead.get(at).cloned()).flatten();
            let Some(key) = next else {
                let mut ahead = vec![after.to_string()];
                ahead.extend(self.walker.keys_between(after, END, AHEAD)?);
                if ahead.len() == 1 {
                    return Ok(None);
                }
                self.ahead = ahead;
                continue;
            };
            // A pattern can be far longer, with very many dots.
            let flags = match key.len() <= MAX_NAME_LEN {
                true => self.path(&key)?.last().and_then(|(_, named)| named.map(|n| n.0)),
                false => None,
            };
            return Ok(Some((key, flags)));
        }
    }

    /// Counts up to `limit` more keys; true when `count` has every name.
    pub fn count_step(&mut self, c: &Connection, count: &mut Count, limit: usize) -> Result<bool> {
        let others = match &count.others {
            Some(o) => o,
            None => {
                let view = View::new(&self.entries, &self.spec, &self.runs)?;
                let src = self.entries.open(c);
                let (mut others, mut read) = (HashSet::new(), 0usize);
                for feed in view.feeds() {
                    src.special(feed, Special::Patterns, &mut |e| {
                        others.insert(key_hash(e.key.as_bytes()));
                        read += 1;
                        if read > MAX_OTHERS {
                            return ControlFlow::Break(());
                        }
                        ControlFlow::Continue(())
                    })?;
                    if read > MAX_OTHERS {
                        break;
                    }
                }
                count.others.insert((read <= MAX_OTHERS).then_some(others))
            }
        };
        let others = others.as_ref().filter(|_| !self.left_out.cuts());
        let keys = self.walker.keys_between(&count.after, END, limit)?;
        for key in &keys {
            let sure = others.is_some_and(|o| !o.contains(&key_hash(key.as_bytes())));
            if sure || self.read(key)?.is_some() {
                count.names += 1;
            }
        }
        let done = keys.len() < limit;
        if let Some(last) = keys.into_iter().next_back() {
            count.after = last;
        }
        Ok(done)
    }
}
